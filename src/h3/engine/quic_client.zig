//! HTTP/3 over `quic-io`: the client engine.
//!
//! `quic-io` terminates QUIC and TLS; this driver hands it HTTP/3 stream bytes
//! and takes the tagged writes back. It imports no TLS type and makes no crypto
//! call. One task per peer or request stream feeds `h3.Session`; the session
//! mutex serializes receive, events, and the outbound queue.
//!
//! The caller opens and owns the endpoint. `connect` takes the same options as
//! `quic-io`, opens the local control, QPACK encoder, and QPACK decoder streams,
//! and returns one connection. A connection runs one request at a time. A
//! concurrent second request returns `error.RequestInProgress`; use another
//! connection for overlap. There are no redirects and no cookie jar.
//! Informational responses are not supported: `h3.Session` emits
//! `error.StreamError` for a final head after a 1xx head. Size the transport
//! for seven protocol streams plus the peer-credit reserve in `quic-io`.
//! A stalled peer currently needs caller cancellation: `quic-io` can keep its
//! idle timer alive with ACK-only packets.

const std = @import("std");
const assert = std.debug.assert;
const Io = std.Io;
const math = std.math;
const mem = std.mem;
const Allocator = std.mem.Allocator;
const testing = std.testing;

const quic_io = @import("quic-io");

const content_length = @import("../../content_length.zig");
const Header = @import("../../header.zig").Header;
const Headers = @import("../../header.zig").Headers;
const Method = @import("../../method.zig").Method;
const Status = @import("../../status.zig").Status;
const error_code = @import("../error_code.zig");
const head = @import("../head.zig");
const session_mod = @import("../session.zig");
const Session = session_mod.Session;

pub fn Client(comptime limits: quic_io.SizingLimits) type {
    return struct {
        const Self = @This();

        pub const Endpoint = quic_io.Endpoint(quic_io.Sizing(limits));
        pub const Connect = Endpoint.Connect;

        const max_header_block: usize = 16 * 1024;

        comptime {
            // Three local streams, three peer streams, and one request stream
            // are live together. `quic-io` can need more for peer credit.
            assert(limits.streams >= 7);
        }

        /// A complete response. The arena owns the header array, every header
        /// name and value, and the body. They remain valid until `deinit`.
        pub const Response = struct {
            arena: std.heap.ArenaAllocator,
            status: Status,
            headers: Headers,
            body: []const u8,

            pub fn deinit(self: *Response) void {
                self.arena.deinit();
                self.* = undefined;
            }
        };

        const Exchange = struct {
            arena: std.heap.ArenaAllocator,
            body_buffer: []u8,
            method: Method,
            body_len: usize = 0,
            expected_body: ?u64 = null,
            stream_id: ?u62 = null,
            head: ?head.ResponseHead = null,
            done: bool = false,
            failed: ?anyerror = null,
            task_started: bool = false,
            condition: Io.Condition = .init,

            fn validateComplete(self: *const Exchange) !void {
                const expected = self.expected_body orelse return;
                if (self.body_len != expected) return error.ResponseTruncated;
            }

            fn intoResponse(self: *Exchange) !Response {
                const response_head = self.head orelse return error.MissingResponse;
                const body = try self.arena.allocator().alloc(u8, self.body_len);
                @memcpy(body, self.body_buffer[0..self.body_len]);
                return .{
                    .arena = self.arena,
                    .status = response_head.status,
                    .headers = response_head.headers,
                    .body = body,
                };
            }
        };

        const Entry = struct {
            id: u62,
            stream: quic_io.Stream,
            /// The peer half ended while the session still held this stream's
            /// field section. `events` finishes the stream when it decodes.
            pending: bool = false,
        };

        const State = struct {
            io: Io,
            allocator: Allocator,
            connection: quic_io.Connection,
            session: Session,
            control: quic_io.Stream,
            encoder: quic_io.Stream,
            decoder: quic_io.Stream,
            mutex: Io.Mutex = .init,
            entries: [limits.streams]Entry = undefined,
            entry_count: usize = 0,
            group: Io.Group = .init,
            current: ?*Exchange = null,
            failed: ?anyerror = null,

            fn add(self: *State, stream: quic_io.Stream) bool {
                if (self.entry_count == self.entries.len) return false;
                const id: u62 = @intCast(stream.id);
                self.entries[self.entry_count] = .{ .id = id, .stream = stream };
                self.entry_count += 1;
                return true;
            }

            fn find(self: *State, id: u62) ?quic_io.Stream {
                for (self.entries[0..self.entry_count]) |entry| {
                    if (entry.id == id) return entry.stream;
                }
                return null;
            }

            fn remove(self: *State, id: u62) void {
                var index: usize = 0;
                while (index < self.entry_count) : (index += 1) {
                    if (self.entries[index].id != id) continue;
                    self.entry_count -= 1;
                    self.entries[index] = self.entries[self.entry_count];
                    return;
                }
            }

            fn requestFor(self: *State, id: u62) ?*Exchange {
                const exchange = self.current orelse return null;
                const current_id = exchange.stream_id orelse return null;
                return if (current_id == id) exchange else null;
            }

            fn requestSettled(self: *State, id: u62) bool {
                const exchange = self.requestFor(id) orelse return false;
                return exchange.done or exchange.failed != null;
            }

            fn reportRequest(self: *State, exchange: *Exchange, err: anyerror) void {
                if (exchange.failed == null) exchange.failed = err;
                exchange.condition.broadcast(self.io);
            }

            fn failRequest(self: *State, exchange: *Exchange, err: anyerror) void {
                self.reportRequest(exchange, err);
                const id = exchange.stream_id orelse return;
                self.session.submitReset(
                    self.allocator,
                    id,
                    @backingInt(error_code.Code.request_cancelled),
                ) catch |reset_err| ignoreError(reset_err);
            }

            fn setFailure(self: *State, err: anyerror) void {
                if (self.failed == null) self.failed = err;
                if (self.current) |exchange| exchange.condition.broadcast(self.io);
            }

            fn fail(self: *State, err: anyerror) void {
                self.mutex.lockUncancelable(self.io);
                defer self.mutex.unlock(self.io);
                if (err != error.ConnectionClosed) {
                    self.connection.closeWith(self.io, @backingInt(error_code.Code.internal_error));
                }
                // Publish only after transport teardown. The caller can enter
                // `deinit` as soon as it wakes, and `quic-io` group cancellation
                // is not threadsafe.
                self.setFailure(err);
            }

            fn drain(self: *State) void {
                while (self.session.nextAction()) |action| {
                    switch (action) {
                        .write => |write| {
                            const stream = self.find(write.stream_id) orelse {
                                self.setFailure(error.UnknownStream);
                                self.connection.closeWith(
                                    self.io,
                                    @backingInt(error_code.Code.internal_error),
                                );
                                self.session.release(self.allocator);
                                return;
                            };
                            writeStream(
                                self.io,
                                stream,
                                write.bytes,
                                write.fin,
                            ) catch |err| switch (err) {
                                error.StreamReset => {
                                    // STOP_SENDING ends this request, not the
                                    // connection. Let the next request run.
                                    if (self.current) |exchange| {
                                        self.reportRequest(exchange, error.StreamReset);
                                    }
                                },
                                else => {
                                    self.setFailure(err);
                                    self.connection.closeWith(
                                        self.io,
                                        @backingInt(error_code.Code.internal_error),
                                    );
                                },
                            };
                        },
                        .reset => |reset| {
                            if (self.find(reset.stream_id)) |stream| {
                                stream.reset(self.io, reset.code) catch |err| ignoreError(err);
                            }
                        },
                        .stop_sending => |stop| {
                            if (self.find(stop.stream_id)) |stream| {
                                stream.stopSending(self.io, stop.code) catch |err| ignoreError(err);
                            }
                        },
                        .close => |code| {
                            self.connection.closeWith(self.io, code);
                            self.setFailure(error.ConnectionError);
                        },
                    }
                    self.session.release(self.allocator);
                    if (self.failed != null) return;
                }
            }

            fn events(self: *State) !void {
                while (try self.session.nextEvent(self.allocator)) |event| {
                    self.dispatch(event);
                    self.drain();
                    if (self.failed != null) return;
                }
                self.retryPending();
            }

            fn dispatch(self: *State, event: session_mod.Event) void {
                switch (event) {
                    .response => |response| self.dispatchResponse(response),
                    .data => |data| self.dispatchData(data),
                    .trailers => |trailers| {
                        const exchange = self.requestFor(trailers.stream_id) orelse return;
                        if (trailers.end_stream) exchange.done = true;
                        exchange.condition.broadcast(self.io);
                    },
                    .reset => |reset| {
                        const exchange = self.requestFor(reset.stream_id) orelse return;
                        self.reportRequest(exchange, error.StreamReset);
                    },
                    .goaway => |goaway| {
                        const exchange = self.current orelse return;
                        const id = exchange.stream_id orelse return;
                        if (id >= goaway.id) self.reportRequest(exchange, error.GoAway);
                    },
                    .connection_error => self.setFailure(error.ConnectionError),
                    .stream_error => |stream_error| {
                        const exchange = self.requestFor(stream_error.stream_id) orelse return;
                        self.reportRequest(exchange, error.StreamError);
                    },
                    .discard_stream => |id| {
                        if (self.find(id)) |stream| {
                            stream.shutdown(self.io, .both) catch |err| ignoreError(err);
                        }
                        self.session.forgetStream(self.allocator, id) catch |err| ignoreError(err);
                    },
                    else => {},
                }
            }

            fn dispatchResponse(self: *State, response: session_mod.ResponseEvent) void {
                const exchange = self.requestFor(response.stream_id) orelse return;
                if (exchange.failed != null) return;
                if (response.head.status.class() == .informational) return;
                // `Session.nextEvent` can repeat a field section that was
                // held for QPACK insertions. A second final head has no valid
                // representation in the session, so this event is a duplicate.
                if (exchange.head != null) return;
                exchange.head = self.snapshot(exchange, response.head) catch |err| {
                    self.failRequest(exchange, err);
                    return;
                };
                self.expectBody(exchange, response.head) catch |err| {
                    self.failRequest(exchange, err);
                    return;
                };
                if (response.end_stream) exchange.done = true;
                exchange.condition.broadcast(self.io);
            }

            fn dispatchData(self: *State, data: session_mod.DataEvent) void {
                const exchange = self.requestFor(data.stream_id) orelse return;
                if (exchange.failed != null) return;
                assert(exchange.body_len <= exchange.body_buffer.len);
                if (data.bytes.len > exchange.body_buffer.len - exchange.body_len) {
                    self.failRequest(exchange, error.ResponseTooLarge);
                    return;
                }
                @memcpy(
                    exchange.body_buffer[exchange.body_len..][0..data.bytes.len],
                    data.bytes,
                );
                if (exchange.expected_body) |expected| {
                    const received: u64 = @intCast(exchange.body_len);
                    const incoming: u64 = @intCast(data.bytes.len);
                    if (received > expected or incoming > expected - received) {
                        self.failRequest(exchange, error.ResponseTooLong);
                        return;
                    }
                }
                exchange.body_len += data.bytes.len;
                if (data.end_stream) exchange.done = true;
                exchange.condition.broadcast(self.io);
            }

            fn expectBody(self: *State, exchange: *Exchange, value: head.ResponseHead) !void {
                _ = self;
                if (exchange.method == .HEAD) return;
                if (value.status == .no_content or value.status == .not_modified) return;
                if (exchange.method == .CONNECT and value.status.class() == .success) return;

                var parser: content_length.Parser = .{};
                var values = value.headers.values("content-length");
                while (values.next()) |field_value| {
                    parser.feed(field_value) catch return error.InvalidContentLength;
                }
                exchange.expected_body = parser.finish();
            }

            fn snapshot(
                self: *State,
                exchange: *Exchange,
                value: head.ResponseHead,
            ) !head.ResponseHead {
                _ = self;
                const arena = exchange.arena.allocator();
                const items = try arena.alloc(Header, value.headers.items.len);
                var bytes: usize = 0;
                for (value.headers.items) |header| {
                    bytes = math.add(usize, bytes, header.name.len) catch
                        return error.HeadersTooLarge;
                    bytes = math.add(usize, bytes, header.value.len) catch
                        return error.HeadersTooLarge;
                }
                const storage = try arena.alloc(u8, bytes);
                var offset: usize = 0;
                for (value.headers.items, items) |header, *item| {
                    const name = storage[offset..][0..header.name.len];
                    offset += header.name.len;
                    @memcpy(name, header.name);
                    const field_value = storage[offset..][0..header.value.len];
                    offset += header.value.len;
                    @memcpy(field_value, header.value);
                    item.* = .{ .name = name, .value = field_value };
                }
                return .{ .status = value.status, .headers = .{ .items = items } };
            }

            fn finish(self: *State, stream: quic_io.Stream) void {
                self.mutex.lockUncancelable(self.io);
                defer self.mutex.unlock(self.io);
                if (self.releaseLocked(stream)) return;
                if (self.session.awaitingSection(@intCast(stream.id))) {
                    self.pendLocked(stream);
                    return;
                }

                // A request that stopped before both halves closed is canceled
                // so its session entry can be released too.
                const id: u62 = @intCast(stream.id);
                if (id & 0x3 == 0) {
                    self.session.submitReset(
                        self.allocator,
                        id,
                        @backingInt(error_code.Code.request_cancelled),
                    ) catch |reset_err| ignoreError(reset_err);
                    self.drain();
                    _ = self.releaseLocked(stream);
                }
            }

            /// Keep a stream the session still owes a held section for. Every
            /// byte is read, so the handle waits for `events` to close it.
            fn pendLocked(self: *State, stream: quic_io.Stream) void {
                for (self.entries[0..self.entry_count]) |*entry| {
                    if (entry.id == @as(u62, @intCast(stream.id))) entry.pending = true;
                }
            }

            /// Close the stream once the session released it. Returns false
            /// while the session still holds it, which is not a failure.
            fn releaseLocked(self: *State, stream: quic_io.Stream) bool {
                const id: u62 = @intCast(stream.id);
                self.session.forgetStream(self.allocator, id) catch |err| switch (err) {
                    error.UnknownStream => {},
                    else => return false,
                };
                self.remove(id);
                stream.close(self.io);
                if (self.requestFor(id)) |exchange| {
                    if (self.failed == null and !exchange.done and exchange.failed == null) {
                        self.reportRequest(exchange, error.EndOfStream);
                    }
                }
                return true;
            }

            /// Close the streams whose held field section has decoded.
            fn retryPending(self: *State) void {
                var index: usize = 0;
                while (index < self.entry_count) {
                    const entry = self.entries[index];
                    if (!entry.pending) {
                        index += 1;
                        continue;
                    }
                    // A close frees this slot and moves another entry into it.
                    if (self.releaseLocked(entry.stream)) continue;
                    index += 1;
                }
            }

            fn reserve(self: *State, exchange: *Exchange) !void {
                self.mutex.lockUncancelable(self.io);
                defer self.mutex.unlock(self.io);
                if (self.failed) |err| return err;
                if (self.current != null) return error.RequestInProgress;
                self.current = exchange;
            }

            fn start(
                self: *State,
                exchange: *Exchange,
                stream: quic_io.Stream,
                fields: []const Header,
            ) !void {
                self.mutex.lockUncancelable(self.io);
                defer self.mutex.unlock(self.io);
                if (!self.add(stream)) {
                    stream.close(self.io);
                    return error.StreamLimit;
                }
                const id: u62 = @intCast(stream.id);
                exchange.stream_id = id;
                try self.session.submitRequest(self.allocator, id, fields, true);
                self.drain();
                try self.group.concurrent(self.io, streamTask, .{ self, stream });
                exchange.task_started = true;
            }

            fn wait(self: *State, exchange: *Exchange) !void {
                self.mutex.lockUncancelable(self.io);
                defer self.mutex.unlock(self.io);
                while (!exchange.done and exchange.failed == null and self.failed == null) {
                    try exchange.condition.wait(self.io, &self.mutex);
                }
                const request_failure: ?anyerror = if (exchange.failed) |err|
                    err
                else
                    self.failed;
                const complete = exchange.done and exchange.head != null;
                self.current = null;
                if (request_failure) |err| return err;
                if (!complete) return error.MissingResponse;
                try exchange.validateComplete();
            }

            fn abort(self: *State, exchange: *Exchange) void {
                self.mutex.lockUncancelable(self.io);
                defer self.mutex.unlock(self.io);
                if (self.current != exchange) return;
                if (exchange.stream_id) |id| {
                    self.session.submitReset(
                        self.allocator,
                        id,
                        @backingInt(error_code.Code.request_cancelled),
                    ) catch |err| ignoreError(err);
                    self.drain();
                    self.retryPending();
                    if (!exchange.task_started) {
                        if (self.find(id)) |stream| {
                            if (!self.releaseLocked(stream)) self.pendLocked(stream);
                        }
                    }
                }
                self.current = null;
            }
        };

        pub const Connection = struct {
            state: *State,

            /// Close the connection, join every stream task, and free the
            /// session. The caller still owns and deinitializes the endpoint.
            /// No request may be running when this is called.
            pub fn deinit(self: *Connection) void {
                const state = self.state;
                const allocator = state.allocator;
                // Background failures use the same mutex around `closeWith`.
                // `quic-io` group cancellation is not threadsafe.
                state.mutex.lockUncancelable(state.io);
                state.connection.close(state.io);
                state.mutex.unlock(state.io);
                state.group.cancel(state.io);
                // Every handle still in the table, including a stream this
                // driver kept open for a held section.
                for (state.entries[0..state.entry_count]) |entry| entry.stream.close(state.io);
                state.session.deinit(allocator);
                allocator.destroy(state);
                self.* = undefined;
            }

            /// Send one request head with END_STREAM and collect the complete
            /// response. `body_buffer` bounds the response body. The returned
            /// response copies the body and headers into its own arena, so the
            /// buffer and request fields remain the caller's. A larger body
            /// returns `error.ResponseTooLarge`, never a partial response.
            /// A concurrent second call returns `error.RequestInProgress`;
            /// use another connection for overlap.
            pub fn request(
                self: *Connection,
                allocator: Allocator,
                fields: []const Header,
                body_buffer: []u8,
            ) !Response {
                const state = self.state;
                var exchange: Exchange = .{
                    .arena = .init(allocator),
                    .body_buffer = body_buffer,
                    .method = requestMethod(fields),
                };
                errdefer exchange.arena.deinit();
                errdefer state.abort(&exchange);

                try state.reserve(&exchange);
                const stream = try state.connection.openStream(state.io, .bidi);
                try state.start(&exchange, stream, fields);
                try state.wait(&exchange);
                return exchange.intoResponse();
            }
        };

        /// Connect through `endpoint` with `quic-io`'s client options. The
        /// endpoint must outlive the returned connection and remains the
        /// caller's to deinitialize.
        pub fn connect(allocator: Allocator, endpoint: *Endpoint, config: Connect) !Connection {
            const io = config.io;
            const transport = try endpoint.connect(allocator, config);
            errdefer transport.close(io);

            const control = try transport.openStream(io, .uni);
            errdefer control.close(io);
            const encoder = try transport.openStream(io, .uni);
            errdefer encoder.close(io);
            const decoder = try transport.openStream(io, .uni);
            errdefer decoder.close(io);

            const state = try allocator.create(State);
            errdefer allocator.destroy(state);
            state.* = .{
                .io = io,
                .allocator = allocator,
                .connection = transport,
                .session = undefined,
                .control = control,
                .encoder = encoder,
                .decoder = decoder,
            };
            state.entries[0] = .{ .id = @intCast(control.id), .stream = control };
            state.entries[1] = .{ .id = @intCast(encoder.id), .stream = encoder };
            state.entries[2] = .{ .id = @intCast(decoder.id), .stream = decoder };
            state.entry_count = 3;

            state.session = try Session.init(allocator, .{
                .role = .client,
                .control_stream = @intCast(control.id),
                .encoder_stream = @intCast(encoder.id),
                .decoder_stream = @intCast(decoder.id),
                .qpack_max_table_capacity = 4096,
                .qpack_blocked_streams = 16,
                .max_field_section_size = max_header_block,
                .max_streams = limits.streams,
                .max_fields = 64,
                .max_in_header_block = max_header_block,
                .max_control_frame = max_header_block,
                .max_data_event = max_header_block,
                .max_blocked_bytes = 4 * max_header_block,
            });
            errdefer state.session.deinit(allocator);

            state.mutex.lockUncancelable(io);
            state.drain();
            state.mutex.unlock(io);
            if (state.failed) |err| return err;

            state.mutex.lockUncancelable(io);
            state.group.concurrent(io, acceptTask, .{state}) catch |err| {
                state.mutex.unlock(io);
                return err;
            };
            state.mutex.unlock(io);
            return .{ .state = state };
        }

        fn acceptTask(state: *State) Io.Cancelable!void {
            while (true) {
                const stream = state.connection.acceptStream(state.io) catch |err| switch (err) {
                    error.Canceled => return error.Canceled,
                    else => {
                        state.fail(err);
                        return;
                    },
                };

                state.mutex.lockUncancelable(state.io);
                if (!state.add(stream)) {
                    state.mutex.unlock(state.io);
                    stream.close(state.io);
                    state.fail(error.StreamLimit);
                    return;
                }
                state.group.concurrent(state.io, streamTask, .{ state, stream }) catch |err| {
                    _ = state.releaseLocked(stream);
                    state.mutex.unlock(state.io);
                    state.fail(err);
                    return;
                };
                state.mutex.unlock(state.io);
            }
        }

        fn streamTask(state: *State, stream: quic_io.Stream) Io.Cancelable!void {
            defer state.finish(stream);
            streamLoop(state, stream) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                error.StreamClosed, error.StreamReset => {},
                else => state.fail(err),
            };
        }

        fn streamLoop(state: *State, stream: quic_io.Stream) !void {
            const id: u62 = @intCast(stream.id);
            var buffer: [max_header_block]u8 = undefined;
            var len: usize = 0;

            while (true) {
                if (len == buffer.len) return error.MessageTooLarge;
                var vectors = [1][]u8{buffer[len..]};
                const count = stream.read(state.io, &vectors) catch |err| switch (err) {
                    error.StreamReset => {
                        state.mutex.lockUncancelable(state.io);
                        defer state.mutex.unlock(state.io);
                        state.session.reset(state.allocator, id, 0);
                        try state.events();
                        return;
                    },
                    else => return err,
                };

                state.mutex.lockUncancelable(state.io);
                defer state.mutex.unlock(state.io);
                if (count == 0) {
                    var offset: usize = 0;
                    while (offset < len) {
                        const consumed = state.session.receive(
                            state.allocator,
                            id,
                            buffer[offset..len],
                            true,
                        );
                        offset += consumed;
                        try state.events();
                        if (!state.session.containsStream(id)) return;
                        if (state.requestSettled(id)) return;
                        if (consumed == 0) break;
                    }
                    if (offset < len) return error.MessageTooLarge;
                    _ = state.session.receive(state.allocator, id, "", true);
                    try state.events();
                    return;
                }

                len += count;
                var offset: usize = 0;
                while (offset < len) {
                    const consumed = state.session.receive(
                        state.allocator,
                        id,
                        buffer[offset..len],
                        false,
                    );
                    offset += consumed;
                    try state.events();
                    if (!state.session.containsStream(id)) return;
                    if (state.requestSettled(id)) return;
                    if (consumed == 0) break;
                }
                if (offset > 0) {
                    @memmove(buffer[0 .. len - offset], buffer[offset..len]);
                    len -= offset;
                }
            }
        }

        fn requestMethod(fields: []const Header) Method {
            for (fields) |field| {
                if (mem.eql(u8, field.name, ":method")) return .parse(field.value);
            }
            return .{ .other = "" };
        }

        fn ignoreError(_: anyerror) void {}

        fn writeStream(
            io: Io,
            stream: quic_io.Stream,
            bytes: []const u8,
            fin: bool,
        ) !void {
            var offset: usize = 0;
            while (offset < bytes.len) {
                const count = stream.write(io, bytes[offset..]) catch |err| switch (err) {
                    error.NoSpace => return error.SendBufferFull,
                    else => return err,
                };
                if (count == 0) return error.SendBufferFull;
                offset += count;
            }
            if (fin) try stream.shutdown(io, .send);
        }
    };
}

test "a duplicate response event is harmless" {
    const TestClient = Client(.{
        .streams = 7,
        .stream_ring = 4096,
        .peer_initial = 1,
        .preheat = 0,
    });
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();

    var body_buffer: [1]u8 = undefined;
    var exchange: TestClient.Exchange = .{
        .arena = .init(testing.allocator),
        .body_buffer = &body_buffer,
        .method = .GET,
        .stream_id = 0,
    };
    defer exchange.arena.deinit();
    var state: TestClient.State = .{
        .io = threaded.io(),
        .allocator = testing.allocator,
        .connection = undefined,
        .session = undefined,
        .control = undefined,
        .encoder = undefined,
        .decoder = undefined,
        .current = &exchange,
    };
    const event: session_mod.ResponseEvent = .{
        .stream_id = 0,
        .head = .{ .status = .ok, .headers = .{ .items = &.{} } },
        .end_stream = false,
    };

    state.dispatchResponse(event);
    try testing.expect(exchange.head != null);
    state.dispatchResponse(event);
    try testing.expect(exchange.failed == null);
}
