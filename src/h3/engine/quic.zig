//! HTTP/3 over `quic-io`: the server engine.
//!
//! `quic-io` terminates QUIC and TLS; this driver hands it HTTP/3 stream bytes
//! and takes the tagged writes back. It imports no TLS type and makes no crypto
//! call. One task per QUIC stream feeds `h3.Session`; the session mutex
//! serializes receive, events, and the outbound queue.
//!
//! The caller opens and owns the endpoint. The engine opens the local control
//! and QPACK decoder streams, initializes the session with their QUIC stream
//! ids, and then accepts peer streams until the connection closes.

const std = @import("std");
const assert = std.debug.assert;
const Io = std.Io;
const Allocator = std.mem.Allocator;

const quic_io = @import("quic-io");

const Header = @import("../../header.zig").Header;
const Method = @import("../../method.zig").Method;
const Status = @import("../../status.zig").Status;
const error_code = @import("../error_code.zig");
const head = @import("../head.zig");
const session_mod = @import("../session.zig");
const Session = session_mod.Session;

pub fn Engine(comptime limits: quic_io.SizingLimits) type {
    return struct {
        const Self = @This();

        pub const Endpoint = quic_io.Endpoint(quic_io.Sizing(limits));

        /// The field sections and frames the session buffers for one HEADERS
        /// or DATA frame.
        const max_header_block: usize = 16 * 1024;
        const max_frame: usize = max_header_block + 16;
        /// A DATA frame's type byte plus the worst-case 8-byte length varint.
        const data_frame_overhead: usize = 1 + 8;
        /// One outbound DATA payload. This is larger than `max_data_event`,
        /// which bounds inbound events. The send buffer's 16-byte margin
        /// leaves seven bytes after the worst-case frame header.
        const max_data_payload: usize = max_frame - data_frame_overhead;

        comptime {
            assert(max_frame > data_frame_overhead);
        }

        pub const ResponseSink = struct {
            state: *State,
            stream_id: u62,
            ended: bool,

            /// Accept one DATA frame, or return 0 when the preceding output
            /// cannot drain. The accepted bytes belong to the session, so the
            /// caller retains only the unaccepted suffix.
            pub fn write(self: *ResponseSink, bytes: []const u8) !usize {
                if (self.ended) return error.ResponseEnded;
                if (self.state.session.hasPendingOutput()) {
                    if (self.state.drain(self.stream_id) == .would_block) return 0;
                }
                if (self.state.failed.load(.monotonic)) return error.ConnectionClosed;
                const count = @min(bytes.len, max_data_payload);
                if (count == 0) return 0;
                try self.state.session.submitData(
                    self.state.allocator,
                    self.stream_id,
                    bytes[0..count],
                    false,
                );
                _ = self.state.drain(self.stream_id);
                if (self.state.failed.load(.monotonic)) return error.ConnectionClosed;
                return count;
            }

            /// Write the whole slice, waiting when `write` returns 0.
            pub fn writeAll(self: *ResponseSink, bytes: []const u8) !void {
                var offset: usize = 0;
                while (offset < bytes.len) {
                    const count = try self.write(bytes[offset..]);
                    if (count == 0) {
                        try self.state.flush(self.stream_id);
                        continue;
                    }
                    offset += count;
                }
            }

            /// Drain the response and end it with a QUIC FIN. After `end`
            /// returns, the stream task can release its session state safely.
            /// A handler that returns without calling `end` resets the stream
            /// and discards its partial output.
            pub fn end(self: *ResponseSink) !void {
                if (self.ended) return;
                try self.state.session.submitEnd(self.state.allocator, self.stream_id);
                try self.state.flush(self.stream_id);
                self.ended = true;
            }
        };

        const OwnedRequest = struct {
            items: []Header,
            field_bytes: []u8,
            scalar_bytes: []u8,
            request: head.RequestHead,

            fn init(allocator: Allocator, source: head.RequestHead) !OwnedRequest {
                const items = try allocator.alloc(Header, source.headers.items.len);
                errdefer allocator.free(items);
                var field_len: usize = 0;
                for (source.headers.items) |field| field_len += field.name.len + field.value.len;
                const field_bytes = try allocator.alloc(u8, field_len);
                errdefer allocator.free(field_bytes);
                var at: usize = 0;
                for (source.headers.items, 0..) |field, index| {
                    items[index] = .{
                        .name = carve(field_bytes, &at, field.name),
                        .value = carve(field_bytes, &at, field.value),
                    };
                }

                const empty: []const u8 = "";
                const scalar_len = source.method.token().len +
                    (source.scheme orelse empty).len + (source.authority orelse empty).len +
                    (source.path orelse empty).len + (source.protocol orelse empty).len;
                const scalar_bytes = try allocator.alloc(u8, scalar_len);
                at = 0;
                const method_token = carve(scalar_bytes, &at, source.method.token());
                return .{
                    .items = items,
                    .field_bytes = field_bytes,
                    .scalar_bytes = scalar_bytes,
                    .request = .{
                        .method = Method.parse(method_token),
                        .scheme = if (source.scheme) |value|
                            carve(scalar_bytes, &at, value)
                        else
                            null,
                        .authority = if (source.authority) |value|
                            carve(scalar_bytes, &at, value)
                        else
                            null,
                        .path = if (source.path) |value|
                            carve(scalar_bytes, &at, value)
                        else
                            null,
                        .protocol = if (source.protocol) |value|
                            carve(scalar_bytes, &at, value)
                        else
                            null,
                        .headers = .{ .items = items },
                    },
                };
            }

            fn deinit(self: *OwnedRequest, allocator: Allocator) void {
                allocator.free(self.scalar_bytes);
                allocator.free(self.field_bytes);
                allocator.free(self.items);
            }
        };

        fn carve(block: []u8, at: *usize, bytes: []const u8) []const u8 {
            @memcpy(block[at.*..][0..bytes.len], bytes);
            const carved = block[at.*..][0..bytes.len];
            at.* += bytes.len;
            return carved;
        }

        pub const Exchange = struct {
            state: *State,
            session: *Session,
            allocator: Allocator,
            stream_id: u62,
            owned: OwnedRequest,
            request: head.RequestHead,

            /// Start a response whose body arrives in more than one write.
            /// `content_length` is null when the total is not known yet.
            pub fn respondStream(
                self: *Exchange,
                status: Status,
                content_type: []const u8,
                content_length: ?u64,
            ) !ResponseSink {
                var status_text: [3]u8 = undefined;
                _ = std.mem.print(&status_text, "{d}", .{status.code()}) catch unreachable;
                var length_text: [20]u8 = undefined;
                var fields = [_]Header{
                    .{ .name = ":status", .value = &status_text },
                    .{ .name = "content-type", .value = content_type },
                    .{ .name = "content-length", .value = undefined },
                };
                var count: usize = 2;
                if (content_length) |length| {
                    const text = std.mem.print(&length_text, "{d}", .{length}) catch unreachable;
                    fields[2].value = text;
                    count = 3;
                }
                try self.state.session.submitResponse(
                    self.state.allocator,
                    self.stream_id,
                    fields[0..count],
                    false,
                );
                _ = self.state.drain(self.stream_id);
                if (self.state.failed.load(.monotonic)) return error.ConnectionClosed;
                return .{ .state = self.state, .stream_id = self.stream_id, .ended = false };
            }

            /// Compose `respondStream`, `writeAll`, and `end`. The streaming
            /// primitive owns the wire format; this adds no second path.
            /// A body larger than the QUIC send ring is split into bounded
            /// DATA frames and written as acknowledgments free storage.
            pub fn respond(
                self: *Exchange,
                status: Status,
                content_type: []const u8,
                body: []const u8,
            ) !void {
                var sink = try self.respondStream(status, content_type, body.len);
                try sink.writeAll(body);
                try sink.end();
            }
        };

        pub const Handler = struct {
            context: *anyopaque,
            handle: *const fn (context: *anyopaque, exchange: *Exchange) anyerror!void,
        };

        const Entry = struct {
            id: u62,
            stream: quic_io.Stream,
            /// The peer half ended while the session still held this stream's
            /// field section. `events` finishes the stream when it decodes.
            pending: bool = false,
            /// A handler is writing this stream's response right now.
            serving: bool = false,
        };

        const Drain = enum { drained, would_block };

        const State = struct {
            io: Io,
            allocator: Allocator,
            connection: quic_io.Connection,
            session: Session,
            handler: Handler,
            mutex: Io.Mutex = .init,
            entries: [limits.streams]Entry = undefined,
            entry_count: usize = 0,
            group: Io.Group = .init,
            failed: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
            /// Bytes of the current session write already accepted by QUIC.
            write_offset: usize = 0,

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
                var i: usize = 0;
                while (i < self.entry_count) : (i += 1) {
                    if (self.entries[i].id != id) continue;
                    self.entry_count -= 1;
                    self.entries[i] = self.entries[self.entry_count];
                    return;
                }
            }

            /// The task for one QUIC stream has ended. Forget the HTTP/3
            /// stream, free its table entry, and close the QUIC handle, which
            /// is the only thing that returns the stream slot to `quic-io`.
            /// A stream that ended without its local FIN gets a reset first.
            ///
            /// A stream whose field section the session still holds stays
            /// open, because the request has not been read and its response is
            /// not written. `events` retries once the encoder stream catches
            /// up and the section decodes.
            fn finish(self: *State, stream: quic_io.Stream) void {
                self.mutex.lockUncancelable(self.io);
                defer self.mutex.unlock(self.io);

                if (self.release(stream)) return;
                // A held section, or a handler still writing the response: the
                // stream is not stuck, so `events` waits for it.
                if (self.session.awaitingSection(@intCast(stream.id)) or self.isServing(stream)) {
                    self.pendLocked(stream);
                    return;
                }

                // A request that stopped before its local half closed is
                // canceled so the session can release it.
                const id: u62 = @intCast(stream.id);
                self.session.discardWrites(self.allocator, id);
                self.write_offset = 0;
                self.session.submitReset(
                    self.allocator,
                    id,
                    @backingInt(error_code.Code.internal_error),
                ) catch |submit_err| switch (submit_err) {
                    error.ConnectionClosed, error.UnknownStream => {},
                    else => {},
                };
                _ = self.drain(id);
                _ = self.release(stream);
            }

            fn setServing(self: *State, stream_id: u62, value: bool) void {
                for (self.entries[0..self.entry_count]) |*entry| {
                    if (entry.id == stream_id) entry.serving = value;
                }
            }

            /// Whether a handler is writing this stream's response.
            fn isServing(self: *State, stream: quic_io.Stream) bool {
                for (self.entries[0..self.entry_count]) |entry| {
                    if (entry.id == @as(u62, @intCast(stream.id))) return entry.serving;
                }
                return false;
            }

            /// Keep a stream the session still owes a held section for. Every
            /// byte is read, so the handle waits for `events` to close it.
            fn pendLocked(self: *State, stream: quic_io.Stream) void {
                for (self.entries[0..self.entry_count]) |*entry| {
                    if (entry.id == @as(u62, @intCast(stream.id))) entry.pending = true;
                }
            }

            /// Close the stream once the session released it. Returns false
            /// while the session still holds it, for a held section or because
            /// the response is still draining; neither is a failure.
            fn release(self: *State, stream: quic_io.Stream) bool {
                const id: u62 = @intCast(stream.id);
                self.session.forgetStream(self.allocator, id) catch |err| switch (err) {
                    error.UnknownStream => {},
                    else => return false,
                };
                self.remove(id);
                stream.close(self.io);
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
                    if (self.release(entry.stream)) continue;
                    index += 1;
                }
            }

            /// Close this connection once. A second caller changes nothing:
            /// the transport may already have closed it, and closing again
            /// cancels the task group the accept loop is waiting on.
            fn fail(self: *State, code: error_code.Code) void {
                if (self.failed.swap(true, .monotonic)) return;
                self.connection.closeWith(self.io, @backingInt(code));
            }

            /// Drain with the session lock held, but release it while QUIC
            /// waits for peer progress. Other streams can run in that window.
            fn flush(self: *State, stream_id: u62) !void {
                while (self.session.hasPendingWrite(stream_id)) {
                    if (self.failed.load(.monotonic)) return error.ConnectionClosed;
                    if (self.drain(stream_id) == .would_block) try self.waitForProgress(stream_id);
                }
                if (self.failed.load(.monotonic)) return error.ConnectionClosed;
            }

            fn waitForProgress(self: *State, stream_id: u62) !void {
                const stream = self.find(stream_id) orelse return error.StreamClosed;
                self.mutex.unlock(self.io);
                const result = stream.waitWrite(self.io);
                self.mutex.lockUncancelable(self.io);
                if (result) {
                    return;
                } else |err| {
                    // Another task may have drained our FIN while the session
                    // lock was released. That is completion.
                    if (err == error.StreamClosed and !self.session.hasPendingWrite(stream_id)) {
                        return;
                    }
                    return err;
                }
            }

            fn drain(self: *State, target: ?u62) Drain {
                if (self.failed.load(.monotonic)) return .drained;
                var remaining = self.session.pendingActionCount();
                actions: while (remaining > 0) {
                    const action = self.session.nextAction() orelse break;
                    switch (action) {
                        .write => |write| {
                            const stream = self.find(write.stream_id) orelse {
                                self.fail(.internal_error);
                                return .drained;
                            };
                            writeStream(
                                self.io,
                                stream,
                                write.bytes,
                                write.fin,
                                &self.write_offset,
                            ) catch |err| switch (err) {
                                error.SendBufferFull => {
                                    self.session.deferWrite(self.write_offset);
                                    self.write_offset = 0;
                                    remaining -= 1;
                                    continue :actions;
                                },
                                error.StreamReset, error.StreamClosed => {
                                    // Do not drain a partial response before
                                    // its reset. Other streams keep their output.
                                    self.session.discardWrites(self.allocator, write.stream_id);
                                    self.write_offset = 0;
                                    self.session.submitReset(
                                        self.allocator,
                                        write.stream_id,
                                        @backingInt(error_code.Code.internal_error),
                                    ) catch |reset_err| switch (reset_err) {
                                        error.ConnectionClosed, error.UnknownStream => {},
                                        else => {},
                                    };
                                    remaining = self.session.pendingActionCount();
                                    continue :actions;
                                },
                                else => {
                                    self.fail(.internal_error);
                                    return .drained;
                                },
                            };
                            self.write_offset = 0;
                        },
                        .reset => |reset| {
                            // The code is the session's: H3_MESSAGE_ERROR,
                            // H3_REQUEST_CANCELLED, or an internal one.
                            if (self.find(reset.stream_id)) |stream| {
                                stream.reset(self.io, reset.code) catch |err| switch (err) {
                                    error.StreamClosed, error.ConnectionClosed => {},
                                    else => {},
                                };
                            }
                        },
                        .stop_sending => |stop| {
                            if (self.find(stop.stream_id)) |stream| {
                                stream.stopSending(self.io, stop.code) catch |err| switch (err) {
                                    error.StreamClosed, error.ConnectionClosed => {},
                                    else => {},
                                };
                            }
                        },
                        .close => |code| {
                            if (self.failed.swap(true, .monotonic)) return .drained;
                            self.connection.closeWith(self.io, code);
                        },
                    }
                    self.session.release(self.allocator);
                    remaining -= 1;
                    if (self.failed.load(.monotonic)) return .drained;
                }
                if (target) |id| {
                    return if (self.session.hasPendingWrite(id)) .would_block else .drained;
                }
                return if (self.session.hasPendingOutput()) .would_block else .drained;
            }

            fn events(self: *State) !void {
                while (try self.session.nextEvent(self.allocator)) |event| {
                    switch (event) {
                        .request => |request| {
                            var exchange = Exchange{
                                .state = self,
                                .session = &self.session,
                                .allocator = self.allocator,
                                .stream_id = request.stream_id,
                                .owned = try OwnedRequest.init(self.allocator, request.head),
                                .request = undefined,
                            };
                            exchange.request = exchange.owned.request;
                            defer exchange.owned.deinit(self.allocator);
                            self.setServing(request.stream_id, true);
                            defer self.setServing(request.stream_id, false);
                            self.handler.handle(self.handler.context, &exchange) catch {
                                self.session.discardWrites(self.allocator, request.stream_id);
                                self.write_offset = 0;
                                self.session.submitReset(
                                    self.allocator,
                                    request.stream_id,
                                    @backingInt(error_code.Code.internal_error),
                                ) catch |err| switch (err) {
                                    error.ConnectionClosed, error.UnknownStream => {},
                                    else => {},
                                };
                            };
                            if (!self.session.isLocalClosed(request.stream_id)) {
                                // Returning without `end` is not a response.
                                // Discard its partial output before resetting.
                                self.session.discardWrites(self.allocator, request.stream_id);
                                self.write_offset = 0;
                                self.session.submitReset(
                                    self.allocator,
                                    request.stream_id,
                                    @backingInt(error_code.Code.internal_error),
                                ) catch |err| switch (err) {
                                    error.ConnectionClosed, error.UnknownStream => {},
                                    else => {},
                                };
                            }
                        },
                        .discard_stream => |id| {
                            if (self.find(id)) |stream| {
                                stream.shutdown(self.io, .both) catch |err| switch (err) {
                                    error.StreamClosed, error.ConnectionClosed => {},
                                    else => {},
                                };
                            }
                            // The stream is retired: drop the session's
                            // tombstone and stop its task. A later byte in the
                            // same read must not become a new stream type.
                            self.session.forgetStream(self.allocator, id) catch |err| switch (err) {
                                error.StreamBusy => {},
                                else => {},
                            };
                        },
                        else => {},
                    }
                    if (self.failed.load(.monotonic)) return;
                }
                _ = self.drain(null);
                self.retryPending();
            }
        };

        /// Accept one connection from `endpoint` and serve it until it closes.
        /// `quic-io`'s endpoint holds up to `limits.connections` connections
        /// and queues the next while one is served, so a server calls `serve`
        /// once per connection on the same endpoint.
        pub fn serve(
            io: Io,
            allocator: Allocator,
            endpoint: *Endpoint,
            handler: Handler,
        ) !void {
            const connection = endpoint.accept(io) catch |err| switch (err) {
                error.ConnectionClosed => return,
                else => return err,
            };
            handleConnection(io, allocator, connection, handler) catch |err| switch (err) {
                error.ConnectionClosed => {},
                else => return err,
            };
        }

        fn handleConnection(
            io: Io,
            allocator: Allocator,
            connection: quic_io.Connection,
            handler: Handler,
        ) !void {
            defer connection.close(io);

            const control = try connection.openStream(io, .uni);
            const encoder = try connection.openStream(io, .uni);
            const decoder = try connection.openStream(io, .uni);

            var state: State = .{
                .io = io,
                .allocator = allocator,
                .connection = connection,
                .session = undefined,
                .handler = handler,
            };
            state.entries[0] = .{ .id = @intCast(control.id), .stream = control };
            state.entries[1] = .{ .id = @intCast(encoder.id), .stream = encoder };
            state.entries[2] = .{ .id = @intCast(decoder.id), .stream = decoder };
            state.entry_count = 3;

            state.session = try Session.init(allocator, .{
                .role = .server,
                .control_stream = @intCast(control.id),
                .encoder_stream = @intCast(encoder.id),
                .decoder_stream = @intCast(decoder.id),
                .qpack_max_table_capacity = 4096,
                .qpack_blocked_streams = 16,
                .max_field_section_size = 16 * 1024,
                .max_streams = limits.streams,
                .max_fields = 64,
                .max_in_header_block = max_header_block,
                .max_control_frame = 16 * 1024,
                .max_data_event = 16 * 1024,
                .max_blocked_bytes = 64 * 1024,
            });
            defer state.session.deinit(allocator);

            // The type bytes and SETTINGS the session queued for its control
            // and decoder streams.
            {
                state.mutex.lockUncancelable(io);
                defer state.mutex.unlock(io);
                try state.flush(@intCast(control.id));
            }

            while (!state.failed.load(.monotonic)) {
                const stream = connection.acceptStream(io) catch |err| switch (err) {
                    error.ConnectionClosed => break,
                    else => break,
                };

                state.mutex.lockUncancelable(io);
                const added = state.add(stream);
                state.mutex.unlock(io);
                if (!added) {
                    state.fail(.excessive_load);
                    break;
                }

                state.group.concurrent(io, streamTask, .{ &state, stream }) catch {
                    state.fail(.internal_error);
                    break;
                };
            }

            // The connection is gone. Nothing a task does from here may
            // close it again: that would cancel the group this thread is
            // waiting on.
            state.failed.store(true, .monotonic);
            state.group.await(io) catch |err| switch (err) {
                error.Canceled => {},
            };
            // Every handle still in the table, including a stream this driver
            // kept open for a held section and any request nobody finished.
            for (state.entries[0..state.entry_count]) |entry| entry.stream.close(io);
        }

        fn streamTask(state: *State, stream: quic_io.Stream) Io.Cancelable!void {
            defer state.finish(stream);
            streamLoop(state, stream) catch |err| switch (err) {
                error.ConnectionClosed, error.StreamClosed => {},
                else => state.fail(.internal_error),
            };
        }

        fn streamLoop(state: *State, stream: quic_io.Stream) !void {
            const id: u62 = @intCast(stream.id);
            var buffer: [16 * 1024]u8 = undefined;
            var len: usize = 0;

            while (!state.failed.load(.monotonic)) {
                if (len == buffer.len) return error.MessageTooLarge;

                var vectors = [1][]u8{buffer[len..]};
                const n = stream.read(state.io, &vectors) catch |err| switch (err) {
                    error.StreamReset => {
                        state.mutex.lockUncancelable(state.io);
                        defer state.mutex.unlock(state.io);
                        state.session.reset(state.allocator, id, 0);
                        try state.events();
                        return;
                    },
                    error.ConnectionClosed, error.StreamClosed => return,
                    // Every other read error is a connection failure that
                    // already closed the transport, and it carries that
                    // failure. Failing here would close a closed connection
                    // from a task group the accept loop is waiting on.
                    else => {
                        state.failed.store(true, .monotonic);
                        return;
                    },
                };

                if (n == 0) {
                    state.mutex.lockUncancelable(state.io);
                    defer state.mutex.unlock(state.io);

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
                        if (state.failed.load(.monotonic)) return;
                        if (!state.session.acceptsReceive(id)) return;
                        if (consumed == 0) break;
                    }
                    if (offset < len) return error.MessageTooLarge;

                    _ = state.session.receive(state.allocator, id, "", true);
                    try state.events();
                    return;
                }

                len += n;
                state.mutex.lockUncancelable(state.io);
                var offset: usize = 0;
                {
                    defer state.mutex.unlock(state.io);
                    while (offset < len) {
                        const consumed = state.session.receive(
                            state.allocator,
                            id,
                            buffer[offset..len],
                            false,
                        );
                        offset += consumed;
                        try state.events();
                        if (state.failed.load(.monotonic)) return;
                        if (!state.session.acceptsReceive(id)) return;
                        if (consumed == 0) break;
                    }
                }

                if (offset > 0) {
                    @memmove(buffer[0 .. len - offset], buffer[offset..len]);
                    len -= offset;
                }
            }
        }

        fn writeStream(
            io: Io,
            stream: quic_io.Stream,
            bytes: []const u8,
            fin: bool,
            offset: *usize,
        ) !void {
            while (offset.* < bytes.len) {
                const n = stream.tryWrite(io, bytes[offset.*..]) catch |err| switch (err) {
                    error.NoSpace => return error.SendBufferFull,
                    else => return err,
                };
                if (n == 0) return error.SendBufferFull;
                offset.* += n;
            }
            if (fin) try stream.shutdown(io, .send);
        }
    };
}
