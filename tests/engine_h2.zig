//! Integration test for the direct HTTP/2 engine over a real loopback socket.
//!
//! The client is the sans-I/O session, so the test covers the transport loop
//! and the exchange engine without speaking raw frames by hand.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;

const http = @import("http");
const engine = http.h2.engine.direct;
const Exchange = http.h2.engine.Exchange;
const Handler = http.h2.engine.Handler;

const IdleReader = @import("split_reader.zig").IdleReader;
const PendingRecordReader = @import("split_reader.zig").PendingRecordReader;
const SplitReader = @import("split_reader.zig").SplitReader;
const StalledReader = @import("split_reader.zig").StalledReader;
const TrickleReader = @import("split_reader.zig").TrickleReader;

const TestApp = struct {
    body: []const u8 = "hello",
    /// A trailing header section, which is how a gRPC server returns status.
    trailers: []const http.Header = &.{},
    /// Build the trailer section on the handler's own stack and scribble over
    /// it after `respond`, to prove the engine copied it.
    stack_trailers: bool = false,
    seen: usize = 0,

    fn handler(self: *TestApp) Handler {
        return .{ .ptr = self, .vtable = &.{
            .handle = handle,
            .complete = Handler.noopComplete,
            .report_error = reportError,
            .policy_response = Handler.defaultPolicyResponse,
        } };
    }

    fn handle(ptr: *anyopaque, exchange: *Exchange) anyerror!void {
        const self: *TestApp = @ptrCast(@alignCast(ptr));
        self.seen += 1;
        if (self.stack_trailers) {
            var name_storage: [32]u8 = undefined;
            var value_storage: [32]u8 = undefined;
            @memcpy(name_storage[0..11], "grpc-status");
            @memcpy(value_storage[0..1], "0");
            var fields = [_]http.Header{.{
                .name = name_storage[0..11],
                .value = value_storage[0..1],
            }};
            try exchange.respond(.{
                .status = .ok,
                .content_type = "text/plain",
                .trailers = &fields,
            }, self.body);
            // The engine sends the trailers after this frame is gone. It must
            // have copied them, or the peer sees this garbage.
            @memset(&name_storage, 'X');
            @memset(&value_storage, 'Y');
            @memset(std.mem.asBytes(&fields), 'Z');
            return;
        }
        try exchange.respond(.{
            .status = .ok,
            .content_type = "text/plain",
            .trailers = self.trailers,
        }, self.body);
    }

    fn reportError(_: *anyopaque, _: anyerror) void {}
};

/// Parks first, then spends longer than the stall bound on a streaming
/// response. Neither the handler nor its output belongs in an empty-read run.
const WakeWorkApp = struct {
    io: Io,
    expiries: usize = 0,
    finished: bool = false,

    fn handler(self: *WakeWorkApp) Handler {
        return .{ .ptr = self, .vtable = &.{
            .handle = handle,
            .complete = Handler.noopComplete,
            .report_error = Handler.noopReportError,
            .policy_response = Handler.defaultPolicyResponse,
        } };
    }

    fn handle(ptr: *anyopaque, exchange: *Exchange) anyerror!void {
        const self: *WakeWorkApp = @ptrCast(@alignCast(ptr));
        if (self.finished) return;
        if (exchange.wake != .expired) {
            const wake = Io.Clock.now(.awake, self.io).addDuration(.fromMilliseconds(10));
            exchange.setDeadline(try .init(try .fromStd(wake)));
            return exchange.waitForProgress();
        }
        self.expiries += 1;
        try self.io.sleep(.fromMilliseconds(150), .awake);
        try exchange.beginResponse(.{ .status = .ok, .content_type = "text/plain" });
        if (try exchange.write("hello") != 5) return error.ShortResponseWrite;
        try exchange.endResponse(&.{});
        self.finished = true;
    }
};

/// Pumps the request body through `request_body` and answers with the bytes it
/// collected. While the body is incomplete it parks on a short deadline, the
/// way a deferred handler does. After `max_expiries` it gives up and answers
/// with what arrived, so an engine that stops reading fails on the body instead
/// of hanging the suite.
const BodyPumpApp = struct {
    storage: []u8,
    received: usize = 0,
    expiries: usize = 0,
    max_expiries: usize = 4,
    two_wakes: ?*Io.Event = null,
    finished: bool = false,

    fn handler(self: *BodyPumpApp) Handler {
        return .{ .ptr = self, .vtable = &.{
            .handle = handle,
            .complete = Handler.noopComplete,
            .report_error = Handler.noopReportError,
            .policy_response = Handler.defaultPolicyResponse,
        } };
    }

    fn handle(ptr: *anyopaque, exchange: *Exchange) anyerror!void {
        const self: *BodyPumpApp = @ptrCast(@alignCast(ptr));
        if (self.finished) return;
        while (true) {
            const chunk = exchange.request_body.?.next() catch |err| switch (err) {
                error.Pending => {
                    if (exchange.wake == .expired) {
                        self.expiries += 1;
                        if (self.expiries == 2) {
                            if (self.two_wakes) |event| event.set(testing.io);
                        }
                    }
                    if (self.expiries > self.max_expiries) {
                        // The engine went back to the socket with request bytes
                        // still in the reader: answer with the prefix, so the
                        // test reports the short body instead of hanging.
                        std.debug.print(
                            "handler gave up after {d} wakes with {d} of {d} body bytes\n",
                            .{ self.expiries, self.received, self.storage.len },
                        );
                        self.finished = true;
                        return exchange.respond(.{ .status = .ok }, self.storage[0..self.received]);
                    }
                    const wake = Io.Clock.now(.awake, testing.io).addDuration(
                        .fromMilliseconds(25),
                    );
                    exchange.setDeadline(try .init(try .fromStd(wake)));
                    return exchange.waitForProgress();
                },
                error.EndOfStream => {
                    self.finished = true;
                    return exchange.respond(.{ .status = .ok }, self.storage[0..self.received]);
                },
                error.Canceled => return,
                else => |other| return other,
            };
            std.debug.assert(self.received + chunk.data.len <= self.storage.len);
            @memcpy(self.storage[self.received..][0..chunk.data.len], chunk.data);
            self.received += chunk.data.len;
        }
    }
};

/// Produces no bytes until the wake handler finishes, then returns empty reads
/// for 40 ms before EOF. The 50 ms engine bound must survive both intervals.
const WakeWorkReader = struct {
    reader: Io.Reader,
    io: Io,
    app: *const WakeWorkApp,
    request: []const u8,
    request_sent: bool = false,
    finished_zero_started: ?Io.Timestamp = null,

    fn init(self: *WakeWorkReader, io: Io, app: *const WakeWorkApp, request: []const u8) void {
        self.reader = .{
            .vtable = &.{ .stream = stream, .readVec = readVec },
            .buffer = &.{},
            .seek = 0,
            .end = 0,
        };
        self.io = io;
        self.app = app;
        self.request = request;
        self.request_sent = false;
        self.finished_zero_started = null;
    }

    fn stream(_: *Io.Reader, _: *Io.Writer, _: Io.Limit) Io.Reader.StreamError!usize {
        return 0;
    }

    fn readVec(reader: *Io.Reader, data: [][]u8) Io.Reader.Error!usize {
        const self: *WakeWorkReader = @alignCast(@fieldParentPtr("reader", reader));
        if (!self.request_sent) {
            self.request_sent = true;
            std.debug.assert(self.request.len <= data[0].len);
            @memcpy(data[0][0..self.request.len], self.request);
            return self.request.len;
        }
        if (!self.app.finished) return 0;
        const current: Io.Timestamp = .now(self.io, .awake);
        const began = self.finished_zero_started orelse {
            self.finished_zero_started = current;
            return 0;
        };
        if (began.durationTo(current).nanoseconds < 40 * std.time.ns_per_ms) return 0;
        return error.EndOfStream;
    }
};

const Server = struct {
    io: Io,
    listener: *Io.net.Server,
    handler: Handler,
    result: ?anyerror = null,

    fn run(self: *Server) void {
        const stream = self.listener.accept(self.io) catch |err| {
            self.result = err;
            return;
        };
        defer stream.close(self.io);

        var read_buffer: [4096]u8 = undefined;
        var write_buffer: [4096]u8 = undefined;
        engine.serve(self.io, stream, self.handler, .{
            .allocator = testing.allocator,
            .read_buffer = &read_buffer,
            .write_buffer = &write_buffer,
            .max_streams = 4,
            .common = .{ .body_bytes = 1024 },
        }) catch |err| {
            self.result = err;
        };
    }
};

const Harness = struct {
    io: Io,
    listener: Io.net.Server,
    address: Io.net.IpAddress,
    app: TestApp = .{},
    server: Server,
    thread: std.Thread,

    fn init(self: *Harness) !void {
        try self.initWith(.{});
    }

    fn initWith(self: *Harness, app: TestApp) !void {
        self.io = testing.io;
        self.app = app;
        const address: Io.net.IpAddress = try .parseLiteral("127.0.0.1:0");
        self.listener = try address.listen(self.io, .{
            .mode = .stream,
            .reuse_address = true,
        });
        self.address = address;
        self.address.setPort(self.listener.socket.address.getPort());
        self.server = .{
            .io = self.io,
            .listener = &self.listener,
            .handler = self.app.handler(),
        };
        self.thread = try .spawn(.{}, Server.run, .{&self.server});
    }

    fn deinit(self: *Harness) void {
        self.thread.join();
        self.listener.deinit(self.io);
        if (self.server.result) |err| {
            std.debug.panic("server failed: {s}", .{@errorName(err)});
        }
        self.* = undefined;
    }

    fn connect(self: *Harness) !Io.net.Stream {
        return self.address.connect(self.io, .{ .mode = .stream });
    }
};

const request_fields = [_]http.Header{
    .{ .name = ":method", .value = "GET" },
    .{ .name = ":scheme", .value = "http" },
    .{ .name = ":authority", .value = "example.com" },
    .{ .name = ":path", .value = "/" },
};

fn flush(session: *http.h2.Session, w: *Io.Writer) !void {
    var out: [4096]u8 = undefined;
    while (true) {
        const n = session.send(&out);
        if (n == 0) break;
        try w.writeAll(out[0..n]);
    }
    try w.flush();
}

fn nextEvent(session: *http.h2.Session, r: *Io.Reader) !?http.h2.session.Event {
    while (true) {
        if (try session.nextEvent(testing.allocator)) |event| return event;
        var read_buffer: [4096]u8 = undefined;
        var vecs: [1][]u8 = .{&read_buffer};
        const n = r.readVec(&vecs) catch |err| switch (err) {
            error.EndOfStream => return null,
            error.ReadFailed => return err,
        };
        if (n == 0) return null;
        _ = session.receive(read_buffer[0..n]);
    }
}

fn handshake(session: *http.h2.Session, r: *Io.Reader, w: *Io.Writer) !void {
    while (!session.settings_received) {
        const event = try nextEvent(session, r) orelse return error.EndOfStream;
        switch (event) {
            .settings => try flush(session, w),
            .connection_error => return error.ConnectionError,
            else => {},
        }
    }
}

fn expectBufferedHellos(client: *http.h2.Session, response: []const u8, expected: usize) !void {
    try testing.expectEqual(response.len, client.receive(response));
    var response_count: usize = 0;
    var data_count: usize = 0;
    while (data_count < expected) {
        const event = try client.nextEvent(testing.allocator) orelse return error.EndOfStream;
        switch (event) {
            .response => |head| {
                try testing.expectEqual(@as(u16, 200), head.head.status.code());
                response_count += 1;
            },
            .data => |data| {
                try testing.expectEqualStrings("hello", data.bytes);
                data_count += 1;
            },
            .connection_error => return error.ConnectionError,
            else => {},
        }
    }
    try testing.expectEqual(expected, response_count);
}

test "the direct engine serves a request over a socket" {
    var harness: Harness = undefined;
    try harness.init();
    defer harness.deinit();

    const stream = try harness.connect();
    defer stream.close(harness.io);

    var reader = stream.reader(harness.io, &.{});
    var write_buffer: [4096]u8 = undefined;
    var writer = stream.writer(harness.io, &write_buffer);
    const r = &reader.interface;
    const w = &writer.interface;

    var session: http.h2.Session = try .init(testing.allocator, .{
        .role = .client,
        .max_streams = 4,
    });
    defer session.deinit(testing.allocator);

    try flush(&session, w);
    try handshake(&session, r, w);

    _ = try session.submitRequest(testing.allocator, &request_fields, true);
    try flush(&session, w);

    var response_seen = false;
    var data_seen = false;
    while (!data_seen) {
        const event = try nextEvent(&session, r) orelse return error.EndOfStream;
        switch (event) {
            .response => |response| {
                try testing.expectEqual(@as(u16, 200), response.head.status.code());
                response_seen = true;
            },
            .data => |data| {
                try testing.expectEqualStrings("hello", data.bytes);
                try testing.expect(data.end_stream);
                data_seen = true;
            },
            .settings => try flush(&session, w),
            .connection_error => return error.ConnectionError,
            else => {},
        }
    }

    try testing.expect(response_seen);
    try testing.expectEqual(@as(usize, 1), harness.app.seen);
}

test "the direct engine sends a trailer section after the body" {
    var harness: Harness = undefined;
    try harness.initWith(.{
        .trailers = &.{.{ .name = "grpc-status", .value = "0" }},
    });
    defer harness.deinit();

    const stream = try harness.connect();
    defer stream.close(harness.io);

    var reader = stream.reader(harness.io, &.{});
    var write_buffer: [4096]u8 = undefined;
    var writer = stream.writer(harness.io, &write_buffer);
    const r = &reader.interface;
    const w = &writer.interface;

    var session: http.h2.Session = try .init(testing.allocator, .{
        .role = .client,
        .max_streams = 4,
    });
    defer session.deinit(testing.allocator);

    try flush(&session, w);
    try handshake(&session, r, w);

    _ = try session.submitRequest(testing.allocator, &request_fields, true);
    try flush(&session, w);

    // The body must not carry END_STREAM: the trailer section follows it.
    var response_seen = false;
    var data_seen = false;
    var trailers_seen = false;
    while (!trailers_seen) {
        const event = try nextEvent(&session, r) orelse return error.EndOfStream;
        switch (event) {
            .response => |response| {
                try testing.expectEqual(@as(u16, 200), response.head.status.code());
                try testing.expect(!response.end_stream);
                response_seen = true;
            },
            .data => |data| {
                try testing.expectEqualStrings("hello", data.bytes);
                try testing.expect(!data.end_stream);
                data_seen = true;
            },
            .trailers => |trailers| {
                try testing.expectEqualStrings("0", trailers.headers.get("grpc-status").?);
                trailers_seen = true;
            },
            .settings => try flush(&session, w),
            .connection_error => return error.ConnectionError,
            else => {},
        }
    }

    try testing.expect(response_seen);
    try testing.expect(data_seen);
}

test "direct rejects overlapping buffers before it sends SETTINGS (RFC 9113 §3.4)" {
    var storage: [256]u8 = undefined;
    const scratch = storage[64..128];
    const separate = storage[128..];
    var app: TestApp = .{};
    for ([_]struct { []u8, []u8 }{
        .{ separate, scratch }, // Equal writer and scratch.
        .{ separate, storage[0..65] }, // One byte on the left.
        .{ separate, storage[127..128] }, // One byte on the right.
        .{ scratch, separate }, // Reader and scratch.
        .{ separate, storage[192..] }, // Reader and writer.
    }) |buffers| {
        const input, const output = buffers;
        var reader: Io.Reader = .fixed(input);
        reader.tossBuffered(); // Even an empty reader can refill its buffer.
        var sink: Io.Writer.Discarding = .init(output);
        try testing.expectError(error.OverlappingBuffers, engine.serveIo(
            testing.io,
            &reader,
            &sink.writer,
            app.handler(),
            .{ .allocator = testing.allocator, .read_buffer = scratch, .write_buffer = &.{} },
        ));
        try testing.expectEqual(0, sink.fullCount());
    }
}

test "direct accepts adjacent and empty I/O buffers (RFC 9113 §3.4)" {
    var storage: [256]u8 = undefined;
    const scratch = storage[64..128];
    // An empty slice points inside the scratch area but owns no bytes.
    const empty = storage[65..65];
    var app: TestApp = .{};
    for ([_]struct { []u8, []u8 }{
        .{ storage[0..64], storage[128..] },
        .{ empty, empty },
    }) |buffers| {
        const input, const output = buffers;
        var reader: Io.Reader = .fixed(input);
        reader.tossBuffered();
        var sink: Io.Writer.Discarding = .init(output);
        try engine.serveIo(testing.io, &reader, &sink.writer, app.handler(), .{
            .allocator = testing.allocator,
            .read_buffer = scratch,
            .write_buffer = scratch, // `serveIo` only uses the supplied writer.
        });
        try testing.expect(sink.fullCount() > 0);
        try testing.expectError(error.NoBuffer, engine.serveIo(
            testing.io,
            &reader,
            &sink.writer,
            app.handler(),
            .{ .allocator = testing.allocator, .read_buffer = empty, .write_buffer = &.{} },
        ));
    }
}

test "a zero read in a split request head is not EOF" {
    var client: http.h2.Session = try .init(testing.allocator, .{
        .role = .client,
        .max_streams = 4,
    });
    defer client.deinit(testing.allocator);

    var request_storage: [4096]u8 = undefined;
    var request_writer: Io.Writer = .fixed(&request_storage);
    try flush(&client, &request_writer);
    _ = try client.submitRequest(testing.allocator, &request_fields, true);
    try flush(&client, &request_writer);
    const request = request_writer.buffered();
    try testing.expect(request.len > 1);

    const records = [_][]const u8{
        request[0 .. request.len - 1],
        request[request.len - 1 ..],
    };
    var source: SplitReader = undefined;
    source.init(&records);
    var response_storage: [4096]u8 = undefined;
    var response_writer: Io.Writer = .fixed(&response_storage);
    var read_buffer: [16 * 1024]u8 = undefined;
    var app: TestApp = .{};
    try engine.serveIo(testing.io, &source.reader, &response_writer, app.handler(), .{
        .allocator = testing.allocator,
        .read_buffer = &read_buffer,
        .write_buffer = &.{},
        .max_streams = 4,
        .common = .{ .body_bytes = 1024 },
    });

    try testing.expectEqual(1, source.zero_reads);
    try testing.expectEqual(1, app.seen);

    try expectBufferedHellos(&client, response_writer.buffered(), 1);
}

test "empty zero reads do not end a split head" {
    var client: http.h2.Session = try .init(testing.allocator, .{
        .role = .client,
        .max_streams = 4,
    });
    defer client.deinit(testing.allocator);

    var request_storage: [4096]u8 = undefined;
    var request_writer: Io.Writer = .fixed(&request_storage);
    try flush(&client, &request_writer);
    _ = try client.submitRequest(testing.allocator, &request_fields, true);
    try flush(&client, &request_writer);
    const request = request_writer.buffered();
    try testing.expect(request.len > 1);

    const records = [_][]const u8{
        request[0 .. request.len - 1],
        "",
        "",
        "",
        request[request.len - 1 ..],
    };
    var source: SplitReader = undefined;
    source.init(&records);
    var response_storage: [4096]u8 = undefined;
    var response_writer: Io.Writer = .fixed(&response_storage);
    var read_buffer: [16 * 1024]u8 = undefined;
    var app: TestApp = .{};
    try engine.serveIo(testing.io, &source.reader, &response_writer, app.handler(), .{
        .allocator = testing.allocator,
        .read_buffer = &read_buffer,
        .write_buffer = &.{},
        .max_streams = 4,
        .common = .{ .body_bytes = 1024 },
    });

    try testing.expectEqual(records.len, source.record_index);
    try testing.expectEqual(4, source.zero_reads);
    try testing.expectEqual(1, app.seen);
    try expectBufferedHellos(&client, response_writer.buffered(), 1);
}

test "a reader that returns zero forever stalls" {
    var source: StalledReader = undefined;
    source.init();
    var response_storage: [4096]u8 = undefined;
    var response_writer: Io.Writer = .fixed(&response_storage);
    var read_buffer: [16 * 1024]u8 = undefined;
    var app: TestApp = .{};

    try testing.expectError(error.ReaderStalled, engine.serveIo(
        testing.io,
        &source.reader,
        &response_writer,
        app.handler(),
        .{
            .allocator = testing.allocator,
            .read_buffer = &read_buffer,
            .write_buffer = &.{},
            .max_streams = 4,
            .common = .{ .body_bytes = 1024 },
            .stall_timeout = .fromMilliseconds(1),
        },
    ));
    try testing.expect(source.reads > 0);
    try testing.expectEqual(0, app.seen);
}

test "wait_fd limits the empty-read delay to the remaining stall budget" {
    const address: Io.net.IpAddress = try .parseLiteral("127.0.0.1:0");
    var listener = try address.listen(testing.io, .{ .mode = .stream, .reuse_address = true });
    defer listener.deinit(testing.io);
    var client_address = address;
    client_address.setPort(listener.socket.address.getPort());
    const client_stream = try client_address.connect(testing.io, .{ .mode = .stream });
    defer client_stream.close(testing.io);
    const server_stream = try listener.accept(testing.io);
    defer server_stream.close(testing.io);

    var source: StalledReader = undefined;
    source.init();
    var response_storage: [4096]u8 = undefined;
    var response_writer: Io.Writer = .fixed(&response_storage);
    var read_buffer: [16 * 1024]u8 = undefined;
    var app: TestApp = .{};
    try testing.expectError(error.ReaderStalled, engine.serveIo(
        testing.io,
        &source.reader,
        &response_writer,
        app.handler(),
        .{
            .allocator = testing.allocator,
            .read_buffer = &read_buffer,
            .write_buffer = &.{},
            .max_streams = 4,
            .common = .{ .body_bytes = 1024 },
            .wait_fd = .init(server_stream.socket.handle),
            .stall_timeout = .fromMilliseconds(5),
        },
    ));
    try testing.expectEqual(1, source.reads);
}

/// Hold one read until cancellation or an explicit reply. The last write to
/// the borrowed destination must precede the return from `serveIo`.
const HeldRead = struct {
    reader: Io.Reader,
    started: Io.Event = .unset,
    reply_ready: Io.Event = .unset,
    reply: []const u8 = &.{},
    canceled: bool = false,
    reads: usize = 0,

    fn init(request: []u8) HeldRead {
        return .{ .reader = .{
            .buffer = request,
            .seek = 0,
            .end = request.len,
            .vtable = &.{ .stream = stream, .readVec = readVec },
        } };
    }

    fn stream(_: *Io.Reader, _: *Io.Writer, _: Io.Limit) Io.Reader.StreamError!usize {
        unreachable;
    }

    fn readVec(r: *Io.Reader, data: [][]u8) Io.Reader.Error!usize {
        const self: *HeldRead = @alignCast(@fieldParentPtr("reader", r));
        self.reads += 1;
        if (self.reads != 1) return error.ReadFailed;
        self.started.set(testing.io);
        self.reply_ready.waitTimeout(testing.io, testTimeout()) catch |err| {
            self.canceled = err == error.Canceled;
            data[0][0] = 0xa5;
            return error.ReadFailed;
        };
        @memcpy(data[0][0..self.reply.len], self.reply);
        return self.reply.len;
    }
};

fn testTimeout() Io.Timeout {
    return .{ .duration = .{ .raw = .fromSeconds(3), .clock = .awake } };
}

test "two handler wakes retain one read and cancellation joins it (RFC 9113 §6.1)" {
    const io = testing.io;
    var client: http.h2.Session = try .init(testing.allocator, .{ .role = .client });
    defer client.deinit(testing.allocator);
    _ = try client.submitRequest(testing.allocator, &request_fields, false);
    var request: [1024]u8 = undefined;
    const len = client.send(&request);
    var reader: HeldRead = .init(request[0..len]);
    const address: Io.net.IpAddress = try .parseLiteral("127.0.0.1:0");
    var listener = try address.listen(io, .{ .mode = .stream });
    defer listener.deinit(io);
    const socket = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer socket.close(io);
    const peer = try listener.accept(io);
    defer peer.close(io);

    var two_wakes: Io.Event = .unset;
    var app: BodyPumpApp = .{ .storage = &.{}, .two_wakes = &two_wakes };
    var read_buffer: [1024]u8 = undefined;
    var response: [1024]u8 = undefined;
    var writer: Io.Writer = .fixed(&response);
    var serving = try io.concurrent(engine.serveIo, .{
        io, &reader.reader, &writer, app.handler(),
        .{
            .allocator = testing.allocator,
            .read_buffer = &read_buffer,
            .write_buffer = &.{},
            .max_streams = 4,
            .body_mode = .stream,
            .wait_fd = .init(peer.socket.handle),
        },
    });
    errdefer serving.cancel(io) catch |err| {
        _ = @errorName(err);
    };
    try reader.started.waitTimeout(io, testTimeout());
    try two_wakes.waitTimeout(io, testTimeout());
    try testing.expectError(error.Canceled, serving.cancel(io));
    try testing.expectEqual(1, reader.reads);
    try testing.expect(reader.canceled);
    try testing.expectEqual(0xa5, read_buffer[0]);
}

test "direct timeouts cancel a silent read without wait_fd (RFC 9113 §6.1, §6.2)" {
    const gpa = testing.allocator;
    var client: http.h2.Session = try .init(gpa, .{ .role = .client });
    defer client.deinit(gpa);
    _ = try client.submitRequest(gpa, &request_fields, false);
    var request: [1024]u8 = undefined;
    const len = client.send(&request);
    const limit: Io.Duration = .fromMilliseconds(100);
    var read_buffer: [1024]u8 = undefined;
    var response: [1024]u8 = undefined;
    for ([_]enum { idle, total, head, body }{ .idle, .total, .head, .body }) |kind| {
        // Only the head case stops short of a complete field block. The
        // others hold an active request open without a byte of DATA.
        const end = if (kind == .head) len - 1 else len;
        var reader: HeldRead = .init(request[0..end]);
        var writer: Io.Writer = .fixed(&response);
        var app: TestApp = .{};
        try testing.expectError(error.Timeout, engine.serveIo(
            testing.io,
            &reader.reader,
            &writer,
            app.handler(),
            .{
                .allocator = gpa,
                .read_buffer = &read_buffer,
                .write_buffer = &.{},
                .max_streams = 4,
                .idle_timeout = if (kind == .idle) limit else .zero,
                .total_timeout = if (kind == .total) limit else .zero,
                .head_timeout = if (kind == .head) limit else .zero,
                .body_timeout = if (kind == .body) limit else .zero,
            },
        ));
        try testing.expectEqual(1, reader.reads);
        try testing.expect(reader.canceled);
        try testing.expectEqual(0, app.seen);
    }
}

/// Only a read advances the awake clock. Real workers still run the read and
/// write tasks, but scheduler latency cannot change their completion times.
const TimedInput = struct {
    const Part = struct { at_ms: u32, bytes: []const u8 };

    threaded: Io.Threaded,
    vtable: Io.VTable = undefined,
    elapsed_ms: std.atomic.Value(u32) = .init(0),

    reader: Io.Reader = .{
        .vtable = &.{ .stream = stream, .readVec = readVec },
        .buffer = &.{},
        .seek = 0,
        .end = 0,
    },
    parts: []const Part,

    fn init(parts: []const Part) TimedInput {
        return .{ .threaded = .init(testing.allocator, .{}), .parts = parts };
    }

    fn deinit(self: *TimedInput) void {
        self.threaded.deinit();
        self.* = undefined;
    }

    fn io(self: *TimedInput) Io {
        var result = self.threaded.io();
        self.vtable = result.vtable.*;
        self.vtable.now = now;
        self.vtable.futexWait = waitForTask;
        result.vtable = &self.vtable;
        return result;
    }

    fn now(userdata: ?*anyopaque, clock: Io.Clock) Io.Timestamp {
        std.debug.assert(clock == .awake);
        const threaded: *Io.Threaded = @ptrCast(@alignCast(userdata));
        const self: *TimedInput = @alignCast(@fieldParentPtr("threaded", threaded));
        return .fromNanoseconds(@as(i96, self.elapsed_ms.load(.acquire)) * std.time.ns_per_ms);
    }

    fn waitForTask(
        userdata: ?*anyopaque,
        ptr: *const u32,
        expected: u32,
        _: Io.Timeout,
    ) Io.Cancelable!void {
        // Every scripted operation completes. Never pass a simulated absolute
        // deadline to the host clock. The engine checks it after the read.
        const threaded: *Io.Threaded = @ptrCast(@alignCast(userdata));
        try threaded.io().futexWait(u32, ptr, expected);
    }

    fn stream(_: *Io.Reader, _: *Io.Writer, _: Io.Limit) Io.Reader.StreamError!usize {
        unreachable;
    }

    fn readVec(r: *Io.Reader, data: [][]u8) Io.Reader.Error!usize {
        const self: *TimedInput = @alignCast(@fieldParentPtr("reader", r));
        if (self.parts.len == 0) return error.EndOfStream;
        const part = self.parts[0];
        self.parts = self.parts[1..];
        self.elapsed_ms.store(part.at_ms, .release);
        @memcpy(data[0][0..part.bytes.len], part.bytes);
        return part.bytes.len;
    }
};

test "direct body timeout starts after the head read (RFC 9113 §6.1, §6.2)" {
    const gpa = testing.allocator;
    var client: http.h2.Session = try .init(gpa, .{ .role = .client });
    defer client.deinit(gpa);
    const id = try client.submitRequest(gpa, &request_fields, false);
    var head: [1024]u8 = undefined;
    const head_len = client.send(&head);
    _ = try client.submitData(gpa, id, "body", true);
    var body: [128]u8 = undefined;
    const body_len = client.send(&body);
    // The body would already be late if the driver used its pre-read clock.
    var reader: TimedInput = .init(&.{
        .{ .at_ms = 200, .bytes = head[0..head_len] },
        .{ .at_ms = 299, .bytes = body[0..body_len] },
    });
    defer reader.deinit();
    var response: [1024]u8 = undefined;
    var writer: Io.Writer = .fixed(&response);
    var read_buffer: [1024]u8 = undefined;
    var app: TestApp = .{};
    try engine.serveIo(reader.io(), &reader.reader, &writer, app.handler(), .{
        .allocator = gpa,
        .read_buffer = &read_buffer,
        .write_buffer = &.{},
        .max_streams = 4,
        .body_timeout = .fromMilliseconds(100),
    });
    try expectBufferedHellos(&client, writer.buffered(), 1);
}

test "input progress resets idle but not total (RFC 9113 §3.4)" {
    const gpa = testing.allocator;
    var client: http.h2.Session = try .init(gpa, .{ .role = .client });
    defer client.deinit(gpa);
    _ = try client.submitRequest(gpa, &request_fields, true);
    var request: [1024]u8 = undefined;
    const len = client.send(&request);
    const parts = [_]TimedInput.Part{
        .{ .at_ms = 100, .bytes = request[0..1] },
        .{ .at_ms = 200, .bytes = request[1..2] },
        .{ .at_ms = 300, .bytes = request[2..len] },
    };
    for ([_]Io.Duration{ .zero, .fromMilliseconds(250) }) |total| {
        var reader: TimedInput = .init(&parts);
        defer reader.deinit();
        var response: [1024]u8 = undefined;
        var writer: Io.Writer = .fixed(&response);
        var read_buffer: [1024]u8 = undefined;
        var app: TestApp = .{};
        const result = engine.serveIo(reader.io(), &reader.reader, &writer, app.handler(), .{
            .allocator = gpa,
            .read_buffer = &read_buffer,
            .write_buffer = &.{},
            .max_streams = 4,
            .idle_timeout = .fromMilliseconds(200),
            .total_timeout = total,
        });
        try testing.expectEqual(0, reader.parts.len);
        if (total.nanoseconds == 0) {
            try result;
            try testing.expectEqual(1, app.seen);
        } else {
            try testing.expectError(error.Timeout, result);
            try testing.expectEqual(0, app.seen);
        }
    }
}

const HeldWrite = struct {
    writer: Io.Writer,
    stop: ?*engine.Drain = null,
    canceled: bool = false,
    calls: usize = 0,

    fn drain(w: *Io.Writer, data: []const []const u8, _: usize) Io.Writer.Error!usize {
        const self: *HeldWrite = @alignCast(@fieldParentPtr("writer", w));
        self.calls += 1;
        if (self.stop) |stop| stop.requestStop(testing.io);
        var block: Io.Event = .unset;
        block.waitTimeout(testing.io, testTimeout()) catch |err| {
            // The writer still owns the borrowed bytes until cancellation returns.
            std.debug.assert(w.end != 0 or data[0].len != 0);
            self.canceled = err == error.Canceled;
            return error.WriteFailed;
        };
        unreachable;
    }
};

test "the total deadline cancels a blocked SETTINGS write or flush (RFC 9113 §3.4)" {
    var storage: [1024]u8 = undefined;
    for ([_][]u8{ &.{}, &storage }) |buffer| {
        // No buffer blocks in writeAll. A buffer holds all of SETTINGS and
        // blocks only in flush. Neither path can reach the next read.
        var sink: HeldWrite = .{ .writer = .{
            .buffer = buffer,
            .vtable = &.{ .drain = HeldWrite.drain },
        } };
        var reader: Io.Reader = .fixed("");
        var read_buffer: [1024]u8 = undefined;
        var app: TestApp = .{};
        try testing.expectError(error.Timeout, engine.serveIo(
            testing.io,
            &reader,
            &sink.writer,
            app.handler(),
            .{
                .allocator = testing.allocator,
                .read_buffer = &read_buffer,
                .write_buffer = &.{},
                .max_streams = 4,
                .total_timeout = .fromMilliseconds(100),
            },
        ));
        try testing.expectEqual(1, sink.calls);
        try testing.expect(sink.canceled);
    }
}

/// The peer withholds its CONTINUATION and DATA until the GOAWAY flush.
const DrainOutput = struct {
    writer: Io.Writer,
    peer: *HeldRead,

    fn onFlush(w: *Io.Writer) Io.Writer.Error!void {
        const self: *DrainOutput = @alignCast(@fieldParentPtr("writer", w));
        if (findFrame(w.buffered(), .goaway) != null) self.peer.reply_ready.set(testing.io);
    }
};

test "one stop wakes idle and active reads and refuses a late stream (RFC 9113 §6.8)" {
    const io = testing.io;
    const gpa = testing.allocator;
    const frame = http.h2.frame;
    var signal: engine.Drain = .init;
    var client: http.h2.Session = try .init(gpa, .{ .role = .client });
    defer client.deinit(gpa);

    // The initial HEADERS opens stream 1, but the engine has no handler slot
    // for it until CONTINUATION completes the block (RFC 9113 §5.1, §6.10).
    var initial: [1024]u8 = undefined;
    const preface = client.send(&initial);
    const first = try client.submitRequest(gpa, &request_fields, false);
    var encoded: [512]u8 = undefined;
    const len = client.send(&encoded);
    var start: frame.Writer = .init(initial[preface..]);
    try start.begin(.headers, 0, first);
    try start.bytes(encoded[9 .. len - 1]);
    start.end();
    var rest: [1024]u8 = undefined;
    var end: frame.Writer = .init(&rest);
    try end.begin(.continuation, frame.flags.end_headers, first);
    try end.byte(encoded[len - 1]);
    end.end();
    const late = try client.submitRequest(gpa, &request_fields, true);
    _ = try client.submitData(gpa, first, "body", true);
    const tail = client.send(rest[end.written().len..]);
    try testing.expect(!client.hasPendingOutput());

    var idle: HeldRead = .init(&.{});
    var idle_app: TestApp = .{};
    var idle_in: [1024]u8 = undefined;
    var idle_out: [1024]u8 = undefined;
    var idle_writer: Io.Writer = .fixed(&idle_out);
    var idle_task = try io.concurrent(engine.serveIo, .{
        io,
        &idle.reader,
        &idle_writer,
        idle_app.handler(),
        .{ .allocator = gpa, .read_buffer = &idle_in, .write_buffer = &.{}, .drain = &signal },
    });
    errdefer idle_task.cancel(io) catch |err| {
        _ = @errorName(err);
    };
    try idle.started.waitTimeout(io, testTimeout());

    var active: HeldRead = .init(initial[0 .. preface + start.written().len]);
    active.reply = rest[0 .. end.written().len + tail];
    var app: TestApp = .{};
    var input: [1024]u8 = undefined;
    var output: [1024]u8 = undefined;
    var sink: DrainOutput = .{
        .writer = .{
            .vtable = &.{ .drain = Io.Writer.fixedDrain, .flush = DrainOutput.onFlush },
            .buffer = &output,
        },
        .peer = &active,
    };
    var serving = try io.concurrent(engine.serveIo, .{
        io,
        &active.reader,
        &sink.writer,
        app.handler(),
        .{ .allocator = gpa, .read_buffer = &input, .write_buffer = &.{}, .drain = &signal },
    });
    errdefer serving.cancel(io) catch |err| {
        _ = @errorName(err);
    };
    try active.started.waitTimeout(io, testTimeout());
    signal.requestStop(io);
    try idle_task.await(io);
    try serving.await(io);

    try testing.expect(idle.canceled);
    try testing.expectEqual(0xa5, idle_in[0]);
    const idle_goaway = findFrame(idle_writer.buffered(), .goaway) orelse return error.NoGoaway;
    try testing.expectEqual(0, std.mem.readInt(u64, idle_goaway[0..8], .big));
    try testing.expectEqual(1, active.reads);
    try testing.expectEqual(1, app.seen);
    const bytes = sink.writer.buffered();
    try testing.expectEqual(bytes.len, client.receive(bytes));
    var goaway = false;
    var refused = false;
    var complete = false;
    while (try client.nextEvent(gpa)) |event| switch (event) {
        .goaway => |stop| {
            try testing.expect(!goaway);
            try testing.expectEqual(.no_error, stop.code);
            try testing.expectEqual(first, stop.last_stream_id);
            goaway = true;
        },
        .reset => |reset| {
            try testing.expect(goaway and !refused);
            try testing.expectEqual(late, reset.stream_id);
            try testing.expectEqual(.refused_stream, reset.code);
            refused = true;
        },
        .data => |data| {
            try testing.expect(goaway and data.end_stream);
            try testing.expectEqual(first, data.stream_id);
            try testing.expectEqualStrings("hello", data.bytes);
            complete = true;
        },
        .connection_error => return error.ConnectionError,
        else => {},
    };
    try testing.expect(goaway and refused and complete);
}

test "a drain bounds a write already in progress and a blocked GOAWAY flush (RFC 9113 §6.8)" {
    var storage: [1024]u8 = undefined;
    for ([_][]u8{ &.{}, &storage }) |buffer| {
        var signal: engine.Drain = .init;
        // In the first case the writer requests a stop from inside writeAll.
        // In the second, SETTINGS and GOAWAY are in a single blocked flush.
        if (buffer.len != 0) signal.requestStop(testing.io);
        var sink: HeldWrite = .{
            .writer = .{ .buffer = buffer, .vtable = &.{ .drain = HeldWrite.drain } },
            .stop = &signal,
        };
        var reader: Io.Reader = .fixed("");
        var read_buffer: [1024]u8 = undefined;
        var app: TestApp = .{};
        try testing.expectError(error.Timeout, engine.serveIo(
            testing.io,
            &reader,
            &sink.writer,
            app.handler(),
            .{
                .allocator = testing.allocator,
                .read_buffer = &read_buffer,
                .write_buffer = &.{},
                .drain = &signal,
                .drain_timeout = .fromMilliseconds(500),
            },
        ));
        try testing.expectEqual(1, sink.calls);
        try testing.expect(sink.canceled);
        if (buffer.len != 0) try testing.expect(findFrame(sink.writer.buffered(), .goaway) != null);
    }
}

test "a second stop cannot restart the drain clock (RFC 9113 §6.8)" {
    var input: TimedInput = .init(&.{});
    defer input.deinit();
    const io = input.io();
    var signal: engine.Drain = .init;
    signal.requestStop(io);
    input.elapsed_ms.store(5000, .release);
    signal.requestStop(io);
    var read_buffer: [1024]u8 = undefined;
    var output: [1024]u8 = undefined;
    var writer: Io.Writer = .fixed(&output);
    var app: TestApp = .{};
    const result = engine.serveIo(io, &input.reader, &writer, app.handler(), .{
        .allocator = testing.allocator,
        .read_buffer = &read_buffer,
        .write_buffer = &.{},
        .drain = &signal,
    });
    try testing.expectError(error.Timeout, result);
    try testing.expectEqual(0, writer.end);
}

test "drain expiry and cancellation both join the active read (RFC 9113 §6.8)" {
    const io = testing.io;
    const gpa = testing.allocator;
    var client: http.h2.Session = try .init(gpa, .{ .role = .client });
    defer client.deinit(gpa);
    _ = try client.submitRequest(gpa, &request_fields, false);
    var request: [1024]u8 = undefined;
    const len = client.send(&request);
    for ([_]bool{ false, true }) |cancel| {
        var signal: engine.Drain = .init;
        var reader: HeldRead = .init(request[0..len]);
        var app: TestApp = .{};
        var input: [1024]u8 = undefined;
        var output: [1024]u8 = undefined;
        var writer: Io.Writer = .fixed(&output);
        var serving = try io.concurrent(engine.serveIo, .{
            io, &reader.reader, &writer, app.handler(),
            .{
                .allocator = gpa,
                .read_buffer = &input,
                .write_buffer = &.{},
                .drain = &signal,
                .drain_timeout = .fromMilliseconds(200),
            },
        });
        errdefer serving.cancel(io) catch |err| {
            _ = @errorName(err);
        };
        try reader.started.waitTimeout(io, testTimeout());
        if (cancel) {
            try testing.expectError(error.Canceled, serving.cancel(io));
        } else {
            signal.requestStop(io);
            try testing.expectError(error.Timeout, serving.await(io));
        }
        try testing.expectEqual(1, reader.reads);
        try testing.expect(reader.canceled);
        try testing.expectEqual(0xa5, input[0]);
        try testing.expectEqual(0, signal.waiters.len());
    }
}

test "direct run joins a pending accept on stop without a watcher task" {
    const Probe = struct {
        const Self = @This();

        threaded: Io.Threaded,
        signal: engine.Drain = .init,
        canceled: bool = false,

        fn accept(
            userdata: ?*anyopaque,
            _: Io.net.Socket.Handle,
            _: Io.net.Server.AcceptOptions,
        ) Io.net.Server.AcceptError!Io.net.Socket {
            const threaded: *Io.Threaded = @ptrCast(@alignCast(userdata));
            const self: *Self = @alignCast(@fieldParentPtr("threaded", threaded));
            const io = threaded.io();
            self.signal.requestStop(io);
            var block: Io.Event = .unset;
            block.waitTimeout(io, testTimeout()) catch |err| {
                self.canceled = err == error.Canceled;
                return error.Canceled;
            };
            unreachable;
        }
    };
    var probe: Probe = .{
        .threaded = .init(testing.allocator, .{ .concurrent_limit = .limited(1) }),
    };
    defer probe.threaded.deinit();
    var io = probe.threaded.io();
    var vtable = io.vtable.*;
    vtable.netAccept = Probe.accept;
    io.vtable = &vtable;
    const address: Io.net.IpAddress = try .parseLiteral("127.0.0.1:0");
    var listener = try address.listen(io, .{ .mode = .stream });
    defer listener.deinit(io);
    var app: TestApp = .{};
    var input: [256]u8 = undefined;
    var output: [256]u8 = undefined;
    try engine.run(io, &listener, app.handler(), .{
        .allocator = testing.allocator,
        .read_buffer = &input,
        .write_buffer = &output,
        .drain = &probe.signal,
    });
    try testing.expect(probe.canceled);
    try testing.expectEqual(0, probe.signal.waiters.len());
}

test "buffered input is drained before the engine waits on the socket" {
    // The whole request arrives as one TLS-style record: the reader fills its
    // own buffer and returns zero on that turn. The engine's read buffer is
    // smaller than the record, so only a prefix reaches the connection there
    // and the rest waits in `reader.buffer`. A `wait_fd` that never becomes
    // readable again and a handler that re-arms its deadline means a wait
    // entered at that point strands the rest of the request.
    var client: http.h2.Session = try .init(testing.allocator, .{
        .role = .client,
        .max_streams = 4,
    });
    defer client.deinit(testing.allocator);

    var payload: [512]u8 = undefined;
    for (&payload, 0..) |*byte, index| byte.* = 'a' + @as(u8, @intCast(index % 26));

    var request_storage: [8192]u8 = undefined;
    var request_writer: Io.Writer = .fixed(&request_storage);
    try flush(&client, &request_writer);
    const stream_id = try client.submitRequest(testing.allocator, &request_fields, false);
    try flush(&client, &request_writer);
    _ = try client.submitData(testing.allocator, stream_id, &payload, true);
    try flush(&client, &request_writer);
    const request = request_writer.buffered();

    const address: Io.net.IpAddress = try .parseLiteral("127.0.0.1:0");
    var listener = try address.listen(testing.io, .{ .mode = .stream, .reuse_address = true });
    defer listener.deinit(testing.io);
    var client_address = address;
    client_address.setPort(listener.socket.address.getPort());
    // Never write: this socket is only a wait handle, and it stays idle so the
    // poll can add nothing the reader buffer does not already hold.
    const idle_stream = try client_address.connect(testing.io, .{ .mode = .stream });
    defer idle_stream.close(testing.io);
    const wait_stream = try listener.accept(testing.io);
    defer wait_stream.close(testing.io);

    var read_buffer: [32]u8 = undefined;
    var source: PendingRecordReader = undefined;
    source.init(testing.io, request, read_buffer.len, wait_stream.socket.handle);
    var response_storage: [8192]u8 = undefined;
    var response_writer: Io.Writer = .fixed(&response_storage);
    // A tail smaller than the read buffer is what the old loop handed to the
    // transport while the rest of the record was already in hand.
    try testing.expect(request.len % read_buffer.len != 0);
    var app: BodyPumpApp = .{ .storage = &payload };
    try engine.serveIo(testing.io, &source.reader, &response_writer, app.handler(), .{
        .allocator = testing.allocator,
        .read_buffer = &read_buffer,
        .write_buffer = &.{},
        .max_streams = 4,
        .body_mode = .stream,
        .common = .{ .body_bytes = 4096 },
        .wait_fd = .init(wait_stream.socket.handle),
    });

    // A transport read with the record still buffered blocks on a real socket.
    // The handler's wakes cannot fire during it, so the request stalls there.
    try testing.expectEqual(0, source.buffered_reads);

    // The body is the engine's own account of what it read: the handler only
    // answers with the prefix when the engine stops feeding it.
    const response = response_writer.buffered();
    try testing.expectEqual(response.len, client.receive(response));
    var body: [512]u8 = undefined;
    var body_len: usize = 0;
    var response_seen = false;
    var end_seen = false;
    while (!end_seen) {
        const event = try client.nextEvent(testing.allocator) orelse return error.EndOfStream;
        switch (event) {
            .response => |head| {
                try testing.expectEqual(@as(u16, 200), head.head.status.code());
                response_seen = true;
                end_seen = head.end_stream;
            },
            .data => |data| {
                @memcpy(body[body_len..][0..data.bytes.len], data.bytes);
                body_len += data.bytes.len;
                end_seen = data.end_stream;
            },
            .connection_error => return error.ConnectionError,
            else => {},
        }
    }
    try testing.expect(response_seen);
    try testing.expectEqualSlices(u8, &payload, body[0..body_len]);
}

test "bytes between empty reads reset the stall timeout" {
    var client: http.h2.Session = try .init(testing.allocator, .{
        .role = .client,
        .max_streams = 4,
    });
    defer client.deinit(testing.allocator);

    var request_storage: [4096]u8 = undefined;
    var request_writer: Io.Writer = .fixed(&request_storage);
    try flush(&client, &request_writer);
    _ = try client.submitRequest(testing.allocator, &request_fields, true);
    try flush(&client, &request_writer);
    const request = request_writer.buffered();

    const delay_ms = 5;
    var source: TrickleReader = undefined;
    source.init(testing.io, request, .fromMilliseconds(delay_ms));
    var response_storage: [4096]u8 = undefined;
    var response_writer: Io.Writer = .fixed(&response_storage);
    var read_buffer: [16 * 1024]u8 = undefined;
    var app: TestApp = .{};
    try engine.serveIo(testing.io, &source.reader, &response_writer, app.handler(), .{
        .allocator = testing.allocator,
        .read_buffer = &read_buffer,
        .write_buffer = &.{},
        .max_streams = 4,
        .common = .{ .body_bytes = 1024 },
        .stall_timeout = .fromMilliseconds(100),
    });

    try testing.expect(source.zero_reads * delay_ms > 100);
    try testing.expectEqual(1, app.seen);
    try expectBufferedHellos(&client, response_writer.buffered(), 1);
}

test "idle time before an empty read does not start the stall clock" {
    var client: http.h2.Session = try .init(testing.allocator, .{
        .role = .client,
        .max_streams = 4,
    });
    defer client.deinit(testing.allocator);

    var request_storage: [4096]u8 = undefined;
    var request_writer: Io.Writer = .fixed(&request_storage);
    try flush(&client, &request_writer);
    _ = try client.submitRequest(testing.allocator, &request_fields, true);
    try flush(&client, &request_writer);
    const first_len = request_writer.buffered().len;
    _ = try client.submitRequest(testing.allocator, &request_fields, true);
    try flush(&client, &request_writer);
    const request = request_writer.buffered();

    var source: IdleReader = undefined;
    source.init(
        testing.io,
        request[0..first_len],
        request[first_len..],
        .fromMilliseconds(60),
    );
    var response_storage: [4096]u8 = undefined;
    var response_writer: Io.Writer = .fixed(&response_storage);
    var read_buffer: [16 * 1024]u8 = undefined;
    var app: TestApp = .{};
    try engine.serveIo(testing.io, &source.reader, &response_writer, app.handler(), .{
        .allocator = testing.allocator,
        .read_buffer = &read_buffer,
        .write_buffer = &.{},
        .max_streams = 4,
        .common = .{ .body_bytes = 1024 },
        .stall_timeout = .fromMilliseconds(50),
    });

    try testing.expectEqual(2, app.seen);
    try expectBufferedHellos(&client, response_writer.buffered(), 2);
}

test "wake work and output do not extend an empty-read stall" {
    var client: http.h2.Session = try .init(testing.allocator, .{
        .role = .client,
        .max_streams = 4,
    });
    defer client.deinit(testing.allocator);

    var request_storage: [4096]u8 = undefined;
    var request_writer: Io.Writer = .fixed(&request_storage);
    try flush(&client, &request_writer);
    _ = try client.submitRequest(testing.allocator, &request_fields, true);
    try flush(&client, &request_writer);

    var app: WakeWorkApp = .{ .io = testing.io };
    var source: WakeWorkReader = undefined;
    source.init(testing.io, &app, request_writer.buffered());
    var response_storage: [4096]u8 = undefined;
    var response_writer: Io.Writer = .fixed(&response_storage);
    var read_buffer: [16 * 1024]u8 = undefined;
    try engine.serveIo(testing.io, &source.reader, &response_writer, app.handler(), .{
        .allocator = testing.allocator,
        .read_buffer = &read_buffer,
        .write_buffer = &.{},
        .max_streams = 4,
        .body_mode = .stream,
        .common = .{ .body_bytes = 1024 },
        .stall_timeout = .fromMilliseconds(50),
    });

    try testing.expectEqual(1, app.expiries);
    try testing.expect(app.finished);
    try expectBufferedHellos(&client, response_writer.buffered(), 1);
}

test "the engine copies a stack-built trailer section" {
    var harness: Harness = undefined;
    try harness.initWith(.{ .stack_trailers = true });
    defer harness.deinit();

    const stream = try harness.connect();
    defer stream.close(harness.io);

    var reader = stream.reader(harness.io, &.{});
    var write_buffer: [4096]u8 = undefined;
    var writer = stream.writer(harness.io, &write_buffer);
    const r = &reader.interface;
    const w = &writer.interface;

    var session: http.h2.Session = try .init(testing.allocator, .{
        .role = .client,
        .max_streams = 4,
    });
    defer session.deinit(testing.allocator);

    try flush(&session, w);
    try handshake(&session, r, w);

    _ = try session.submitRequest(testing.allocator, &request_fields, true);
    try flush(&session, w);

    var trailers_seen = false;
    while (!trailers_seen) {
        const event = try nextEvent(&session, r) orelse return error.EndOfStream;
        switch (event) {
            .trailers => |trailers| {
                try testing.expectEqualStrings("0", trailers.headers.get("grpc-status").?);
                trailers_seen = true;
            },
            .settings => try flush(&session, w),
            .connection_error => return error.ConnectionError,
            else => {},
        }
    }
}

/// Read with a deadline. The test drives raw frames, so a missing response
/// must fail the test rather than run into the CI job timeout.
fn readSome(r: *Io.Reader, stream: Io.net.Stream, buf: []u8) !usize {
    if (r.bufferedLen() == 0) {
        var fds = [_]std.posix.pollfd{.{
            .fd = stream.socket.handle,
            .events = std.posix.POLL.IN,
            .revents = 0,
        }};
        const ready = try std.posix.poll(&fds, 5_000);
        if (ready == 0) return error.ReadTimedOut;
    }
    var vecs: [1][]u8 = .{buf};
    return r.readVec(&vecs);
}

/// Find one frame by type in an accumulated byte stream. The test reads raw
/// bytes because it sends frames that no conforming client session will emit.
fn findFrame(bytes: []const u8, kind: http.h2.frame.FrameType) ?[]const u8 {
    var off: usize = 0;
    while (off + 9 <= bytes.len) {
        const length = (@as(usize, bytes[off]) << 16) |
            (@as(usize, bytes[off + 1]) << 8) |
            bytes[off + 2];
        if (off + 9 + length > bytes.len) return null;
        if (bytes[off + 3] == @backingInt(kind)) return bytes[off + 9 ..][0..length];
        off += 9 + length;
    }
    return null;
}

test "the nginx2root window sequence ends in a flow-control GOAWAY" {
    var harness: Harness = undefined;
    // Ten bytes of body, but only five bytes of stream credit. The engine
    // sends a prefix and keeps the stream open, which is nginx's state when
    // the reset returns the queued DATA's credit a second time.
    try harness.initWith(.{ .body = "0123456789" });
    defer harness.deinit();

    const stream = try harness.connect();
    defer stream.close(harness.io);

    var reader = stream.reader(harness.io, &.{});
    var write_buffer: [4096]u8 = undefined;
    var writer = stream.writer(harness.io, &write_buffer);
    const r = &reader.interface;
    const w = &writer.interface;

    // A client session only to produce a valid HPACK HEADERS frame. Its own
    // preface and SETTINGS are discarded; the raw client below writes those.
    var encoder: http.h2.Session = try .init(testing.allocator, .{ .role = .client });
    defer encoder.deinit(testing.allocator);
    var enc_out: [512]u8 = undefined;
    while (encoder.send(&enc_out) != 0) {}
    _ = try encoder.submitRequest(testing.allocator, &request_fields, true);
    const headers_len = encoder.send(&enc_out);
    try testing.expect(headers_len > 0);
    try testing.expectEqual(
        @as(u8, @backingInt(http.h2.frame.FrameType.headers)),
        enc_out[3],
    );

    var frame_buf: [32]u8 = undefined;

    try w.writeAll(http.h2.frame.preface);

    // SETTINGS_INITIAL_WINDOW_SIZE = 0: the server can send response headers
    // but no response DATA until the client grants stream credit.
    var settings: http.h2.frame.Writer = .init(&frame_buf);
    try settings.begin(.settings, 0, 0);
    try settings.int(u16, @backingInt(http.h2.frame.SettingId.initial_window_size));
    try settings.int(u32, 0);
    settings.end();
    try w.writeAll(settings.written());

    // Raise the connection send window to its maximum, as the exploit does.
    const raise: u31 = @intCast(http.h2.flow.max_window - 65_535);
    var update: http.h2.frame.Writer = .init(&frame_buf);
    try update.begin(.window_update, 0, 0);
    try update.int(u32, raise);
    update.end();
    try w.writeAll(update.written());

    try w.writeAll(enc_out[0..headers_len]);

    // The server has queued the response head and wants to send five bytes of
    // body but has no stream window. Grant exactly those five bytes: the DATA
    // consumes five from the connection window.
    var stream_update: http.h2.frame.Writer = .init(&frame_buf);
    try stream_update.begin(.window_update, 0, 1);
    try stream_update.int(u32, 5);
    stream_update.end();
    try w.writeAll(stream_update.written());
    try w.flush();

    var collected: std.ArrayList(u8) = .empty;
    defer collected.deinit(testing.allocator);
    var read_buffer: [4096]u8 = undefined;

    // Wait for the body before resetting. The engine must have run the
    // handler and consumed the five bytes of connection credit; only then is
    // the reset the same state nginx was in.
    var data_seen = false;
    while (!data_seen) {
        const n = readSome(r, stream, &read_buffer) catch |err| switch (err) {
            error.EndOfStream => break,
            error.ReadTimedOut => {
                std.debug.print("timed out with {d} response bytes\n", .{collected.items.len});
                return err;
            },
            else => return err,
        };
        if (n == 0) break;
        try collected.appendSlice(testing.allocator, read_buffer[0..n]);
        if (findFrame(collected.items, .data)) |payload| {
            try testing.expectEqualStrings("01234", payload);
            data_seen = true;
        }
    }
    try testing.expect(data_seen);
    try testing.expectEqual(@as(usize, 1), harness.app.seen);

    // Put the connection window back at its maximum. In nginx the reset below
    // then adds the queued DATA's credit a second time.
    var conn_update: http.h2.frame.Writer = .init(&frame_buf);
    try conn_update.begin(.window_update, 0, 0);
    try conn_update.int(u32, 5);
    conn_update.end();
    try w.writeAll(conn_update.written());

    var reset: http.h2.frame.Writer = .init(&frame_buf);
    try reset.begin(.rst_stream, 0, 1);
    try reset.int(u32, @backingInt(http.h2.frame.ErrorCode.cancel));
    reset.end();
    try w.writeAll(reset.written());
    try w.flush();

    // One past the maximum. nginx accepted this after its unsigned check
    // underflowed; this server must answer with GOAWAY(FLOW_CONTROL_ERROR).
    var over: http.h2.frame.Writer = .init(&frame_buf);
    try over.begin(.window_update, 0, 0);
    try over.int(u32, 1);
    over.end();
    try w.writeAll(over.written());
    try w.flush();

    var goaway: ?[]const u8 = null;
    while (goaway == null) {
        const n = readSome(r, stream, &read_buffer) catch |err| switch (err) {
            error.EndOfStream => break,
            error.ReadTimedOut => {
                std.debug.print("timed out with {d} response bytes\n", .{collected.items.len});
                return err;
            },
            else => return err,
        };
        if (n == 0) break;
        try collected.appendSlice(testing.allocator, read_buffer[0..n]);
        goaway = findFrame(collected.items, .goaway);
    }

    const payload = goaway orelse return error.MissingGoAway;
    try testing.expectEqual(
        @as(u32, @backingInt(http.h2.frame.ErrorCode.flow_control_error)),
        std.mem.readInt(u32, payload[4..][0..4], .big),
    );
}
