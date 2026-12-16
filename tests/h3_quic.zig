//! The HTTP/3 driver over a real loopback connection.
//!
//! A server `Engine` and a client `h3.Session` exchange more requests than the
//! server's stream table holds. A slot or table entry that is not released at
//! the end of a request makes the connection stop serving, which is what this
//! test measures. Responses cover repeated writes beyond the send ring, a slow
//! reader, exact bytes from `respond` and its primitive, and cancellation.
//!
//! A watchdog closes the connection after ten seconds. Without the stream
//! release the client's ninth `openStream` blocks on stream credit; the
//! watchdog turns that into a failure instead of a stuck job.
//!
//! `quic-io` is the transport, with the native TLS backend and the public
//! certificate from `baskingspot/tls`. The client trusts it insecurely because
//! this is a loopback test.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const testing = std.testing;

const http = @import("http");
const quic_io = @import("quic-io");

const server_cert = @embedFile("tls_server_crt");
const server_key = @embedFile("tls_server_key");

const limits: quic_io.SizingLimits = .{
    .streams = 16,
    .stream_ring = 16 * 1024,
    .peer_initial = 4,
    .preheat = 4,
};
const Engine = http.h3.engine.quic.Engine(limits);
const ClientEndpoint = quic_io.Endpoint(quic_io.Sizing(limits));

const request_count = 24;
const body = "hello from h3";
const large_body: [4 * limits.stream_ring + 257]u8 = bytes: {
    var bytes: [4 * limits.stream_ring + 257]u8 = undefined;
    @setEvalBranchQuota(4 * bytes.len);
    for (&bytes, 0..) |*byte, index| byte.* = @truncate(index % 251);
    break :bytes bytes;
};
const boundary_body: [limits.stream_ring + 1]u8 = bytes: {
    var bytes: [limits.stream_ring + 1]u8 = undefined;
    @setEvalBranchQuota(4 * bytes.len);
    for (&bytes, 0..) |*byte, index| byte.* = @truncate(index % 251);
    break :bytes bytes;
};

// A `quic-io` endpoint must not move.
var server_endpoint: Engine.Endpoint = undefined;
var client_endpoint: ClientEndpoint = undefined;

fn watchdog(io: Io, connection: quic_io.Connection) Io.Cancelable!void {
    try Io.sleep(io, .{ .nanoseconds = 10 * std.time.ns_per_s }, .awake);
    connection.closeWith(io, 0);
}

const Context = struct {
    io: Io,
    saw_backpressure: std.atomic.Value(bool) = .init(false),
};

fn serverHandle(raw: *anyopaque, exchange: *Engine.Exchange) anyerror!void {
    const context: *Context = @ptrCast(@alignCast(raw));
    const path = exchange.request.path orelse return error.InvalidPath;
    if (std.mem.eql(u8, path, "/big")) {
        var sink = try exchange.respondStream(.ok, "text/plain", large_body.len);
        var offset: usize = 0;
        while (offset < large_body.len) {
            const end = @min(offset + 3000, large_body.len);
            try sink.writeAll(large_body[offset..end]);
            offset = end;
        }
        try sink.end();
        return;
    }
    if (std.mem.eql(u8, path, "/blocked")) {
        var sink = try exchange.respondStream(.ok, "text/plain", large_body.len);
        var offset: usize = 0;
        while (offset < large_body.len) {
            const count = try sink.write(large_body[offset..]);
            if (count == 0) {
                context.saw_backpressure.store(true, .release);
                break;
            }
            offset += count;
        }
        try sink.writeAll(large_body[offset..]);
        // The second request ran during this wait. This head must still be
        // the first request's owned snapshot, not the session's decode buffer.
        if (!std.mem.eql(u8, exchange.request.path.?, "/blocked")) {
            return error.RequestHeadChanged;
        }
        try sink.end();
        return;
    }
    if (std.mem.eql(u8, path, "/streamed")) {
        var sink = try exchange.respondStream(.ok, "text/plain", body.len);
        try sink.writeAll(body);
        try sink.end();
        return;
    }
    if (std.mem.eql(u8, path, "/half")) {
        var sink = try exchange.respondStream(.ok, "text/plain", null);
        const count = try sink.write(&large_body);
        try testing.expect(count > 0);
        return error.HalfWritten;
    }
    if (std.mem.eql(u8, path, "/abort")) return error.AbortRequest;
    if (std.mem.eql(u8, path, "/unfinished")) {
        var sink = try exchange.respondStream(.ok, "text/plain", null);
        const count = try sink.write(&large_body);
        try testing.expect(count > 0);
        return;
    }
    if (std.mem.eql(u8, path, "/ring")) {
        try exchange.respond(.ok, "text/plain", boundary_body[0 .. boundary_body.len - 1]);
        return;
    }
    if (std.mem.eql(u8, path, "/ring-plus")) {
        try exchange.respond(.ok, "text/plain", &boundary_body);
        return;
    }
    if (std.mem.eql(u8, path, "/slow")) {
        // The client resets this stream while the handler is here, so the
        // response write meets StreamReset and must not kill the connection.
        try Io.sleep(context.io, .{ .nanoseconds = 100 * std.time.ns_per_ms }, .awake);
    }
    try exchange.respond(.ok, "text/plain", body);
}

/// A response from the static table alone: `:status 200` is an exact static
/// pair, so the server's encoder inserts nothing and the section declares a
/// Required Insert Count of zero.
fn staticHandle(_: *anyopaque, exchange: *Engine.Exchange) anyerror!void {
    try exchange.session.submitResponse(exchange.allocator, exchange.stream_id, &.{
        .{ .name = ":status", .value = "200" },
    }, false);
    try exchange.session.submitData(exchange.allocator, exchange.stream_id, body, true);
}

const Outcome = struct {
    status: ?http.Status = null,
    bytes: [large_body.len]u8 = undefined,
    len: usize = 0,
    raw: [128]u8 = undefined,
    raw_len: usize = 0,
    reset: bool = false,
};

const Client = struct {
    io: Io,
    allocator: Allocator,
    session: http.h3.Session,
    connection: quic_io.Connection,
    control: quic_io.Stream,
    encoder: ?quic_io.Stream = null,
    decoder: ?quic_io.Stream = null,
    request: ?quic_io.Stream = null,
    other_request: ?quic_io.Stream = null,
    outcome: Outcome = .{},
    other_outcome: Outcome = .{},
    settings: bool = false,

    fn find(self: *Client, id: u62) ?quic_io.Stream {
        if (@as(u62, @intCast(self.control.id)) == id) return self.control;
        if (self.encoder) |stream| {
            if (@as(u62, @intCast(stream.id)) == id) return stream;
        }
        if (self.decoder) |stream| {
            if (@as(u62, @intCast(stream.id)) == id) return stream;
        }
        if (self.request) |stream| {
            if (@as(u62, @intCast(stream.id)) == id) return stream;
        }
        if (self.other_request) |stream| {
            if (@as(u62, @intCast(stream.id)) == id) return stream;
        }
        return null;
    }

    fn writeStream(self: *Client, stream: quic_io.Stream, bytes: []const u8, fin: bool) !void {
        const outcome = self.outcomeFor(@intCast(stream.id));
        var pos: usize = 0;
        while (pos < bytes.len) {
            const n = stream.write(self.io, bytes[pos..]) catch |err| switch (err) {
                error.StreamReset => {
                    outcome.reset = true;
                    return;
                },
                else => return err,
            };
            if (n == 0) return error.NoSpace;
            pos += n;
        }
        if (fin) try stream.shutdown(self.io, .send);
    }

    fn drain(self: *Client) !void {
        while (self.session.nextAction()) |action| {
            switch (action) {
                .write => |write| {
                    const stream = self.find(write.stream_id) orelse
                        return error.UnknownStream;
                    try self.writeStream(stream, write.bytes, write.fin);
                },
                .reset => |reset| {
                    if (self.find(reset.stream_id)) |stream| {
                        stream.shutdown(self.io, .both) catch |err| switch (err) {
                            error.StreamClosed, error.ConnectionClosed => {},
                            else => {},
                        };
                    }
                },
                .stop_sending => |stop| {
                    if (self.find(stop.stream_id)) |stream| {
                        stream.shutdown(self.io, .recv) catch |err| switch (err) {
                            error.StreamClosed, error.ConnectionClosed => {},
                            else => {},
                        };
                    }
                },
                .close => |code| self.connection.closeWith(self.io, code),
            }
            self.session.release(self.allocator);
        }
    }

    fn events(self: *Client, current: ?u62) !void {
        const outcome = self.outcomeFor(current);
        while (try self.session.nextEvent(self.allocator)) |event| {
            switch (event) {
                .response => |response| {
                    if (current != null and response.stream_id == current.?) {
                        outcome.status = response.head.status;
                    }
                },
                .data => |data| {
                    if (current != null and data.stream_id == current.?) {
                        if (outcome.len + data.bytes.len > outcome.bytes.len) {
                            return error.ResponseTooLarge;
                        }
                        @memcpy(
                            outcome.bytes[outcome.len..][0..data.bytes.len],
                            data.bytes,
                        );
                        outcome.len += data.bytes.len;
                    }
                },
                .reset => |reset| {
                    if (current != null and reset.stream_id == current.?) {
                        outcome.reset = true;
                    }
                },
                .settings => self.settings = true,
                .connection_error => return error.ConnectionError,
                .stream_error => return error.StreamError,
                else => {},
            }
        }
        try self.drain();
    }

    fn feed(self: *Client, id: u62, bytes: []const u8) !void {
        const outcome = self.outcomeFor(id);
        if (outcome.raw_len + bytes.len <= outcome.raw.len) {
            @memcpy(outcome.raw[outcome.raw_len..][0..bytes.len], bytes);
            outcome.raw_len += bytes.len;
        }
        var offset: usize = 0;
        while (offset < bytes.len) {
            const consumed = self.session.receive(self.allocator, id, bytes[offset..], false);
            offset += consumed;
            try self.events(id);
            if (consumed == 0) {
                if (self.session.isClosed()) return error.ConnectionClosed;
                continue;
            }
        }
    }
    fn outcomeFor(self: *Client, id: ?u62) *Outcome {
        if (self.other_request) |stream| {
            if (id != null and @as(u62, @intCast(stream.id)) == id.?) return &self.other_outcome;
        }
        return &self.outcome;
    }

    fn readResponse(self: *Client, stream: quic_io.Stream, id: u62) !void {
        var buffer: [4096]u8 = undefined;
        while (true) {
            var vectors = [1][]u8{&buffer};
            const n = stream.read(self.io, &vectors) catch |err| switch (err) {
                error.StreamReset => {
                    self.session.reset(self.allocator, id, 0);
                    try self.events(id);
                    break;
                },
                error.StreamClosed => break,
                error.ConnectionClosed => return err,
                else => return err,
            };
            if (n == 0) {
                _ = self.session.receive(self.allocator, id, "", true);
                try self.events(id);
                break;
            }
            try self.feed(id, buffer[0..n]);
        }
    }
};

test "the driver serves more requests than its stream table" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var address: quic_io.IpAddress = undefined;
    const server_socket = bound: {
        var port: u16 = 47701;
        while (port < 47751) : (port += 1) {
            address = .{ .ip4 = .loopback(port) };
            break :bound address.bind(io, .{ .mode = .dgram }) catch continue;
        }
        return error.NoFreePort;
    };
    defer server_endpoint.deinit(io);
    try server_endpoint.listen(testing.allocator, .{
        .io = io,
        .socket = server_socket,
        .certificate = server_cert,
        .key = server_key,
        .alpn = &.{"h3"},
        .parameters = .{
            .max_idle_timeout = 10_000,
            .disable_active_migration = false,
            .grease_quic_bit = false,
            .initial_max_streams_bidi = 4,
            .initial_max_streams_uni = 4,
        },
    });

    var context: Context = .{ .io = io };
    var serving = try io.concurrent(Engine.serve, .{
        io,
        testing.allocator,
        &server_endpoint,
        Engine.Handler{ .context = &context, .handle = serverHandle },
    });
    var joined = false;
    defer if (!joined) {
        serving.cancel(io) catch |err| switch (err) {
            error.Canceled => {},
            else => {},
        };
    };

    const local: quic_io.IpAddress = .{ .ip4 = .loopback(0) };
    const client_socket = try local.bind(io, .{ .mode = .dgram });
    defer client_endpoint.deinit(io);
    const connection = try client_endpoint.connect(testing.allocator, .{
        .io = io,
        .socket = client_socket,
        .peer = address,
        .server_name = "test.local",
        .alpn = &.{"h3"},
        .trust = .insecure,
        .parameters = .{
            .max_idle_timeout = 10_000,
            .disable_active_migration = false,
            .grease_quic_bit = false,
            .initial_max_streams_bidi = 1,
            .initial_max_streams_uni = 4,
        },
    });

    var guard = try io.concurrent(watchdog, .{ io, connection });
    defer guard.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
    };

    const control = try connection.openStream(io, .uni);
    var client: Client = .{
        .io = io,
        .allocator = testing.allocator,
        .session = undefined,
        .connection = connection,
        .control = control,
    };
    client.session = try http.h3.Session.init(testing.allocator, .{
        .role = .client,
        .control_stream = @intCast(control.id),
        .encoder_stream = null,
        .decoder_stream = null,
        .qpack_max_table_capacity = 0,
        .qpack_blocked_streams = 0,
        .max_field_section_size = 16 * 1024,
        .max_streams = 16,
        .max_fields = 64,
        .max_in_header_block = 16 * 1024,
        .max_control_frame = 16 * 1024,
        .max_data_event = 16 * 1024,
        .max_blocked_bytes = 64 * 1024,
    });
    defer client.session.deinit(testing.allocator);
    try client.drain();

    // The server's control, encoder, and decoder streams. Their type bytes are
    // enough to classify them; the client does not need the server's SETTINGS
    // to read a static QPACK block.
    for (0..3) |_| {
        const stream = try connection.acceptStream(io);
        var buffer: [4096]u8 = undefined;
        var vectors = [1][]u8{&buffer};
        const n = try stream.read(io, &vectors);
        try client.feed(@intCast(stream.id), buffer[0..n]);
    }

    // A reserved unidirectional stream type followed by bytes that would look
    // like a control stream. The server must discard all of it, not reopen the
    // same id as a new stream type.
    {
        const junk = try connection.openStream(io, .uni);
        try client.writeStream(junk, &.{ 0x21, 0x00, 0x00 }, true);
        junk.close(io);
    }

    var normal: usize = 0;
    var composed_raw: [128]u8 = undefined;
    var composed_len: usize = 0;
    var path_buffer: [16]u8 = undefined;

    for (0..request_count) |i| {
        const path = switch (i) {
            0 => "/big",
            1 => "/slow",
            2 => "/blocked",
            3 => "/composed",
            4 => "/streamed",
            5 => "/half",
            6 => "/ring",
            7 => "/ring-plus",
            8 => "/abort",
            9 => "/unfinished",
            else => std.mem.print(&path_buffer, "/{d}", .{i}) catch unreachable,
        };
        const fields = [_]http.Header{
            .{ .name = ":method", .value = if (i == 8) "POST" else "GET" },
            .{ .name = ":scheme", .value = "https" },
            .{ .name = ":authority", .value = "test.local" },
            .{ .name = ":path", .value = path },
        };

        const stream = try connection.openStream(io, .bidi);
        const id: u62 = @intCast(stream.id);
        client.request = stream;
        client.outcome = .{};
        try client.session.submitRequest(testing.allocator, id, &fields, i != 8);
        if (i == 8) {
            // Send HEADERS first. The server's reset must arrive before DATA.
            try client.drain();
            try Io.sleep(io, .{ .nanoseconds = 20 * std.time.ns_per_ms }, .awake);
            try client.session.submitData(testing.allocator, id, "unread request body", true);
        }
        try client.drain();

        if (i == 1) {
            // Let the server's handler start before the reset; a reset this
            // early can discard the request bytes before the handler runs.
            try Io.sleep(io, .{ .nanoseconds = 20 * std.time.ns_per_ms }, .awake);
            try client.session.submitReset(testing.allocator, id, 0);
            try client.drain();
            client.session.forgetStream(testing.allocator, id) catch |err| switch (err) {
                error.StreamBusy => return error.StreamNotReleased,
                error.UnknownStream => return error.StreamAlreadyGone,
                else => return err,
            };
            stream.close(io);
            client.request = null;
            continue;
        }

        if (i == 2) {
            // Wait until the first response is blocked. A second request must
            // complete before this reader opens the first response's window.
            for (0..1000) |_| {
                if (context.saw_backpressure.load(.acquire)) break;
                try Io.sleep(io, .{ .nanoseconds = std.time.ns_per_ms }, .awake);
            }
            try testing.expect(context.saw_backpressure.load(.acquire));

            const other = try connection.openStream(io, .bidi);
            const other_id: u62 = @intCast(other.id);
            client.other_request = other;
            const other_fields = [_]http.Header{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":authority", .value = "test.local" },
                .{ .name = ":path", .value = "/composed" },
            };
            try client.session.submitRequest(testing.allocator, other_id, &other_fields, true);
            try client.drain();
            try client.readResponse(other, other_id);
            try testing.expectEqual(http.Status.ok, client.other_outcome.status.?);
            try testing.expectEqualStrings(
                body,
                client.other_outcome.bytes[0..client.other_outcome.len],
            );
            try client.session.forgetStream(testing.allocator, other_id);
            other.close(io);
            client.other_request = null;
        }

        try client.readResponse(stream, id);

        client.session.forgetStream(testing.allocator, id) catch |err| switch (err) {
            error.StreamBusy => return error.StreamNotReleased,
            error.UnknownStream => return error.StreamAlreadyGone,
            else => return err,
        };
        stream.close(io);
        client.request = null;

        if (i == 5 or i == 8 or i == 9) {
            try testing.expect(client.outcome.reset);
            if (i == 9) try testing.expect(client.outcome.len < large_body.len);
            continue;
        }
        try testing.expectEqual(http.Status.ok, client.outcome.status.?);
        if (i == 6 or i == 7) {
            const expected_len = if (i == 6) boundary_body.len - 1 else boundary_body.len;
            try testing.expectEqualSlices(
                u8,
                boundary_body[0..expected_len],
                client.outcome.bytes[0..client.outcome.len],
            );
        } else if (i == 0 or i == 2) {
            try testing.expectEqualSlices(
                u8,
                &large_body,
                client.outcome.bytes[0..client.outcome.len],
            );
        } else {
            try testing.expectEqualStrings(
                body,
                client.outcome.bytes[0..client.outcome.len],
            );
        }
        if (i == 3) {
            composed_len = client.outcome.raw_len;
            @memcpy(composed_raw[0..composed_len], client.outcome.raw[0..composed_len]);
        }
        if (i == 4) {
            try testing.expect(composed_len > 0);
            try testing.expectEqualSlices(
                u8,
                composed_raw[0..composed_len],
                client.outcome.raw[0..client.outcome.raw_len],
            );
        }
        normal += 1;
    }

    try testing.expect(context.saw_backpressure.load(.acquire));
    try testing.expectEqual(request_count - 4, normal);

    connection.close(io);
    try serving.await(io);
    joined = true;
}

// Compile-only. This is the guide's `## Serve it over QUIC` streaming snippet,
// kept in step with it by hand.
test "the guide's streaming snippet type-checks" {
    const snippet = struct {
        fn run(exchange: *Engine.Exchange) anyerror!void {
            var sink = try exchange.respondStream(.ok, "text/plain", null);
            try sink.writeAll("hello\n");
            try sink.writeAll("goodbye\n");
            try sink.end();
        }
    };
    _ = &snippet.run;
}

test "a request head that arrives blocked is served, not reset" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var address: quic_io.IpAddress = undefined;
    const server_socket = bound: {
        var port: u16 = 47901;
        while (port < 47951) : (port += 1) {
            address = .{ .ip4 = .loopback(port) };
            break :bound address.bind(io, .{ .mode = .dgram }) catch continue;
        }
        return error.NoFreePort;
    };
    defer server_endpoint.deinit(io);
    try server_endpoint.listen(testing.allocator, .{
        .io = io,
        .socket = server_socket,
        .certificate = server_cert,
        .key = server_key,
        .alpn = &.{"h3"},
        .parameters = .{
            .max_idle_timeout = 10_000,
            .disable_active_migration = false,
            .grease_quic_bit = false,
            .initial_max_streams_bidi = 4,
            .initial_max_streams_uni = 4,
        },
    });

    var context: Context = .{ .io = io };
    var serving = try io.concurrent(Engine.serve, .{
        io,
        testing.allocator,
        &server_endpoint,
        Engine.Handler{ .context = &context, .handle = staticHandle },
    });
    var joined = false;
    defer if (!joined) {
        serving.cancel(io) catch |err| switch (err) {
            error.Canceled => {},
            else => {},
        };
    };

    const local: quic_io.IpAddress = .{ .ip4 = .loopback(0) };
    const client_socket = try local.bind(io, .{ .mode = .dgram });
    defer client_endpoint.deinit(io);
    const connection = try client_endpoint.connect(testing.allocator, .{
        .io = io,
        .socket = client_socket,
        .peer = address,
        .server_name = "test.local",
        .alpn = &.{"h3"},
        .trust = .insecure,
        .parameters = .{
            .max_idle_timeout = 10_000,
            .disable_active_migration = false,
            .grease_quic_bit = false,
            .initial_max_streams_bidi = 1,
            .initial_max_streams_uni = 4,
        },
    });

    var guard = try io.concurrent(watchdog, .{ io, connection });
    defer guard.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
    };

    const control = try connection.openStream(io, .uni);
    const encoder = try connection.openStream(io, .uni);
    const decoder = try connection.openStream(io, .uni);
    var client: Client = .{
        .io = io,
        .allocator = testing.allocator,
        .session = undefined,
        .connection = connection,
        .control = control,
        .encoder = encoder,
        .decoder = decoder,
    };
    client.session = try http.h3.Session.init(testing.allocator, .{
        .role = .client,
        .control_stream = @intCast(control.id),
        .encoder_stream = @intCast(encoder.id),
        .decoder_stream = @intCast(decoder.id),
        .qpack_max_table_capacity = 4096,
        .qpack_blocked_streams = 16,
        .max_field_section_size = 16 * 1024,
        .max_streams = 16,
        .max_fields = 64,
        .max_in_header_block = 16 * 1024,
        .max_control_frame = 16 * 1024,
        .max_data_event = 16 * 1024,
        .max_blocked_bytes = 64 * 1024,
    });
    defer client.session.deinit(testing.allocator);
    try client.drain();

    // The server's SETTINGS carry the table capacity and the blocked-stream
    // limit the client's encoder obeys.
    while (!client.settings) {
        const stream = try connection.acceptStream(io);
        var buffer: [4096]u8 = undefined;
        while (!client.settings) {
            var vectors = [1][]u8{&buffer};
            const n = stream.read(io, &vectors) catch break;
            if (n == 0) break;
            try client.feed(@intCast(stream.id), buffer[0..n]);
        }
    }

    const stream = try connection.openStream(io, .bidi);
    const id: u62 = @intCast(stream.id);
    client.request = stream;
    // :authority is not in the static table, so the encoder inserts it and
    // references the entry post-base: the head declares a Required Insert
    // Count the server does not have yet.
    try client.session.submitRequest(testing.allocator, id, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "blocked.test" },
        .{ .name = ":path", .value = "/blocked" },
    }, true);

    // Send the head alone, let the server hold it, then send the insert. The
    // head carries the FIN, so the server's stream ends while its section is
    // held: the state the driver has to wait out.
    {
        const action = client.session.nextAction().?;
        const write = action.write;
        try testing.expectEqual(id, write.stream_id);
        try client.writeStream(stream, write.bytes, write.fin);
        client.session.release(testing.allocator);
    }
    try Io.sleep(io, .{ .nanoseconds = 20 * std.time.ns_per_ms }, .awake);
    try client.drain();

    try client.readResponse(stream, id);

    try testing.expect(!client.outcome.reset);
    try testing.expectEqual(http.Status.ok, client.outcome.status orelse
        return error.NoResponse);
    try testing.expectEqualStrings(body, client.outcome.bytes[0..client.outcome.len]);

    connection.close(io);
    try serving.await(io);
    joined = true;
}
