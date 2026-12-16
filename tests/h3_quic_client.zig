//! The HTTP/3 client and server drivers over real loopback connections.
//!
//! The positive run fetches a small body, a body larger than the QUIC send
//! ring, and two custom headers. It also proves that a body over the caller's
//! buffer resets only that request. A short body with a normal FIN is an error
//! too. The negative run closes the server after a partial response and then
//! deinitializes the client.
//!
//! `quic-io` terminates TLS with the public fixture certificate. The client
//! trusts it insecurely because both endpoints are in this test process.

const std = @import("std");
const Io = std.Io;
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
const Server = http.h3.engine.quic.Engine(limits);
const Client = http.h3.engine.quic_client.Client(limits);

const small_body = "hello from the h3 client";
const header_body = "two headers";
const max_body_len = 4 * limits.stream_ring + 257;

// A `quic-io` endpoint must not move.
var server_endpoint: Server.Endpoint = undefined;
var client_endpoint: Client.Endpoint = undefined;

const Context = struct {
    io: Io,
};

fn watchdog(io: Io, connection: quic_io.Connection) Io.Cancelable!void {
    try Io.sleep(io, .{ .nanoseconds = 10 * std.time.ns_per_s }, .awake);
    connection.closeWith(io, 0);
}

fn serverHandle(raw: *anyopaque, exchange: *Server.Exchange) anyerror!void {
    const context: *Context = @ptrCast(@alignCast(raw));
    const path = exchange.request.path orelse return error.InvalidPath;

    if (std.mem.eql(u8, path, "/max")) {
        var body: [max_body_len]u8 = @splat('m');
        try exchange.respond(.ok, "application/octet-stream", &body);
        return;
    }
    if (std.mem.eql(u8, path, "/abort")) return error.AbortRequest;
    if (std.mem.eql(u8, path, "/headers")) {
        const fields = [_]http.Header{
            .{ .name = ":status", .value = "200" },
            .{ .name = "x-first", .value = "alpha beta" },
            .{ .name = "x-second", .value = "0123456789abcdef" },
        };
        try exchange.session.submitResponse(exchange.allocator, exchange.stream_id, &fields, false);
        try exchange.session.submitData(exchange.allocator, exchange.stream_id, header_body, true);
        return;
    }
    if (std.mem.eql(u8, path, "/truncated")) {
        const fields = [_]http.Header{
            .{ .name = ":status", .value = "200" },
            .{ .name = "content-length", .value = "100" },
        };
        try exchange.session.submitResponse(exchange.allocator, exchange.stream_id, &fields, false);
        try exchange.session.submitData(exchange.allocator, exchange.stream_id, "partial", true);
        return;
    }
    if (std.mem.eql(u8, path, "/close")) {
        const fields = [_]http.Header{
            .{ .name = ":status", .value = "200" },
            .{ .name = "content-length", .value = "100" },
        };
        try exchange.session.submitResponse(exchange.allocator, exchange.stream_id, &fields, false);
        try exchange.session.submitData(exchange.allocator, exchange.stream_id, "partial", false);
        // Feeding a local critical stream is a protocol error. It makes the
        // server queue CONNECTION_CLOSE after the partial response above.
        _ = exchange.session.receive(
            exchange.allocator,
            exchange.session.options.control_stream,
            &.{0},
            false,
        );
        return;
    }
    _ = context;
    try exchange.respond(.ok, "text/plain", small_body);
}

fn listen(io: Io, address: *quic_io.IpAddress) !void {
    const socket = bound: {
        var port: u16 = 47801;
        while (port < 47851) : (port += 1) {
            address.* = .{ .ip4 = .loopback(port) };
            break :bound address.bind(io, .{ .mode = .dgram }) catch continue;
        }
        return error.NoFreePort;
    };
    try server_endpoint.listen(testing.allocator, .{
        .io = io,
        .socket = socket,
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
}

fn connect(io: Io, address: quic_io.IpAddress) !Client.Connection {
    const local: quic_io.IpAddress = .{ .ip4 = .loopback(0) };
    const socket = try local.bind(io, .{ .mode = .dgram });
    return Client.connect(testing.allocator, &client_endpoint, .{
        .io = io,
        .socket = socket,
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
}

fn fetch(connection: *Client.Connection, path: []const u8, body_buffer: []u8) !Client.Response {
    const fields = [_]http.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "test.local" },
        .{ .name = ":path", .value = path },
    };
    return connection.request(testing.allocator, &fields, body_buffer);
}

test "the client engine collects bodies and preserves headers" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var address: quic_io.IpAddress = undefined;
    defer server_endpoint.deinit(io);
    try listen(io, &address);
    var context: Context = .{ .io = io };
    var serving = try io.concurrent(Server.serve, .{
        io,
        testing.allocator,
        &server_endpoint,
        Server.Handler{ .context = &context, .handle = serverHandle },
    });
    var joined = false;
    defer if (!joined) {
        serving.cancel(io) catch |err| switch (err) {
            error.Canceled => {},
            else => {},
        };
    };

    defer client_endpoint.deinit(io);
    var connection = try connect(io, address);
    var connected = true;
    defer if (connected) connection.deinit();
    var guard = try io.concurrent(watchdog, .{ io, connection.state.connection });
    defer guard.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
    };

    var small_buffer: [64]u8 = undefined;
    var small = try fetch(&connection, "/", &small_buffer);
    defer small.deinit();
    try testing.expectEqual(http.Status.ok, small.status);
    try testing.expectEqualStrings(small_body, small.body);
    small_buffer[0] = 'X';
    try testing.expectEqualStrings(small_body, small.body);

    var max_buffer: [max_body_len]u8 = undefined;
    var max = try fetch(&connection, "/max", &max_buffer);
    defer max.deinit();
    const expected_max: [max_body_len]u8 = @splat('m');
    try testing.expectEqualSlices(u8, &expected_max, max.body);

    var tiny_buffer: [4]u8 = undefined;
    try testing.expectError(
        error.ResponseTooLarge,
        fetch(&connection, "/", &tiny_buffer),
    );

    var truncated_buffer: [64]u8 = undefined;
    try testing.expectError(
        error.ResponseTruncated,
        fetch(&connection, "/truncated", &truncated_buffer),
    );

    var headers_buffer: [64]u8 = undefined;
    var headers = try fetch(&connection, "/headers", &headers_buffer);
    defer headers.deinit();
    try testing.expectEqual(@as(usize, 2), headers.headers.items.len);
    try testing.expectEqualStrings("x-first", headers.headers.items[0].name);
    try testing.expectEqualStrings("alpha beta", headers.headers.items[0].value);
    try testing.expectEqualStrings("x-second", headers.headers.items[1].name);
    try testing.expectEqualStrings("0123456789abcdef", headers.headers.items[1].value);
    try testing.expectEqualStrings(header_body, headers.body);

    connection.deinit();
    connected = false;
    try serving.await(io);
    joined = true;
}

test "a stopped request fails without closing the connection" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var address: quic_io.IpAddress = undefined;
    defer server_endpoint.deinit(io);
    try listen(io, &address);
    var context: Context = .{ .io = io };
    var serving = try io.concurrent(Server.serve, .{
        io,
        testing.allocator,
        &server_endpoint,
        Server.Handler{ .context = &context, .handle = serverHandle },
    });
    var joined = false;
    defer if (!joined) {
        serving.cancel(io) catch |err| switch (err) {
            error.Canceled => {},
            else => {},
        };
    };

    defer client_endpoint.deinit(io);
    var connection = try connect(io, address);
    var connected = true;
    defer if (connected) connection.deinit();
    var guard = try io.concurrent(watchdog, .{ io, connection.state.connection });
    defer guard.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
    };

    var buffer: [64]u8 = undefined;
    try testing.expectError(error.StreamReset, fetch(&connection, "/abort", &buffer));
    var response = try fetch(&connection, "/", &buffer);
    defer response.deinit();
    try testing.expectEqual(http.Status.ok, response.status);
    try testing.expectEqualStrings(small_body, response.body);

    connection.deinit();
    connected = false;
    try serving.await(io);
    joined = true;
}

test "a server close during a response fails the request and deinit is safe" {
    var threaded: Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var address: quic_io.IpAddress = undefined;
    defer server_endpoint.deinit(io);
    try listen(io, &address);
    var context: Context = .{ .io = io };
    var serving = try io.concurrent(Server.serve, .{
        io,
        testing.allocator,
        &server_endpoint,
        Server.Handler{ .context = &context, .handle = serverHandle },
    });
    var joined = false;
    defer if (!joined) {
        serving.cancel(io) catch |err| switch (err) {
            error.Canceled => {},
            else => {},
        };
    };

    defer client_endpoint.deinit(io);
    var connection = try connect(io, address);
    var connected = true;
    defer if (connected) connection.deinit();
    var guard = try io.concurrent(watchdog, .{ io, connection.state.connection });
    defer guard.cancel(io) catch |err| switch (err) {
        error.Canceled => {},
    };

    var body_buffer: [64]u8 = undefined;
    try testing.expectError(
        error.ConnectionClosed,
        fetch(&connection, "/close", &body_buffer),
    );

    connection.deinit();
    connected = false;
    try serving.await(io);
    joined = true;
}

// Compile-only. This is the guide's `## Ask for a document` snippet, kept in
// step with it by hand: the section shipped once with a `const` response that
// `deinit` cannot take and with no endpoint cleanup, and nothing caught it.
test "the guide's client snippet type-checks" {
    const snippet = struct {
        fn run(
            allocator: std.mem.Allocator,
            io: Io,
            socket: Io.net.Socket,
            address: quic_io.IpAddress,
        ) !void {
            const GuideClient = http.h3.engine.quic_client.Client(limits);

            var endpoint: GuideClient.Endpoint = undefined;
            var connection = GuideClient.connect(allocator, &endpoint, .{
                .io = io,
                .socket = socket,
                .peer = address,
                .server_name = "example.com",
                .alpn = &.{"h3"},
                .trust = .insecure,
            }) catch |err| {
                // As with `listen`, the endpoint owns the socket once `connect` runs.
                endpoint.deinit(io);
                return err;
            };
            defer {
                connection.deinit();
                endpoint.deinit(io);
            }

            var body: [16 * 1024]u8 = undefined;
            var response = try connection.request(allocator, &.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":authority", .value = "example.com" },
                .{ .name = ":path", .value = "/" },
            }, &body);
            defer response.deinit();
        }
    };
    _ = &snippet.run;
}
