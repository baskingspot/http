//! An HTTP/3 server over QUIC on loopback.
//!
//! `quic-io` terminates TLS and QUIC; the engine sits above it and makes no
//! crypto call. The certificate is the public ECDSA fixture from
//! `baskingspot/tls`, not a deployment identity.
//!
//! `quic-io`'s endpoint holds several connections and owns its socket, so this
//! example listens once and serves connections from that endpoint until it is
//! stopped. `Engine.serve` takes one connection per call, which is what a
//! conformance client needs: h3spec opens one connection per case and the
//! endpoint queues the next while the current one is served.
//!
//! ```sh
//! just example-h3
//! curl -k --http3 https://127.0.0.1:8443/
//! ```

const std = @import("std");
const build_options = @import("build_options");

const http = @import("http");
const quic_io = @import("quic-io");

const limits: quic_io.SizingLimits = .{
    .streams = 16,
    .stream_ring = 16 * 1024,
    .peer_initial = 4,
    .preheat = 6,
    // Four connections can be established at once and wait their turn. The
    // served connection can answer four requests in flight because the peer's
    // three unidirectional streams and four bidirectional ones are named below.
    .connections = 4,
};
const Engine = http.h3.engine.quic.Engine(limits);

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const address: quic_io.IpAddress = .{ .ip4 = .loopback(8443) };

    const socket = try address.bind(io, .{ .mode = .dgram });

    var endpoint: Engine.Endpoint = undefined;
    endpoint.listen(init.gpa, .{
        .io = io,
        .socket = socket,
        .certificate = @embedFile("tls_server_crt"),
        .key = @embedFile("tls_server_key"),
        .alpn = &.{"h3"},
        .parameters = .{
            .max_idle_timeout = 10_000,
            .disable_active_migration = false,
            .grease_quic_bit = false,
            // The client's three unidirectional streams (control, encoder,
            // decoder), and four bidirectional streams so it may keep four
            // requests in flight. `peer_initial` advertises bidi only when
            // both counts are null, so name both.
            .initial_max_streams_bidi = 4,
            .initial_max_streams_uni = 3,
        },
    }) catch |err| {
        // The endpoint owns the socket from the start, so a failed `listen`
        // still needs `deinit`.
        endpoint.deinit(io);
        return err;
    };
    defer endpoint.deinit(io);

    // After the socket is bound and the endpoint is built: a readiness check
    // that watches this line must not see it before the port can answer.
    std.debug.print(
        "http3: serving 127.0.0.1:8443, up to {d} connections, crypto {s}\n",
        .{ limits.connections, build_options.crypto },
    );

    // One connection per call; the endpoint queues the next while this one is
    // being served.
    while (true) {
        Engine.serve(io, init.gpa, &endpoint, .{
            .context = undefined,
            .handle = handle,
        }) catch |err| switch (err) {
            error.ConnectionClosed => {},
            else => std.debug.print("http3: connection ended: {t}\n", .{err}),
        };
    }
}

fn handle(_: *anyopaque, exchange: *Engine.Exchange) anyerror!void {
    try exchange.respond(.ok, "text/plain", "hello from HTTP/3\n");
}
