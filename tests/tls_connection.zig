//! Loopback test for `http_tls.client.Connection`.
//!
//! The TLS connection owns a socket, so it needs a peer on a real one. A
//! listener thread drives `tls_nonblocking.Server` through the handshake and
//! echoes application data; the client side is the module under test.
//!
//! The fixtures are a test CA and a leaf it signed for `ztls.server.test`,
//! valid from 2026-11-08 to 2036-11-05. Not deployment identities. The shared
//! `baskingspot/tls` fixture certificate cannot be used here: it is an end
//! entity, and an end entity cannot anchor a chain.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const builtin = @import("builtin");

const http = @import("http");
const http_tls = http.tls;
const Connection = http_tls.client.Connection;
const time = @import("stdx").time;
const tls = @import("tls");
const ServerHandshake = tls.ServerHandshake;
const tls_nonblocking = @import("tls_nonblocking");
const Server = tls_nonblocking.Server;
const tls_std = @import("tls_std");

const mux_test = @import("h2_mux.zig");

/// 2027-01-01T00:00:00Z, inside the fixtures' validity window.
const now_sec: i64 = 1_798_761_600;

// `examples/tls_ca_fixture.zig` holds a byte-for-byte copy of `ca_b64`,
// `leaf_b64`, and `leaf_scalar_b64`. Rotate them together.
const ca_b64 =
    "MIIBoTCCAUegAwIBAgIUYElwU9zW7k8K0l+/pLW0cooLRu4wCgYIKoZIzj0EAwIwHjEcMBoG" ++
    "A1UEAwwTYmFza2luZ3Nwb3QgdGVzdCBDQTAeFw0yNjExMDgyMTI5MTJaFw0zNjExMDUyMTI5" ++
    "MTJaMB4xHDAaBgNVBAMME2Jhc2tpbmdzcG90IHRlc3QgQ0EwWTATBgcqhkjOPQIBBggqhkjO" ++
    "PQMBBwNCAAQ0i5xrrCogTXE8NieIB6Q7I6nEDRlhFy9+cBAdvE1N2bear/26RFwRfy85TCQQ" ++
    "1pfy7joeEJ7OMs6S5HqmLZMfo2MwYTAdBgNVHQ4EFgQUXklNCmBTwvBUBxWWUG+P3HMlic0w" ++
    "HwYDVR0jBBgwFoAUXklNCmBTwvBUBxWWUG+P3HMlic0wDwYDVR0TAQH/BAUwAwEB/zAOBgNV" ++
    "HQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSAAwRQIgGhkKrs3Ti7XbyHnHAbXeGoxoBEavp5ye" ++
    "DfHcnzBQxGUCIQDMLiQu6kV+FqRNS/inwPosu4qRRJe8Po7dHxEsMkDXhQ==";

const leaf_b64 =
    "MIIB0DCCAXWgAwIBAgIUEDqD3Y5azscjzRoDRLEJpxijgyswCgYIKoZIzj0EAwIwHjEcMBoG" ++
    "A1UEAwwTYmFza2luZ3Nwb3QgdGVzdCBDQTAeFw0yNjExMDgyMTI5MTJaFw0zNjExMDUyMTI5" ++
    "MTJaMBsxGTAXBgNVBAMMEHp0bHMuc2VydmVyLnRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMB" ++
    "BwNCAARRbBYdrnrz6oaIU2defGKr1Trlm1NL6+qqa+mmSG3AOiQoFD4BZtorlv1FBKDwgXZT" ++
    "MNwzzEoU7QNmBOUbhuRto4GTMIGQMBsGA1UdEQQUMBKCEHp0bHMuc2VydmVyLnRlc3QwDAYD" ++
    "VR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwHQYDVR0O" ++
    "BBYEFP9OTNiyuMqZKCiKd4UydrqVCmfcMB8GA1UdIwQYMBaAFF5JTQpgU8LwVAcVllBvj9xz" ++
    "JYnNMAoGCCqGSM49BAMCA0kAMEYCIQCtVJEtDQDDtmk6t6p5ahEhI7iA1Mipc7uY9z7DAd8B" ++
    "5QIhAIBubxJiTeZbKG6jZxYpzFEvdksUhZRqUS6RzKkI7AVz";

const leaf_scalar_b64 = "CH5wDP96TpNJK4U/29zPZbad1B24GBkqcNqakuC0e1g=";

/// The `comptime P` syscall backend the transports take. The listener thread
/// drives the server transport over the accepted stream's fd. It matches the
/// choice `http_tls.client.Connection` makes: poll(2) on Linux and kqueue(2)
/// on macOS.
const Platform = switch (builtin.os.tag) {
    .linux => http.h2.engine.wait_poll.Wait.Platform,
    .macos => http.h2.engine.wait_kqueue.Wait.Platform,
    else => http.h2.engine.wait_poll.Wait.Platform,
};

/// `tls` wants DER in `cert_chain`; a PEM blob there fails on the peer as
/// `CertificateFieldHasWrongDataType`, which reads like a bad certificate
/// rather than a bad container.
fn derAlloc(allocator: std.mem.Allocator, b64: []const u8) ![]u8 {
    const len = try std.base64.standard.Decoder.calcSizeForSlice(b64);
    const der = try allocator.alloc(u8, len);
    errdefer allocator.free(der);
    try std.base64.standard.Decoder.decode(der, b64);
    return der;
}

fn pemAlloc(allocator: std.mem.Allocator, b64: []const u8) ![]u8 {
    return allocator.print(
        "-----BEGIN CERTIFICATE-----\n{s}\n-----END CERTIFICATE-----\n",
        .{b64},
    );
}

const ServerThread = struct {
    io: Io,
    listener: *Io.net.Server,
    leaf: []const u8,
    /// Protocols the server accepts, in preference order.
    alpn: []const []const u8 = &.{"h2"},
    /// Answer the first complete request head with this and close, instead of
    /// echoing. A request can arrive in several TLS records, so the head is
    /// accumulated until the blank line.
    response: ?[]const u8 = null,
    /// Milliseconds to hold the connection open after answering, so a test can
    /// stall a body read.
    hold_ms: u64 = 0,
    request: [2048]u8 = undefined,
    request_len: usize = 0,
    outcome: ?anyerror = null,

    /// Drive the server transport until the peer closes, echoing plaintext.
    fn run(self: *ServerThread) void {
        self.serve() catch |err| {
            self.outcome = err;
        };
    }

    /// Append application bytes to the request buffer; a head that fills it is
    /// not a request this fixture needs to answer.
    fn collect(self: *ServerThread, bytes: []const u8) !void {
        if (self.request_len + bytes.len > self.request.len) return error.RequestTooLarge;
        @memcpy(self.request[self.request_len..][0..bytes.len], bytes);
        self.request_len += bytes.len;
    }

    fn serve(self: *ServerThread) !void {
        const io = self.io;

        var stream = try self.listener.accept(io);
        defer stream.close(io);

        var scalar: [32]u8 = undefined;
        try std.base64.standard.Decoder.decode(&scalar, leaf_scalar_b64);
        var private_key: tls.signature.PrivateKey = try .fromP256Scalar(&scalar);
        defer private_key.deinit();

        var server: Server = undefined;
        var scratch: Server.HandshakeScratch = .{};
        var record: [tls.RecordBuffer.min_storage]u8 = undefined;
        var out: [tls.frame.max_wire_record_len]u8 = undefined;
        var config: ServerHandshake.Config = .{
            .keypairs = try .init(try .generate()),
            .random = undefined,
        };
        defer config.keypairs.secureZero();
        defer config.random.secureZero();
        try io.randomSecure(&config.random.data);
        const credentials: ServerHandshake.Credentials = try .init(
            .init(&.{self.leaf}),
            private_key.signer(),
        );
        try server.init(
            &.{ .handshake = .{
                .alpn_protocols = self.alpn,
                .credentials = .{ .single = credentials },
            } },
            &scratch,
            config,
            .{ .record = &record, .out = &out },
        );
        defer server.deinit();

        const fd = stream.socket.handle;
        while (true) {
            // Flush first: the client waits on our flight before it answers.
            const wire = server.sendBuffer();
            if (wire.len != 0) {
                const written = Platform.send(fd, &.{}, wire) catch return;
                if (written == 0) return;
                server.sent(written);
                continue;
            }
            switch (server.next() catch return) {
                .need_input => {
                    const dest = server.receiveBuffer();
                    if (dest.len == 0) return;
                    const n = Platform.read(fd, dest) catch return;
                    if (n == 0) {
                        server.endInput();
                        return;
                    }
                    server.received(n);
                },
                .application_data => |bytes| {
                    if (self.response) |response| {
                        try self.collect(bytes);
                        server.consumeApplication(bytes.len);
                        const head = self.request[0..self.request_len];
                        if (std.mem.find(u8, head, "\r\n\r\n") != null) {
                            try sendPlain(&server, fd, response);
                            if (self.hold_ms != 0) {
                                const hold: Io.Duration = .{
                                    .nanoseconds = self.hold_ms * std.time.ns_per_ms,
                                };
                                try self.io.sleep(hold, .awake);
                            }
                            return;
                        }
                        continue;
                    }
                    var offset: usize = 0;
                    while (offset < bytes.len) {
                        const accepted = server.write(bytes[offset..]) catch return;
                        offset += accepted;
                        const echo = server.sendBuffer();
                        if (echo.len != 0) {
                            const written = Platform.send(fd, &.{}, echo) catch return;
                            if (written == 0) return;
                            server.sent(written);
                        }
                        if (accepted == 0) return;
                    }
                    server.consumeApplication(bytes.len);
                },
                .need_output, .progress, .handshake_complete, .key_update => {},
                // This harness's ring holds any legal record and it has no
                // overflow pool, so tls cannot ask for one: a test that sees
                // it should stop rather than spin.
                .need_overflow_buffer => return,
                // No ticket policy here, so a ticket is only possible if tls
                // offers one unsolicited. Declining is what the transport does.
                .issue_ticket => server.skipSessionTicket(),
                .close_notify, .closed => return,
                .early_data => return,
            }
        }
    }
};

/// Write every byte of `bytes` as application data, flushing as it goes.
fn sendPlain(server: *Server, fd: std.posix.socket_t, bytes: []const u8) !void {
    var offset: usize = 0;
    while (offset < bytes.len) {
        const accepted = try server.write(bytes[offset..]);
        offset += accepted;
        const wire = server.sendBuffer();
        if (wire.len != 0) {
            const written = Platform.send(fd, &.{}, wire) catch return error.TransportClosed;
            if (written == 0) return error.TransportClosed;
            server.sent(written);
        }
        if (accepted == 0) return error.NoProgress;
    }
}

const Harness = struct {
    io: Io,
    listener: Io.net.Server,
    address: Io.net.IpAddress,
    thread_data: ServerThread,
    thread: std.Thread,

    const Options = struct {
        alpn: []const []const u8 = &.{"h2"},
        response: ?[]const u8 = null,
        hold_ms: u64 = 0,
    };

    fn init(
        self: *Harness,
        allocator: std.mem.Allocator,
        leaf: []const u8,
        options: Options,
    ) !void {
        self.io = testing.io;
        self.address = try .parseLiteral("127.0.0.1:0");
        self.listener = try self.address.listen(self.io, .{
            .mode = .stream,
            .reuse_address = true,
        });
        self.address.setPort(self.listener.socket.address.getPort());
        self.thread_data = .{
            .io = self.io,
            .listener = &self.listener,
            .leaf = leaf,
            .alpn = options.alpn,
            .response = options.response,
            .hold_ms = options.hold_ms,
        };
        _ = allocator;
        self.thread = try .spawn(.{}, ServerThread.run, .{&self.thread_data});
    }

    fn deinit(self: *Harness) void {
        self.thread.join();
        self.listener.deinit(self.io);
        if (self.thread_data.outcome) |err| {
            std.debug.panic("server thread failed: {s}", .{@errorName(err)});
        }
        self.* = undefined;
    }
};

test "the connection reads and writes plaintext over TLS" {
    const allocator = testing.allocator;

    const leaf_der = try derAlloc(allocator, leaf_b64);
    defer allocator.free(leaf_der);
    const ca_pem = try pemAlloc(allocator, ca_b64);
    defer allocator.free(ca_pem);

    var harness: Harness = undefined;
    try harness.init(allocator, leaf_der, .{});
    defer harness.deinit();

    const socket = try harness.address.connect(harness.io, .{ .mode = .stream });
    defer socket.close(harness.io);

    var conn: Connection = undefined;
    try conn.init(allocator, harness.io, socket, .{
        .trust = .{ .pem = ca_pem },
        .host_name = "ztls.server.test",
        .now_sec = now_sec,
        .alpn = &.{"h2"},
    });
    defer conn.deinit();

    // Chain verification ran: the leaf is signed by the CA we handed in.
    try testing.expect(!conn.expired());

    const w = conn.writer();
    const r = conn.reader();

    try w.writeAll("hello");
    var got: [5]u8 = undefined;
    try r.readSliceAll(&got);
    try testing.expectEqualStrings("hello", &got);

    // A second round trip, to prove the connection is still in step after the
    // first one and no plaintext was consumed twice.
    try w.writeAll("second");
    var again: [6]u8 = undefined;
    try r.readSliceAll(&again);
    try testing.expectEqualStrings("second", &again);
}

test "TLS mux: cancel one of two active responses after ALPN h2 (RFC 9113 §3.2, §6.4)" {
    try MuxCase.exchange.run();
}

test "TLS mux: no preface without negotiated h2 (RFC 9113 §3.2, §3.4)" {
    try MuxCase.no_alpn.run();
    try MuxCase.h1_only.run();
}

test "TLS mux: verify the host and the trust anchor (RFC 9113 §9.1.1)" {
    try MuxCase.wrong_host.run();
    try MuxCase.untrusted.run();
}

test "TLS mux: setup failures close the socket before or after the handshake" {
    try MuxCase.empty_host.run();
    try MuxCase.read_deadline.run();
    try MuxCase.allocation_failure.run();
}

const MuxCase = enum {
    exchange,
    no_alpn,
    h1_only,
    wrong_host,
    untrusted,
    empty_host,
    read_deadline,
    allocation_failure,

    fn run(case: MuxCase) !void {
        const io = testing.io;
        const gpa = testing.allocator;
        const leaf = try derAlloc(gpa, leaf_b64);
        defer gpa.free(leaf);
        var scalar: [32]u8 = undefined;
        try std.base64.standard.Decoder.decode(&scalar, leaf_scalar_b64);
        var key: tls.signature.PrivateKey = try .fromP256Scalar(&scalar);
        defer key.deinit();
        const ca = try pemAlloc(gpa, ca_b64);
        defer gpa.free(ca);
        var bundle = try http_tls.anchors.build(gpa, ca, now_sec);
        defer bundle.deinit(gpa);
        const address: Io.net.IpAddress = try .parseLiteral("127.0.0.1:0");
        var listener = try address.listen(io, .{ .mode = .stream });
        defer listener.deinit(io);

        // Bound both handshakes and teardown, not just waits on a stream.
        // Each task owns its socket. The timer never touches a descriptor.
        const Result = union(enum) {
            client: anyerror!void,
            peer: anyerror!void,
            timer: Io.Cancelable!void,
        };
        var results: [3]Result = undefined;
        var tasks: Io.Select(Result) = .init(io, &results);
        defer tasks.cancelDiscard();
        try tasks.concurrent(.timer, Io.sleep, .{ io, .fromSeconds(10), .awake });
        try tasks.concurrent(.peer, serve, .{ case, &listener, leaf, key.signer() });
        try tasks.concurrent(.client, connect, .{ case, listener.socket.address, &bundle });
        for (0..2) |_| switch (try tasks.await()) {
            .client, .peer => |result| try result,
            .timer => |result| {
                try result;
                return error.Timeout;
            },
        };
    }

    fn now(_: ?*anyopaque, clock: Io.Clock) Io.Timestamp {
        // Freeze certificate validity, not stream deadlines.
        if (clock != .real) return clock.now(testing.io);
        return .fromNanoseconds(@as(i96, now_sec) * std.time.ns_per_s);
    }

    fn connect(case: MuxCase, address: Io.net.IpAddress, bundle: *const http_tls.Bundle) !void {
        var io = testing.io;
        var vtable = io.vtable.*;
        vtable.now = now;
        io.vtable = &vtable;
        const host: []const u8 = switch (case) {
            .wrong_host => "wrong.example.org",
            .empty_host => "",
            else => "ztls.server.test",
        };
        const expected: ?anyerror = switch (case) {
            .exchange => null,
            .no_alpn => error.NoAlpn,
            .h1_only => error.TlsAlertReceived,
            .wrong_host => error.CertificateHostMismatch,
            .untrusted => error.CertificateIssuerNotFound,
            .empty_host => error.InvalidHost,
            .read_deadline => error.DeadlineUnsupported,
            .allocation_failure => error.OutOfMemory,
        };
        // Permit the TLS allocation but fail Mux.create after verification.
        var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 1 });
        const gpa = if (case == .allocation_failure) failing.allocator() else testing.allocator;
        const empty: http_tls.Bundle = .empty;
        const trust = if (case == .untrusted) &empty else bundle;
        const socket = try address.connect(io, .{ .mode = .stream });
        const mux = http_tls.h2.createMux(io, socket, host, trust, .{
            .allocator = gpa,
            .max_streams = 2,
            .read_deadline = if (case == .read_deadline) .fromSecondsComptime(1) else .none,
        }) catch |err| {
            if (expected) |want| return testing.expectEqual(want, err);
            return err;
        };
        defer mux.destroy();
        try testing.expect(expected == null);
        const limit = Io.Clock.now(.awake, io).addDuration(.fromSeconds(5));
        try mux_test.exchange(mux, .https, try .init(try .fromStd(limit)));
    }

    fn serve(
        case: MuxCase,
        listener: *Io.net.Server,
        leaf: []const u8,
        signer: tls.signature.Signer,
    ) !void {
        const io = testing.io;
        const socket = try listener.accept(io);
        if (case == .empty_host or case == .read_deadline) {
            // Bad local options must not put even a ClientHello on the wire.
            defer socket.close(io);
            var reader = socket.reader(io, &.{});
            var byte: [1]u8 = undefined;
            try testing.expectError(error.EndOfStream, reader.interface.readSliceAll(&byte));
            return;
        }
        var server: tls_std.Server = undefined;
        var scratch: tls_std.Server.Scratch = .init;
        server.accept(io, socket, .{
            .cert_chain = &.{leaf},
            .signer = signer,
            .alpn = switch (case) {
                .no_alpn => &.{},
                .h1_only => &.{"http/1.1"},
                else => &.{"h2"},
            },
        }, &scratch) catch |err| switch (case) {
            .h1_only => return testing.expectEqual(error.NoApplicationProtocol, err),
            .wrong_host, .untrusted => return testing.expectEqual(error.TlsAlertReceived, err),
            else => return err,
        };
        defer server.deinit();
        if (case == .no_alpn) {
            try testing.expect(server.selectedAlpn() == null);
        } else {
            try testing.expectEqualStrings("h2", server.selectedAlpn() orelse return error.NoAlpn);
        }
        if (case == .exchange) {
            try mux_test.serve(server.reader(), server.writer(), .https);
            // Wait for client shutdown, even if the pump still owes credit.
            _ = try server.reader().discardRemaining();
        } else {
            try testing.expectEqual(0, try server.reader().discardRemaining());
        }
    }
};

/// Split the gRPC prefix across two DATA frames in a single TLS record. The
/// direct engine takes only the first frame on its first read. No further
/// client writes can wake it until it answers the request.
const TlsBody = struct {
    const Handler = http.h2.engine.Handler;
    const message = "\x00\x00\x00\x00\x05hello";
    const split = 3;

    server: tls_std.Server = undefined,
    drain: ?*http.h2.engine.direct.Drain = null,
    received: usize = 0,
    pending: bool = false,
    expired: bool = false,

    fn handle(ptr: *anyopaque, exchange: *http.h2.engine.Exchange) anyerror!void {
        const self: *TlsBody = @ptrCast(@alignCast(ptr));
        if (exchange.wake == .expired) {
            self.expired = true;
            return exchange.respond(.{ .status = .request_timeout }, "");
        }
        while (true) {
            const chunk = exchange.request_body.?.next() catch |err| switch (err) {
                error.Pending => {
                    if (!self.pending) {
                        try testing.expectEqual(split, self.received);
                        try testing.expectEqual(0, self.server.reader().bufferedLen());
                        try testing.expect(self.server.hasBuffered());
                        var fds = [_]std.posix.pollfd{.{
                            .fd = self.server.socketHandle(),
                            .events = std.posix.POLL.IN,
                            .revents = 0,
                        }};
                        try testing.expectEqual(0, try std.posix.poll(&fds, 0));
                        self.pending = true;
                        if (self.drain) |signal| signal.requestStop(testing.io);
                        const wake = Io.Clock.now(.awake, testing.io).addDuration(.fromSeconds(1));
                        exchange.setDeadline(try .init(try .fromStd(wake)));
                    }
                    return exchange.waitForProgress();
                },
                error.EndOfStream => return exchange.respond(.{ .status = .ok }, ""),
                else => return err,
            };
            try testing.expect(chunk.data.len <= message.len - self.received);
            const expected = message[self.received..][0..chunk.data.len];
            try testing.expectEqualSlices(u8, expected, chunk.data);
            self.received += chunk.data.len;
        }
    }

    fn serve(
        self: *TlsBody,
        stream: Io.net.Stream,
        leaf: []const u8,
        signer: tls.signature.Signer,
        first: usize,
    ) !void {
        var scratch: tls_std.Server.Scratch = .init;
        try self.server.accept(testing.io, stream, .{
            .cert_chain = &.{leaf},
            .signer = signer,
            .alpn = &.{"h2"},
        }, &scratch);
        defer self.server.deinit();
        var storage: [1024]u8 = undefined;
        try http.h2.engine.direct.serveIo(testing.io, self.server.reader(), self.server.writer(), .{
            .ptr = self,
            .vtable = &.{
                .handle = handle,
                .complete = Handler.noopComplete,
                .report_error = Handler.noopReportError,
                .policy_response = Handler.defaultPolicyResponse,
            },
        }, .{
            .allocator = testing.allocator,
            .read_buffer = storage[0..first],
            .write_buffer = &.{},
            .max_streams = 4,
            .body_mode = .stream,
            .drain = self.drain,
            .wait_fd = if (self.drain != null) .none else .init(self.server.socketHandle()),
        });
    }
};

test "direct TLS reads pending DATA before the handler deadline (RFC 9113 §6.1)" {
    try testTlsBody(null);
}

test "a direct drain finishes the DATA that TLS already holds (RFC 9113 §6.1, §6.8)" {
    var signal: http.h2.engine.direct.Drain = .init;
    try testTlsBody(&signal);
}

fn testTlsBody(drain: ?*http.h2.engine.direct.Drain) !void {
    const io = testing.io;
    const gpa = testing.allocator;
    var session: http.h2.Session = try .init(gpa, .{ .role = .client });
    defer session.deinit(gpa);
    const id = try session.submitRequest(gpa, &.{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "ztls.server.test" },
        .{ .name = ":path", .value = "/probe.Probe/Ping" },
        .{ .name = "content-type", .value = "application/grpc" },
        .{ .name = "grpc-timeout", .value = "1S" },
    }, false);
    _ = try session.submitData(gpa, id, TlsBody.message[0..TlsBody.split], false);
    const first = session.queuedOutput();
    _ = try session.submitData(gpa, id, TlsBody.message[TlsBody.split..], true);
    var bytes: [1024]u8 = undefined;
    const len = session.send(&bytes);
    try testing.expect(!session.hasPendingOutput());

    const leaf = try derAlloc(gpa, leaf_b64);
    defer gpa.free(leaf);
    var scalar: [32]u8 = undefined;
    try std.base64.standard.Decoder.decode(&scalar, leaf_scalar_b64);
    var key: tls.signature.PrivateKey = try .fromP256Scalar(&scalar);
    defer key.deinit();
    const address: Io.net.IpAddress = try .parseLiteral("127.0.0.1:0");
    var listener = try address.listen(io, .{ .mode = .stream });
    defer listener.deinit(io);
    const socket = try listener.socket.address.connect(io, .{ .mode = .stream });
    defer socket.close(io);
    const peer = try listener.accept(io);
    var app: TlsBody = .{ .drain = drain };
    const args = .{ &app, peer, leaf, key.signer(), first };
    var serving = io.concurrent(TlsBody.serve, args) catch |err| {
        peer.close(io);
        return err;
    };
    defer serving.cancel(io) catch |err| {
        _ = @errorName(err);
    };
    try sendTlsBody(io, socket, &session, &bytes, len, drain != null);
    if (drain == null) try socket.shutdown(io, .send);
    try serving.await(io);
    try testing.expect(app.pending);
    try testing.expect(!app.expired);
    try testing.expectEqual(TlsBody.message.len, app.received);
}

fn sendTlsBody(
    io: Io,
    socket: Io.net.Stream,
    session: *http.h2.Session,
    bytes: []u8,
    len: usize,
    expect_goaway: bool,
) !void {
    const gpa = testing.allocator;
    const ca = try pemAlloc(gpa, ca_b64);
    defer gpa.free(ca);
    var client: Connection = undefined;
    const limit = Io.Clock.now(.awake, io).addDuration(.fromSeconds(5));
    try client.init(gpa, io, socket, .{
        .trust = .{ .pem = ca },
        .host_name = "ztls.server.test",
        .now_sec = now_sec,
        .alpn = &.{"h2"},
        .deadline = try .init(try .fromStd(limit)),
    });
    defer client.deinit();
    try client.writer().writeAll(bytes[0..len]);
    try client.writer().flush();
    var goaway = false;
    while (true) {
        if (try session.nextEvent(gpa)) |event| {
            switch (event) {
                .response => |response| {
                    try testing.expectEqual(.ok, response.head.status);
                    try testing.expect(response.end_stream);
                    try testing.expectEqual(expect_goaway, goaway);
                    break;
                },
                .goaway => |stop| {
                    try testing.expect(!goaway);
                    try testing.expectEqual(.no_error, stop.code);
                    try testing.expectEqual(1, stop.last_stream_id);
                    goaway = true;
                },
                .connection_error, .reset => return error.UnexpectedResponse,
                else => continue,
            }
        }
        var vecs: [1][]u8 = .{bytes};
        const n = try client.reader().readVec(&vecs);
        try testing.expectEqual(n, session.receive(bytes[0..n]));
    }
}

test "a passed deadline ends the wait and reports itself" {
    const allocator = testing.allocator;

    const leaf_der = try derAlloc(allocator, leaf_b64);
    defer allocator.free(leaf_der);
    const ca_pem = try pemAlloc(allocator, ca_b64);
    defer allocator.free(ca_pem);

    var harness: Harness = undefined;
    try harness.init(allocator, leaf_der, .{});
    defer harness.deinit();

    const socket = try harness.address.connect(harness.io, .{ .mode = .stream });
    defer socket.close(harness.io);

    var conn: Connection = undefined;
    try conn.init(allocator, harness.io, socket, .{
        .trust = .{ .pem = ca_pem },
        .host_name = "ztls.server.test",
        .now_sec = now_sec,
        .alpn = &.{"h2"},
    });
    defer conn.deinit();

    // Nothing is in flight, so a read can only end by the deadline.
    conn.setDeadline(try .init(.fromNanoseconds(0)));
    var buf: [8]u8 = undefined;
    try testing.expectError(error.ReadFailed, conn.reader().readSliceAll(&buf));
    // `Io.Reader` cannot report a timeout, so the connection remembers it.
    try testing.expect(conn.expired());

    // Clearing the deadline makes the connection usable again.
    conn.setDeadline(.none);
    try conn.writer().writeAll("still here");
    conn.setDeadline(try .init(.fromNanoseconds(0)));
    try testing.expectError(error.ReadFailed, conn.reader().readSliceAll(&buf));
}

test "the connector dials https and serves a request" {
    const allocator = testing.allocator;

    const leaf_der = try derAlloc(allocator, leaf_b64);
    defer allocator.free(leaf_der);
    const ca_pem = try pemAlloc(allocator, ca_b64);
    defer allocator.free(ca_pem);

    var harness: Harness = undefined;
    try harness.init(allocator, leaf_der, .{
        .alpn = &.{"http/1.1"},
        .response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    });
    defer harness.deinit();

    // The certificate names `ztls.server.test`, which does not resolve in this
    // process, so the dial takes the address override and the URL host still
    // drives SNI and the certificate check.
    var text: [96]u8 = undefined;
    const url_text = try std.mem.print(
        &text,
        "https://ztls.server.test:{d}/v1/secret",
        .{harness.address.getPort()},
    );
    const url: http.client.Url = try .parse(allocator, url_text);
    defer url.deinit(allocator);

    var connector: http_tls.client.Connector = .init(.{ .trust = .{ .pem = ca_pem } });
    var client: http.client.Client = undefined;
    try client.init(allocator, harness.io, .{ .tls = connector.handle() });
    defer client.deinit();

    var response = try client.send(url, .{
        .method = .GET,
        .address = harness.address,
    });
    defer response.body.close();

    // The client offered h2 first and the server only accepts http/1.1, so the
    // selection decides the adapter.
    try testing.expectEqual(http.client.Protocol.h1, client.protocol().?);

    var got: [8]u8 = undefined;
    var writer: Io.Writer = .fixed(&got);
    const used = try response.body.reader.streamRemaining(&writer);
    try testing.expectEqualStrings("hello", got[0..used]);
    try testing.expect(response.body.outcome() == null);
}

/// An HTTP proxy for one CONNECT, which goes to `target` whatever its name.
const TunnelProxy = struct {
    io: Io,
    listener: Io.net.Server,
    target: Io.net.IpAddress,
    asked: [512]u8 = undefined,
    asked_len: usize = 0,

    fn run(self: *TunnelProxy) !void {
        const client = try self.listener.accept(self.io);
        defer client.close(self.io);
        while (!std.mem.endsWith(u8, self.asked[0..self.asked_len], "\r\n\r\n")) {
            const n = try Platform.read(client.socket.handle, self.asked[self.asked_len..]);
            if (n == 0) return error.EndOfStream;
            self.asked_len += n;
        }
        const server = try self.target.connect(self.io, .{ .mode = .stream });
        defer server.close(self.io);
        _ = try Platform.send(client.socket.handle, &.{}, "HTTP/1.1 200 Go\r\n\r\n");

        const back: std.Thread = try .spawn(.{}, pump, .{ self.io, server, client });
        defer back.join();
        pump(self.io, client, server);
    }

    fn pump(io: Io, source: Io.net.Stream, sink: Io.net.Stream) void {
        // The other pump ends too once its reads do.
        defer source.shutdown(io, .both) catch {}; // ziglint-ignore: Z026
        defer sink.shutdown(io, .both) catch {}; // ziglint-ignore: Z026
        var buffer: [4096]u8 = undefined;
        while (true) {
            const n = Platform.read(source.socket.handle, &buffer) catch return;
            if (n == 0) return;
            var rest: []const u8 = buffer[0..n];
            while (rest.len != 0) {
                rest = rest[Platform.send(sink.socket.handle, &.{}, rest) catch return ..];
            }
        }
    }
};

test "https runs to the server through a proxy's tunnel" {
    const allocator = testing.allocator;

    const leaf_der = try derAlloc(allocator, leaf_b64);
    defer allocator.free(leaf_der);
    const ca_pem = try pemAlloc(allocator, ca_b64);
    defer allocator.free(ca_pem);

    var harness: Harness = undefined;
    try harness.init(allocator, leaf_der, .{
        .alpn = &.{"http/1.1"},
        .response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    });
    defer harness.deinit();

    const any: Io.net.IpAddress = try .parseLiteral("127.0.0.1:0");
    var proxy: TunnelProxy = .{
        .io = testing.io,
        .listener = try any.listen(testing.io, .{ .mode = .stream }),
        .target = harness.address,
    };
    defer proxy.listener.deinit(testing.io);
    var running = try testing.io.concurrent(TunnelProxy.run, .{&proxy});
    defer running.cancel(testing.io) catch {}; // ziglint-ignore: Z026

    var connector: http_tls.client.Connector = .init(.{ .trust = .{ .pem = ca_pem } });
    const client: *http.client.Client = try .create(allocator, testing.io, .{
        .tls = connector.handle(),
    });
    defer client.destroy();

    // The name resolves nowhere, and the certificate is checked against it.
    var response = try client.fetch("https://ztls.server.test/v1/secret", .{
        .method = .GET,
        .proxy = .{
            .host = "127.0.0.1",
            .port = proxy.listener.socket.address.getPort(),
            .authorization = "Basic dTpw",
        },
    });
    defer response.body.close();
    const body = try response.readBody(allocator, .limited(16));
    defer allocator.free(body);
    try testing.expectEqualStrings("hello", body);

    try testing.expectEqualStrings(
        "CONNECT ztls.server.test:443 HTTP/1.1\r\nHost: ztls.server.test:443\r\n" ++
            "Proxy-Authorization: Basic dTpw\r\n\r\n",
        proxy.asked[0..proxy.asked_len],
    );
    // The server gets the request in origin form, and nothing meant for the proxy.
    try testing.expectEqualStrings(
        "GET /v1/secret HTTP/1.1\r\nHost: ztls.server.test\r\n\r\n",
        harness.thread_data.request[0..harness.thread_data.request_len],
    );
}

test "a peer that skips ALPN still speaks HTTP/1.1" {
    const allocator = testing.allocator;

    const leaf_der = try derAlloc(allocator, leaf_b64);
    defer allocator.free(leaf_der);
    const ca_pem = try pemAlloc(allocator, ca_b64);
    defer allocator.free(ca_pem);

    var harness: Harness = undefined;
    try harness.init(allocator, leaf_der, .{
        // The server ignores the extension, as an older terminator does.
        .alpn = &.{},
        .response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    });
    defer harness.deinit();

    var text: [96]u8 = undefined;
    const url_text = try std.mem.print(
        &text,
        "https://ztls.server.test:{d}/",
        .{harness.address.getPort()},
    );
    const url: http.client.Url = try .parse(allocator, url_text);
    defer url.deinit(allocator);

    var connector: http_tls.client.Connector = .init(.{ .trust = .{ .pem = ca_pem } });
    var client: http.client.Client = undefined;
    try client.init(allocator, harness.io, .{ .tls = connector.handle() });
    defer client.deinit();

    var response = try client.send(url, .{
        .method = .GET,
        .address = harness.address,
    });
    defer response.body.close();

    // No selection, but http/1.1 was offered, so the fallback speaks it.
    try testing.expectEqual(http.client.Protocol.h1, client.protocol().?);

    var got: [8]u8 = undefined;
    var writer: Io.Writer = .fixed(&got);
    const used = try response.body.reader.streamRemaining(&writer);
    try testing.expectEqualStrings("hello", got[0..used]);
}

test "the connector refuses a cleartext URL" {
    var connector: http_tls.client.Connector = .init(.{});
    const url: http.client.Url = try .parse(testing.allocator, "http://127.0.0.1:1/");
    defer url.deinit(testing.allocator);
    try testing.expectError(error.PlainUnsupported, connector.handle().connect(.{
        .io = testing.io,
        .gpa = testing.allocator,
        .url = url,
    }));
}

/// Says keep going for `after_ns`, then stops. The delay is what proves the
/// handshake read itself is bounded: without that, the hook would never run
/// again inside a read that waits to the deadline.
const AbortState = struct {
    io: Io,
    start: i96 = 0,
    after_ns: i96,
    seen: usize = 0,

    fn step(context: *anyopaque, phase: http.client.transport.Phase) bool {
        const self: *AbortState = @ptrCast(@alignCast(context));
        self.seen += 1;
        if (phase != .handshake) return true;
        const now = Io.Clock.awake.now(self.io).nanoseconds;
        return now - self.start < self.after_ns;
    }
};

test "a progress hook aborts a handshake the peer never answers" {
    const allocator = testing.allocator;

    // The listener never accepts, so the kernel completes the TCP connect and
    // the handshake then waits for a ServerHello that never comes. A five
    // second budget keeps a regression from hanging the suite.
    var address: Io.net.IpAddress = try .parseLiteral("127.0.0.1:0");
    var listener = try address.listen(testing.io, .{
        .mode = .stream,
        .reuse_address = true,
    });
    defer listener.deinit(testing.io);
    address.setPort(listener.socket.address.getPort());

    var text: [96]u8 = undefined;
    const url: http.client.Url = try .parse(
        allocator,
        try std.mem.print(&text, "https://ztls.server.test:{d}/", .{address.getPort()}),
    );
    defer url.deinit(allocator);

    const now = @as(u64, @intCast(time.now(.awake).nanoseconds));
    const budget = try time.OptionalTimestamp.init(
        time.Timestamp.fromNanoseconds(now + 5 * std.time.ns_per_s),
    );

    var state: AbortState = .{ .io = testing.io, .after_ns = 150 * std.time.ns_per_ms };
    state.start = Io.Clock.awake.now(testing.io).nanoseconds;
    var connector: http_tls.client.Connector = .init(.{
        .insecure_no_chain_anchor = true,
    });
    try testing.expectError(error.Canceled, connector.handle().connect(.{
        .io = testing.io,
        .gpa = allocator,
        .url = url,
        .address = address,
        .connect_deadline = budget,
        .progress = .{ .context = &state, .step = AbortState.step },
    }));
    const elapsed = Io.Clock.awake.now(testing.io).nanoseconds - state.start;
    try testing.expect(elapsed < std.time.ns_per_s);
    try testing.expect(state.seen >= 2);
}

/// Stops a transfer 150 ms in, so a test proves the read came back on its own
/// rather than when the peer closed.
const TransferStop = struct {
    io: Io,
    start: i96 = 0,
    after_ns: i96,
    calls: usize = 0,

    fn step(context: *anyopaque, phase: http.client.transport.Phase) bool {
        const self: *TransferStop = @ptrCast(@alignCast(context));
        self.calls += 1;
        if (phase != .transfer) return true;
        // Not armed yet: the window opens when the test sets `start`, which is
        // after the head is read. Arming it before `send` lets a slow machine
        // spend the window inside `send`, and then the read fails before the
        // body is ever touched.
        if (self.start == 0) return true;
        const now = Io.Clock.awake.now(self.io).nanoseconds;
        return now - self.start < self.after_ns;
    }
};

test "a transfer hook ends a TLS body read the peer stalled" {
    const allocator = testing.allocator;

    const leaf_der = try derAlloc(allocator, leaf_b64);
    defer allocator.free(leaf_der);
    const ca_pem = try pemAlloc(allocator, ca_b64);
    defer allocator.free(ca_pem);

    var harness: Harness = undefined;
    try harness.init(allocator, leaf_der, .{
        .alpn = &.{"http/1.1"},
        // Five of the twenty declared bytes, then four hundred milliseconds of
        // silence: only the hook can end the read earlier.
        .response = "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nshort",
        .hold_ms = 400,
    });
    defer harness.deinit();

    var text: [96]u8 = undefined;
    const url: http.client.Url = try .parse(
        allocator,
        try std.mem.print(&text, "https://ztls.server.test:{d}/", .{harness.address.getPort()}),
    );
    defer url.deinit(allocator);

    var state: TransferStop = .{ .io = harness.io, .after_ns = 150 * std.time.ns_per_ms };

    var connector: http_tls.client.Connector = .init(.{ .trust = .{ .pem = ca_pem } });
    var client: http.client.Client = undefined;
    try client.init(allocator, harness.io, .{ .tls = connector.handle() });
    defer client.deinit();

    var response = try client.send(url, .{
        .method = .GET,
        .address = harness.address,
        .progress = .{ .context = &state, .step = TransferStop.step },
    });
    defer response.body.abort();

    var got: [20]u8 = undefined;
    var writer: Io.Writer = .fixed(&got);
    // The head is in; the body read is what the hook must end.
    state.start = Io.Clock.awake.now(harness.io).nanoseconds;
    const started = Io.Clock.awake.now(harness.io).nanoseconds;
    try testing.expectError(error.ReadFailed, response.body.reader.streamRemaining(&writer));
    const elapsed = Io.Clock.awake.now(harness.io).nanoseconds - started;

    try testing.expect(elapsed < std.time.ns_per_s);
    try testing.expectEqual(
        @as(?http.client.Outcome, .{ .local = .canceled }),
        response.body.outcome(),
    );
    try testing.expect(state.calls >= 2);
}

test "the high-level client reaches https with one call" {
    const allocator = testing.allocator;

    const leaf_der = try derAlloc(allocator, leaf_b64);
    defer allocator.free(leaf_der);
    const ca_pem = try pemAlloc(allocator, ca_b64);
    defer allocator.free(ca_pem);

    var harness: Harness = undefined;
    try harness.init(allocator, leaf_der, .{
        .alpn = &.{"http/1.1"},
        .response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    });
    defer harness.deinit();

    var client: http_tls.Client = undefined;
    try client.init(allocator, harness.io, .{ .trust = .{ .pem = ca_pem } });
    defer client.deinit();

    var text: [96]u8 = undefined;
    const url = try std.mem.print(
        &text,
        "https://ztls.server.test:{d}/v1/secret",
        .{harness.address.getPort()},
    );
    var response = try client.fetch(url, .{
        .method = .GET,
        .address = harness.address,
    });
    defer response.body.close();

    try testing.expectEqual(http.client.Protocol.h1, client.protocol().?);
    var got: [8]u8 = undefined;
    var writer: Io.Writer = .fixed(&got);
    const used = try response.body.reader.streamRemaining(&writer);
    try testing.expectEqualStrings("hello", got[0..used]);
}

test "the high-level client accepts a trust store the caller loaded" {
    const allocator = testing.allocator;

    const leaf_der = try derAlloc(allocator, leaf_b64);
    defer allocator.free(leaf_der);
    const ca_pem = try pemAlloc(allocator, ca_b64);
    defer allocator.free(ca_pem);

    var bundle = try http_tls.anchors.build(allocator, ca_pem, now_sec);
    defer bundle.deinit(allocator);

    var harness: Harness = undefined;
    try harness.init(allocator, leaf_der, .{
        .alpn = &.{"http/1.1"},
        .response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    });
    defer harness.deinit();

    var client: http_tls.Client = undefined;
    try client.init(allocator, harness.io, .{ .trust = .{ .bundle = &bundle } });
    defer client.deinit();

    var text: [96]u8 = undefined;
    const url = try std.mem.print(
        &text,
        "https://ztls.server.test:{d}/v1/secret",
        .{harness.address.getPort()},
    );
    var response = try client.fetch(url, .{
        .method = .GET,
        .address = harness.address,
    });
    defer response.body.close();

    var got: [8]u8 = undefined;
    var writer: Io.Writer = .fixed(&got);
    const used = try response.body.reader.streamRemaining(&writer);
    try testing.expectEqualStrings("hello", got[0..used]);
}

test "the high-level client loads the platform trust store by default" {
    var client: http_tls.Client = undefined;
    try client.init(testing.allocator, testing.io, .{});
    defer client.deinit();
}

test "the high-level client can be created on the heap" {
    const client = try http_tls.Client.create(testing.allocator, testing.io, .{
        .insecure_no_chain_anchor = true,
    });
    client.destroy();
}

test "the core client can be created on the heap" {
    const client = try http.client.Client.create(
        testing.allocator,
        testing.io,
        .{},
    );
    client.destroy();
}
