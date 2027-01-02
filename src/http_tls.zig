//! The TLS engines and transports for `baskingspot/http`, under `http.tls`.
//!
//! This namespace imports `tls`, `tls_nonblocking`, and `tls_std`. The core `http` module
//! carries the tls dependency only for these declarations; the crypto backend
//! is chosen with `-Dcrypto` and defaults to tls's native path, which links no
//! libcrypto.
//!
//! ```zig
//! const http = @import("http");
//! const Engine = http.tls.h2.engine.tls.poll; // or .epoll / .kqueue
//! ```

const std = @import("std");
const Io = std.Io;
const testing = std.testing;
const builtin = @import("builtin");

const tls_std = @import("tls_std");

const tls_epoll_impl = @import("h2/engine/tls_epoll.zig");
const tls_kqueue_impl = @import("h2/engine/tls_kqueue.zig");
const tls_poll_impl = @import("h2/engine/tls_poll.zig");
const tls_client_impl = @import("h2/engine/transport/tls_client.zig");
const h2_mux = @import("http_tls/h2_mux.zig");

/// Load the operating system trust store into `bundle`. Replace its contents.
///
/// The caller owns `bundle` and must call `bundle.deinit(gpa)` with the same
/// `gpa` after the last borrower finishes. Deinit after a failed load too,
/// because `loadSystem` can leave the anchors it added before the error.
///
/// `now` is the clock for certificate validity: anchors that expired before
/// `now` are dropped. Pass the real clock, `Io.Timestamp.now(io, .real)`.
/// Linux and macOS are supported; other targets return
/// `error.UnsupportedPlatform`.
///
/// A client or connection with `.trust = .{ .bundle = &bundle }` borrows the
/// bundle. The bundle must outlive it and must not be mutated or deinitialized
/// while it is borrowed.
pub const loadSystem = tls_std.trust_store.loadSystem;

/// Trust anchors from PEM bytes, and the type `tls.certificate.Policy` takes.
pub const anchors = @import("http_tls/anchors.zig");
pub const Bundle = anchors.Bundle;
/// A plaintext connection over TLS: reader, writer, one deadline.
pub const client = @import("http_tls/client.zig");
/// The high-level client: `http` and `https` through one type.
pub const Client = client.Client;

pub const h2 = struct {
    /// Create an HTTP/2 mux over one verified TLS socket. The mux owns the
    /// socket on success. The function closes it on failure.
    pub const createMux = h2_mux.createMux;

    pub const transport = struct {
        pub const tls_client = tls_client_impl;
    };

    pub const engine = struct {
        pub const tls = struct {
            pub const poll = if (builtin.os.tag == .linux) tls_poll_impl else struct {};
            pub const epoll = if (builtin.os.tag == .linux) tls_epoll_impl else struct {};
            pub const kqueue = if (builtin.os.tag == .macos) tls_kqueue_impl else struct {};
        };
    };
};

test {
    _ = h2;
    // Reference the files directly: `_ = anchors` names a container value and
    // is elided, which silently drops every test in it.
    _ = @import("http_tls/anchors.zig");
    _ = @import("http_tls/client.zig");
    _ = @import("h2/engine/transport/tls.zig");
    _ = @import("h2/engine/transport/tls_client.zig");
}

test "two http.tls clients borrow one loaded platform trust store" {
    const gpa = testing.allocator;
    const io = testing.io;

    var bundle: Bundle = .empty;
    defer bundle.deinit(gpa);
    try loadSystem(&bundle, gpa, io, Io.Clock.real.now(io));
    const anchor_count = bundle.map.count();
    const byte_count = bundle.bytes.items.len;
    try testing.expect(anchor_count > 0);

    {
        var first: Client = undefined;
        try first.init(gpa, io, .{ .trust = .{ .bundle = &bundle } });
        defer first.deinit();

        var second: Client = undefined;
        try second.init(gpa, io, .{ .trust = .{ .bundle = &bundle } });
        defer second.deinit();

        try testing.expect(!first.owns_bundle);
        try testing.expect(!second.owns_bundle);
        try testing.expect(first.tls.config.trust == .bundle);
        try testing.expect(second.tls.config.trust == .bundle);
        try testing.expect(first.tls.config.trust.bundle == &bundle);
        try testing.expect(second.tls.config.trust.bundle == &bundle);
        try testing.expectEqual(@as(usize, 0), first.bundle.map.count());
        try testing.expectEqual(@as(usize, 0), first.bundle.bytes.items.len);
        try testing.expectEqual(@as(usize, 0), second.bundle.map.count());
        try testing.expectEqual(@as(usize, 0), second.bundle.bytes.items.len);
    }

    // Both clients stopped borrowing the store, and the caller still owns it.
    try testing.expectEqual(anchor_count, bundle.map.count());
    try testing.expectEqual(byte_count, bundle.bytes.items.len);
}
