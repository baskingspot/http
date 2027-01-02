//! One TLS connection for the HTTP/2 mux. The pump owns the plaintext
//! reader. The mux lock grants exclusive access to the plaintext writer.

const std = @import("std");
const assert = std.debug.assert;
const Io = std.Io;
const mem = std.mem;
const Allocator = mem.Allocator;

const time = @import("stdx").time;
const tls = @import("tls");
const tls_std = @import("tls_std");

const transport = @import("../client/transport.zig");
const mux = @import("../h2/client/mux.zig");
const Bundle = @import("anchors.zig").Bundle;

// A ticket or KeyUpdate can span records after the handshake scratch expires.
const Client = tls_std.ClientWith(.{
    .post_handshake_reassembly_storage = tls.ClientHandshake.recommended_handshake_storage,
});
const protocols = [_][]const u8{"h2"};

/// Take the connected socket on every path. Verify `host` against `bundle`
/// and require ALPN `h2` before the HTTP/2 preface (RFC 9113 §3.2).
/// The handshake borrows `host` and `bundle` only until this call returns.
/// `read_deadline` must be `.none`. Per-stream deadlines bound stream waits,
/// not the handshake or transport writes. Join all users before `Mux.destroy`.
pub fn createMux(
    io: Io,
    socket: Io.net.Stream,
    host: []const u8,
    bundle: *const Bundle,
    options: mux.Options,
) !*mux.Mux {
    const allocator = options.allocator;
    const connection = blk: {
        errdefer socket.close(io);
        if (host.len == 0) return error.InvalidHost;
        if (options.read_deadline.get() != null) return error.DeadlineUnsupported;
        break :blk try allocator.create(Connection);
    };
    errdefer allocator.destroy(connection);
    connection.allocator = allocator;

    // connect takes the socket even on handshake failure. The TLS state
    // contains pointers into itself and must stay at its final address.
    var scratch: Client.Scratch = .init;
    try connection.client.connect(io, socket, .{
        .host = host,
        .verify = .{ .bundle = bundle },
        .alpn = &protocols,
    }, &scratch);
    errdefer connection.client.deinit();
    const selected = connection.client.selectedAlpn() orelse return error.NoAlpn;
    if (!mem.eql(u8, selected, "h2")) return error.WrongAlpn;
    return mux.Mux.create(allocator, io, connection.handle(), options);
}

const Connection = struct {
    allocator: Allocator,
    client: Client,

    fn handle(self: *Connection) transport.Connection {
        return .{
            .reader = self.client.reader(),
            .writer = self.client.writer(),
            .protocol = .h2,
            .ptr = self,
            .vtable = &.{
                .shutdown = shutdown,
                .deinit = destroy,
                .setDeadline = setDeadline,
                .readCause = readCause,
                .writeCause = writeCause,
                .setCancel = setCancel,
            },
        };
    }

    fn shutdown(ptr: *anyopaque) void {
        const self: *Connection = @ptrCast(@alignCast(ptr));
        self.client.abort();
    }

    fn destroy(ptr: *anyopaque) void {
        const self: *Connection = @ptrCast(@alignCast(ptr));
        self.client.deinit();
        self.allocator.destroy(self);
    }

    fn setDeadline(
        _: *anyopaque,
        deadline: time.OptionalTimestamp,
    ) error{DeadlineUnsupported}!void {
        if (deadline.get() != null) return error.DeadlineUnsupported;
    }

    fn readCause(ptr: *const anyopaque) ?anyerror {
        const self: *const Connection = @ptrCast(@alignCast(ptr));
        return self.client.readError();
    }

    fn writeCause(ptr: *const anyopaque) ?anyerror {
        const self: *const Connection = @ptrCast(@alignCast(ptr));
        return self.client.writeError();
    }

    fn setCancel(_: *anyopaque, progress: ?transport.Progress) void {
        // A single exchange cannot install a hook on the shared reader.
        assert(progress == null);
    }
};
