//! Linux transport edge for the readiness engines.

const std = @import("std");
const Io = std.Io;
const mem = std.mem;
const linux = std.os.linux;
const posix = std.posix;

const stdx = @import("stdx");

pub const fd_t = linux.fd_t;

pub const Listener = struct {
    fd: fd_t,
    address: Io.net.IpAddress,

    pub fn deinit(self: *Listener) void {
        // A dead listener is marked with fd = -1 and teardown must tolerate
        // it; Io.Threaded.closeFd treats EBADF as a bug (unreachable in
        // Debug), so the platform edge keeps a raw best-effort close.
        _ = linux.close(self.fd);
        self.* = undefined;
    }
};

pub const Stop = struct {
    read_fd: fd_t,
    write_fd: fd_t,

    pub fn init() !Stop {
        // std.Io has no eventfd wrapper; the readiness loop registers this
        // descriptor directly with poll/epoll.
        const rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(rc) != .SUCCESS) return error.EventfdFailed;
        const fd: fd_t = @intCast(rc);
        return .{ .read_fd = fd, .write_fd = fd };
    }

    pub fn deinit(self: Stop) void {
        Io.Threaded.closeFd(self.read_fd);
    }

    pub fn wake(self: Stop) void {
        // std.posix has no write wrapper in 0.17 and std.Io has no eventfd
        // API, so the wake word goes straight to the eventfd.
        var one: u64 = 1;
        _ = linux.write(self.write_fd, mem.asBytes(&one), @sizeOf(u64));
    }
};

pub const AcceptError = error{
    ConnectionAborted,
    ListenerFailed,
    SystemResources,
};

pub fn accept(listener_fd: fd_t) AcceptError!?fd_t {
    // Keep the raw accept: the readiness loop owns the wait set and requires
    // the accepted descriptor to be NONBLOCK|CLOEXEC. Io.net.Server.accept
    // runs on an Io backend and returns a blocking stream.
    while (true) {
        const rc = linux.accept4(
            listener_fd,
            null,
            null,
            linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC,
        );
        switch (linux.errno(rc)) {
            .SUCCESS => return @intCast(rc),
            .AGAIN => return null,
            .INTR => continue,
            .CONNABORTED, .PROTO, .PERM => return error.ConnectionAborted,
            .BADF, .FAULT, .INVAL, .NOTSOCK => return error.ListenerFailed,
            else => return error.SystemResources,
        }
    }
}

pub fn read(fd: fd_t, buf: []u8) !usize {
    return posix.read(fd, buf) catch |err| switch (err) {
        error.WouldBlock => error.WouldBlock,
        else => error.ReadFailed,
    };
}

pub const SendError = error{ WouldBlock, BrokenPipe };

pub fn send(fd: fd_t, head: []const u8, body: []const u8) SendError!usize {
    var iov: [2]posix.iovec_const = undefined;
    var iov_len: usize = 0;
    if (head.len != 0) {
        iov[iov_len] = .{ .base = head.ptr, .len = head.len };
        iov_len += 1;
    }
    if (body.len != 0) {
        iov[iov_len] = .{ .base = body.ptr, .len = body.len };
        iov_len += 1;
    }
    const msg: linux.msghdr_const = .{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = iov_len,
        .control = null,
        .controllen = 0,
        .flags = 0,
    };
    // Keep the raw nonblocking sendmsg: the readiness loop owns the wait set
    // and expects WouldBlock here instead of waiting inside Io.net.Stream's
    // writer, and one sendmsg carries the head and body slices together.
    while (true) {
        const rc = linux.sendmsg(fd, &msg, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL);
        switch (linux.errno(rc)) {
            .SUCCESS => return @intCast(rc),
            .INTR => continue,
            .AGAIN => return error.WouldBlock,
            .PIPE, .CONNRESET => return error.BrokenPipe,
            else => return error.BrokenPipe,
        }
    }
}

pub fn close(fd: fd_t) void {
    Io.Threaded.closeFd(fd);
}

pub fn openListener(address: Io.net.IpAddress, tcp_defer_accept: bool) !Listener {
    const family: u32 = switch (address) {
        .ip4 => linux.AF.INET,
        .ip6 => linux.AF.INET6,
    };
    // Keep the listener raw: the readiness loop owns its wait set and needs a
    // nonblocking descriptor. IpAddress.listen runs on an Io backend (which
    // this edge does not have), returns a blocking socket, and its
    // reuse_address also turns on SO_REUSEPORT; it cannot set
    // TCP_DEFER_ACCEPT before listen either.
    const fd_rc = linux.socket(
        family,
        linux.SOCK.STREAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK,
        0,
    );
    if (linux.errno(fd_rc) != .SUCCESS) return error.SocketFailed;
    const fd: fd_t = @intCast(fd_rc);
    errdefer Io.Threaded.closeFd(fd);

    // The listener stays raw (see above), so the socket options go through
    // stdx.posix.setsockopt, which takes a raw level and option name. std has
    // no TCP_DEFER_ACCEPT wrapper.
    stdx.posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.REUSEADDR, 1) catch
        return error.SocketOptionFailed;

    if (tcp_defer_accept) {
        stdx.posix.setsockopt(fd, posix.IPPROTO.TCP, posix.TCP.DEFER_ACCEPT, 1) catch
            return error.SocketOptionFailed;
    }

    switch (address) {
        .ip4 => |a| {
            var sa: linux.sockaddr.in = .{
                .port = mem.nativeToBig(u16, a.port),
                .addr = @bitCast(a.bytes),
            };
            // Raw bind: IpAddress.bind allocates a fresh blocking socket
            // through Io; this fd is already nonblocking and configured.
            const bind_rc = linux.bind(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in));
            switch (linux.errno(bind_rc)) {
                .SUCCESS => {},
                .ADDRINUSE => return error.AddressInUse,
                else => return error.BindFailed,
            }
        },
        .ip6 => |a| {
            var sa: linux.sockaddr.in6 = .{
                .port = mem.nativeToBig(u16, a.port),
                .flowinfo = a.flow,
                .addr = a.bytes,
                .scope_id = a.interface.index,
            };
            // Raw bind: same reason as the IPv4 branch above.
            const bind_rc = linux.bind(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in6));
            switch (linux.errno(bind_rc)) {
                .SUCCESS => {},
                .ADDRINUSE => return error.AddressInUse,
                else => return error.BindFailed,
            }
        },
    }

    // Raw listen: IpAddress.listen creates its own socket through Io and would
    // also set SO_REUSEPORT; this is already a raw nonblocking fd owned by the
    // readiness loop.
    const listen_rc = linux.listen(fd, 128);
    if (linux.errno(listen_rc) != .SUCCESS) return error.ListenFailed;

    const bound: Io.net.IpAddress = switch (address) {
        .ip4 => .{ .ip4 = stdx.posix.getsockname(fd) catch return error.GetsocknameFailed },
        .ip6 => blk: {
            // stdx.posix.getsockname decodes only AF_INET, and std has no
            // getsockname wrapper in 0.17, so the IPv6 query stays raw.
            var storage: linux.sockaddr.storage = undefined;
            var len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
            const name_rc = linux.getsockname(fd, @ptrCast(&storage), &len);
            if (linux.errno(name_rc) != .SUCCESS) return error.GetsocknameFailed;
            const sa: *const linux.sockaddr.in6 = @ptrCast(&storage);
            break :blk .{ .ip6 = .{
                .bytes = sa.addr,
                .port = mem.bigToNative(u16, sa.port),
                .flow = sa.flowinfo,
                .interface = .{ .index = sa.scope_id },
            } };
        },
    };

    return .{ .fd = fd, .address = bound };
}
