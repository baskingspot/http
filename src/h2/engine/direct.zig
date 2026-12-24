//! An HTTP/2 server engine over std.Io, one connection per call.
//!
//! The engine owns the transport loop, not the exchange state. It feeds the
//! shared `Connection` core, flushes queued output, and waits on reads. One
//! connection is served at a time; the h2c example adds a thread per
//! connection. Handler wakes (`Exchange.setDeadline`) are delivered on the
//! awake clock; the engine's own close deadlines are not enforced, like
//! `h1.engine.direct`. The separate `stall_timeout` bounds reads that make no
//! progress.

const builtin = @import("builtin");
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const assert = std.debug.assert;
const posix = std.posix;

const OptionalFd = @import("stdx").posix.OptionalFd;

const shared = @import("../../engine/common.zig");
const session_mod = @import("../session.zig");
const Options = session_mod.Options;
const common = @import("common.zig");
const connection_mod = @import("connection.zig");
const Connection = connection_mod.Connection;

pub const Exchange = common.Exchange;
pub const Handler = common.Handler;
pub const Request = common.Request;
pub const ResponseOptions = common.ResponseOptions;
pub const BodyMode = connection_mod.BodyMode;

/// A signal that drains every connection served with its `read_fd` as
/// `Config.drain_fd`. `wake` it once; it stays raised until `deinit`.
pub const Drain = switch (builtin.os.tag) {
    .linux => @import("../../transport/platform_linux.zig").Stop,
    .macos => @import("../../transport/platform_darwin.zig").Stop,
    else => @compileError("Drain needs an eventfd or a pipe on this platform"),
};

// ast-grep-ignore: public-struct-field-default -- options bag; defaults are the policy
pub const Config = struct {
    allocator: Allocator,
    /// Transport read scratch fed to `Connection.receive`.
    read_buffer: []u8,
    /// The `std.Io` writer's buffer.
    write_buffer: []u8,
    /// Engine slot count and the session's MAX_CONCURRENT_STREAMS.
    max_streams: u16 = 128,
    common: shared.Config = .{ .arena_retain_bytes = 4 * 1024 },
    session: Options = .{ .role = .server },
    /// `.buffered` runs the handler on the complete body. `.stream` runs it on
    /// the request head, so it can answer before END_STREAM.
    body_mode: BodyMode = .buffered,
    /// The transport socket, when the engine can wait on it. A handler that
    /// parks with `Exchange.setDeadline` is woken at that time even if the
    /// peer sends nothing: the read waits on this fd only until the earliest
    /// armed wake. `.none` keeps the plain blocking read, where a wake arrives
    /// together with the next input. `serve` sets it from the stream; a TLS
    /// caller passes the transport's socket handle.
    wait_fd: OptionalFd = .none,
    /// The longest continuous run of zero-byte reads with nothing buffered
    /// before `serveIo` fails with `error.ReaderStalled`. Any other progress
    /// ends the run. Zero disables the bound.
    stall_timeout: Io.Duration = .fromSeconds(10),
    /// When this fd turns readable, the connection drains: it sends GOAWAY,
    /// refuses new streams, and returns once its open streams finish or
    /// `drain_timeout` passes. One `Drain` shared by every connection stops
    /// them together. Needs `wait_fd`. While it is set, waits are a poll that
    /// cancelation does not interrupt, so wake the drain to stop.
    drain_fd: OptionalFd = .none,
    /// How long a drain waits for open streams. Zero waits as long as they take.
    drain_timeout: Io.Duration = .fromSeconds(5),
    /// No open stream for this long starts a drain. Zero disables it.
    idle_timeout: Io.Duration = .zero,
    /// The connection age that starts a drain. Zero disables it.
    total_timeout: Io.Duration = .zero,
    /// Time from accept until the first request head; the connection closes
    /// when it passes. Zero disables it.
    head_timeout: Io.Duration = .zero,
    /// Time from a request head to its END_STREAM; the connection closes when
    /// it passes. Zero disables it.
    ///
    /// Every timer here is enforced while waiting only with `wait_fd`; without
    /// it, the timers are checked when input arrives.
    body_timeout: Io.Duration = .zero,
};

/// Accept connections until an unrecoverable accept error.
pub fn run(
    io: Io,
    listener: *Io.net.Server,
    handler: Handler,
    config: Config,
) !void {
    while (true) {
        const stream = listener.accept(io) catch |err| switch (err) {
            error.ConnectionAborted, error.WouldBlock => continue,
            error.ProcessFdQuotaExceeded,
            error.SystemFdQuotaExceeded,
            error.SystemResources,
            => {
                io.sleep(.fromSeconds(1), .awake) catch |sleep_err| switch (sleep_err) {
                    error.Canceled => return,
                };
                continue;
            },
            error.Canceled => return,
            else => return err,
        };
        defer stream.close(io);

        serve(io, stream, handler, config) catch |err| {
            handler.vtable.report_error(handler.ptr, err);
            continue;
        };
    }
}

/// Serve one connection over a transport stream.
pub fn serve(
    io: Io,
    stream: Io.net.Stream,
    handler: Handler,
    config: Config,
) !void {
    if (config.read_buffer.len == 0 or config.write_buffer.len == 0) {
        return error.NoBuffer;
    }

    var reader = stream.reader(io, &.{});
    var writer = stream.writer(io, config.write_buffer);
    var waited = config;
    waited.wait_fd = .init(stream.socket.handle);
    const ending = try serveLoop(io, &reader.interface, &writer.interface, handler, waited);
    if (ending == .drained) linger(io, stream, config.read_buffer);
}

/// How long a drained connection reads after it stops sending.
const linger_timeout: Io.Duration = .fromSeconds(1);

/// Stop sending, then read until the peer closes or `linger_timeout` passes.
/// A close with the peer's bytes unread makes the kernel send a reset, which
/// can discard the GOAWAY before the peer reads it.
fn linger(io: Io, stream: Io.net.Stream, scratch: []u8) void {
    stream.shutdown(io, .send) catch return;
    const until: Io.Timestamp = Io.Timestamp.now(io, .awake).addDuration(linger_timeout);
    while (true) {
        const current: Io.Timestamp = .now(io, .awake);
        if (reached(current, until)) return;
        const ready = pollInput(stream.socket.handle, until, current) catch return;
        if (!ready) return;
        const n = posix.read(stream.socket.handle, scratch) catch return;
        if (n == 0) return;
    }
}

/// Serve one connection over an already-open reader/writer pair. This is the
/// TLS seam: a `tls_std` server hands its reader and writer here, and the h2
/// session runs over decrypted bytes.
///
/// A handler that parks with `Exchange.setDeadline` is woken at that time:
/// with `wait_fd` set the read waits on the socket only until the earliest
/// wake, and the clock drives the rest. Bytes the reader already holds are fed
/// to the connection before either wait or read touches the transport, because
/// the socket cannot report them. Without `wait_fd`, a wake arrives with the
/// next input, because the plain read has no timeout. This call blocks until
/// the connection ends. A zero-byte read with an empty reader buffer reads
/// again. If that run lasts for `stall_timeout`, the call fails with
/// `error.ReaderStalled`. Without `wait_fd`, a continuous run of empty reads
/// busy-spins until the bound expires. Signal end of input with
/// `error.EndOfStream`.
pub fn serveIo(
    io: Io,
    reader: *Io.Reader,
    writer: *Io.Writer,
    handler: Handler,
    config: Config,
) !void {
    _ = try serveLoop(io, reader, writer, handler, config);
}

const Ending = enum { closed, drained };

fn serveLoop(
    io: Io,
    reader: *Io.Reader,
    writer: *Io.Writer,
    handler: Handler,
    config: Config,
) !Ending {
    if (config.read_buffer.len == 0) return error.NoBuffer;
    // The drain signal is polled together with the socket.
    if (config.drain_fd.get() != null and config.wait_fd.get() == null) return error.NoWaitFd;

    var conn: Connection = try .init(.{
        .allocator = config.allocator,
        .handler = handler,
        .max_streams = config.max_streams,
        .body_bytes = config.common.body_bytes,
        .arena_retain_bytes = config.common.arena_retain_bytes,
        .session = config.session,
        .body_mode = config.body_mode,
        .head_timeout = config.head_timeout,
        .body_timeout = config.body_timeout,
    });
    defer conn.deinit();

    const started: Io.Timestamp = .now(io, .awake);
    conn.start(started);
    var lifetime: Lifetime = .{ .config = &config, .idle_since = started };

    var out_buffer: [4096]u8 = undefined;
    var stall_started: ?Io.Timestamp = null;

    while (true) {
        const now: Io.Timestamp = .now(io, .awake);
        const made_progress = conn.drive(now) catch |err| {
            flush(&conn, writer, &out_buffer) catch |flush_err| {
                _ = @errorName(flush_err);
            };
            return err;
        };
        if (made_progress) stall_started = null;
        if (try flushAndReport(&conn, writer, &out_buffer)) stall_started = null;
        if (try conn.drive(now)) {
            stall_started = null;
            continue;
        }
        if (conn.isClosed()) {
            try flush(&conn, writer, &out_buffer);
            return .closed;
        }
        switch (lifetime.check(&conn, now, started)) {
            .serve => {},
            .drain => {
                // Loop so the GOAWAY is flushed before the wait.
                try lifetime.beginDrain(&conn, now);
                continue;
            },
            .close => {
                try flush(&conn, writer, &out_buffer);
                return if (lifetime.draining) .drained else .closed;
            },
        }

        // Serve the bytes the reader already holds before touching the
        // socket. A buffered reader hands those out of its own buffer, so
        // neither a wait nor a transport read may come first: the socket
        // cannot report them, and `readVec` blocks in the transport for the
        // rest of the caller's buffer after copying what it had.
        var n = takeBuffered(reader, config.read_buffer);
        if (n == 0) {
            // A parked handler's wake time, a connection timer, or the drain
            // signal can end the wait before input does, so it is delivered
            // without cross traffic on the connection.
            switch (try waitForInput(io, &conn, &lifetime, started)) {
                .input => {},
                .timer => {
                    stall_started = null;
                    continue;
                },
                .drain => {
                    try lifetime.beginDrain(&conn, .now(io, .awake));
                    stall_started = null;
                    continue;
                },
            }

            var vecs: [1][]u8 = .{config.read_buffer};
            n = reader.readVec(&vecs) catch |err| switch (err) {
                error.EndOfStream => return .closed,
                error.ReadFailed => return err,
            };
            if (n == 0) {
                // A buffered reader can fill its own buffer and return zero.
                const take = takeBuffered(reader, config.read_buffer);
                if (take == 0) {
                    const current: Io.Timestamp = .now(io, .awake);
                    if (stall_started) |began| {
                        if (config.stall_timeout.nanoseconds > 0) {
                            const elapsed = began.durationTo(current);
                            if (elapsed.nanoseconds >= config.stall_timeout.nanoseconds) {
                                return error.ReaderStalled;
                            }
                        }
                    } else {
                        stall_started = current;
                    }
                    if (config.wait_fd.get()) |fd| {
                        try waitForStalledInput(
                            io,
                            &conn,
                            fd,
                            stall_started.?,
                            config.stall_timeout,
                        );
                    }
                    continue;
                }
                n = take;
            }
        }
        stall_started = null;

        var offset: usize = 0;
        while (offset < n) {
            const consumed = conn.receive(config.read_buffer[offset..n]);
            if (consumed == 0) {
                if (conn.isClosed()) try flush(&conn, writer, &out_buffer);
                return error.InputFull;
            }
            offset += consumed;

            _ = conn.drive(now) catch |err| {
                flush(&conn, writer, &out_buffer) catch |flush_err| {
                    _ = @errorName(flush_err);
                };
                return err;
            };
            if (conn.isClosed()) {
                try flush(&conn, writer, &out_buffer);
                return .closed;
            }
        }
    }
}

/// Copy up to `read_buffer.len` bytes out of the reader's own buffer. Never
/// touches the transport, so it cannot block.
fn takeBuffered(reader: *Io.Reader, read_buffer: []u8) usize {
    const buffered = reader.buffered();
    const take = @min(buffered.len, read_buffer.len);
    if (take != 0) {
        @memcpy(read_buffer[0..take], buffered[0..take]);
        reader.toss(take);
    }
    return take;
}

/// The connection-level timers: the drain, idle and age, and the engine's own
/// head and body deadlines.
const Lifetime = struct {
    config: *const Config,
    /// When the connection last had no open stream; null while one is open.
    idle_since: ?Io.Timestamp,
    /// `Connection.requests_started` when `check` last ran.
    requests_seen: u64 = 0,
    draining: bool = false,
    drain_until: ?Io.Timestamp = null,

    const Action = enum { serve, drain, close };

    fn check(
        self: *Lifetime,
        conn: *const Connection,
        now: Io.Timestamp,
        started: Io.Timestamp,
    ) Action {
        if (conn.deadline()) |at| {
            if (reached(now, at)) return .close;
        }
        if (self.draining) {
            if (!conn.hasActiveStreams() and !conn.hasPendingOutput()) return .close;
            if (self.drain_until) |until| {
                if (reached(now, until)) return .close;
            }
            return .serve;
        }
        const started_any = conn.requests_started != self.requests_seen;
        self.requests_seen = conn.requests_started;
        if (conn.hasActiveStreams()) {
            self.idle_since = null;
        } else if (self.idle_since == null or started_any) {
            self.idle_since = now;
        }
        if (self.drainAt(started)) |at| {
            if (reached(now, at)) return .drain;
        }
        return .serve;
    }

    fn beginDrain(self: *Lifetime, conn: *Connection, now: Io.Timestamp) !void {
        assert(!self.draining);
        try conn.beginDrain();
        self.draining = true;
        if (self.config.drain_timeout.nanoseconds > 0) {
            self.drain_until = now.addDuration(self.config.drain_timeout);
        }
    }

    /// When idleness or age starts a drain, if either is set.
    fn drainAt(self: *const Lifetime, started: Io.Timestamp) ?Io.Timestamp {
        var at: ?Io.Timestamp = null;
        if (self.config.total_timeout.nanoseconds > 0) {
            at = started.addDuration(self.config.total_timeout);
        }
        if (self.config.idle_timeout.nanoseconds > 0) {
            if (self.idle_since) |since| {
                at = earlier(at, since.addDuration(self.config.idle_timeout));
            }
        }
        return at;
    }

    /// The earliest time `check` can answer differently.
    fn deadline(
        self: *const Lifetime,
        conn: *const Connection,
        started: Io.Timestamp,
    ) ?Io.Timestamp {
        const at = conn.deadline();
        if (self.draining) return earlier(at, self.drain_until);
        return earlier(at, self.drainAt(started));
    }
};

const Wait = enum { input, timer, drain };

/// Wait for input, the earliest timer, or the drain signal. `.input` with no
/// fd to poll, or nothing to wait for, sends the caller to the plain blocking
/// read. `.timer` means a handler wake or a connection timer is due: the
/// caller loops and `drive` or `Lifetime.check` acts on it.
fn waitForInput(io: Io, conn: *Connection, lifetime: *const Lifetime, started: Io.Timestamp) !Wait {
    const fd = lifetime.config.wait_fd.get() orelse return .input;
    // The drain fd stays readable once woken, so a draining connection stops polling it.
    const drain_fd = if (lifetime.draining) null else lifetime.config.drain_fd.get();
    const until = earlier(conn.wakeDeadline(), lifetime.deadline(conn, started));
    if (until == null and drain_fd == null) return .input;

    const current: Io.Timestamp = .now(io, .awake);
    if (until) |at| {
        if (reached(current, at)) return .timer;
    }
    const ready = try pollReady(fd, drain_fd, until, current);
    if (ready.drain) return .drain;
    if (ready.input) return .input;
    return .timer;
}

fn reached(now: Io.Timestamp, at: Io.Timestamp) bool {
    return now.nanoseconds >= at.nanoseconds;
}

fn earlier(a: ?Io.Timestamp, b: ?Io.Timestamp) ?Io.Timestamp {
    const x = a orelse return b;
    const y = b orelse return a;
    return if (y.nanoseconds < x.nanoseconds) y else x;
}

/// Wait for input after an empty read. A handler wake still runs first. An
/// infinite poll is correct only when the caller disabled the stall bound.
fn waitForStalledInput(
    io: Io,
    conn: *Connection,
    fd: posix.fd_t,
    stall_started: Io.Timestamp,
    timeout: Io.Duration,
) !void {
    const current: Io.Timestamp = .now(io, .awake);
    const wake_at = conn.wakeDeadline();
    if (wake_at) |at| {
        if (current.nanoseconds >= at.nanoseconds) return;
    }

    var wait_at: ?Io.Timestamp = null;
    var wait_for_stall = false;
    if (timeout.nanoseconds > 0) {
        const stall_at = stall_started.addDuration(timeout);
        if (current.nanoseconds >= stall_at.nanoseconds) return error.ReaderStalled;
        wait_at = stall_at;
        wait_for_stall = true;
    }
    if (wake_at) |at| {
        if (wait_at == null or at.nanoseconds < wait_at.?.nanoseconds) {
            wait_at = at;
            wait_for_stall = false;
        }
    }
    if (try pollInput(fd, wait_at, current)) return;
    if (wait_for_stall) return error.ReaderStalled;
}

/// True means input or a hangup is ready. False means the deadline expired.
fn pollInput(fd: posix.fd_t, deadline: ?Io.Timestamp, current: Io.Timestamp) !bool {
    return (try pollReady(fd, null, deadline, current)).input;
}

/// Input or a hangup on `fd`, the drain signal, or neither once the deadline expired.
fn pollReady(
    fd: posix.fd_t,
    drain_fd: ?posix.fd_t,
    deadline: ?Io.Timestamp,
    current: Io.Timestamp,
) !struct { input: bool, drain: bool } {
    var ms: i32 = -1;
    if (deadline) |at| {
        const remaining = at.nanoseconds - current.nanoseconds;
        const bounded: u64 = @intCast(@min(remaining, std.math.maxInt(i64)));
        ms = @intCast(@min(
            (bounded + std.time.ns_per_ms - 1) / std.time.ns_per_ms,
            std.math.maxInt(i32),
        ));
    }
    var fds = [_]posix.pollfd{
        .{ .fd = fd, .events = posix.POLL.IN, .revents = 0 },
        .{ .fd = drain_fd orelse -1, .events = posix.POLL.IN, .revents = 0 },
    };
    const ready_mask = posix.POLL.IN | posix.POLL.HUP | posix.POLL.ERR;
    _ = try posix.poll(fds[0..if (drain_fd == null) 1 else 2], ms);
    return .{
        .input = fds[0].revents & ready_mask != 0,
        .drain = drain_fd != null and fds[1].revents & ready_mask != 0,
    };
}

fn flush(conn: *Connection, w: *Io.Writer, out: []u8) !void {
    _ = try flushAndReport(conn, w, out);
}

fn flushAndReport(conn: *Connection, w: *Io.Writer, out: []u8) !bool {
    var wrote = false;
    while (true) {
        const n = conn.send(out);
        if (n == 0) break;
        wrote = true;
        try w.writeAll(out[0..n]);
    }
    try w.flush();
    return wrote;
}
