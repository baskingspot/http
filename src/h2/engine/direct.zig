//! An HTTP/2 server engine over std.Io, one connection per call.
//!
//! The engine owns the transport loop, not the exchange state. It feeds the
//! shared `Connection` core, flushes queued output, and waits on reads. One
//! connection is served at a time; the h2c example adds a thread per
//! connection. All deadlines use the awake clock. `Exchange.setDeadline`
//! wakes a handler. The connection timeouts end the call. The separate
//! `stall_timeout` bounds a run of empty reads.

const std = @import("std");
const assert = std.debug.assert;
const Io = std.Io;
const Allocator = std.mem.Allocator;

const OptionalFd = @import("stdx").posix.OptionalFd;

const shared = @import("../../engine/common.zig");
const session_mod = @import("../session.zig");
const Options = session_mod.Options;
const common = @import("common.zig");
const connection_mod = @import("connection.zig");
const Connection = connection_mod.Connection;
const direct_wait = @import("direct_wait.zig");
const Waiter = direct_wait.Waiter;

pub const Exchange = common.Exchange;
pub const Handler = common.Handler;
pub const Request = common.Request;
pub const ResponseOptions = common.ResponseOptions;
pub const BodyMode = connection_mod.BodyMode;
pub const Drain = direct_wait.Drain;

// ast-grep-ignore: public-struct-field-default -- options bag; defaults are the policy
pub const Config = struct {
    allocator: Allocator,
    /// Scratch for `Connection.receive`. Keep it separate from both I/O buffers.
    read_buffer: []u8,
    /// Writer storage for `serve` and `run`. `serveIo` uses `writer.buffer`.
    write_buffer: []u8,
    /// Engine slot count and the session's MAX_CONCURRENT_STREAMS.
    max_streams: u16 = 128,
    common: shared.Config = .{ .arena_retain_bytes = 4 * 1024 },
    session: Options = .{ .role = .server },
    /// `.buffered` runs the handler on the complete body. `.stream` runs it on
    /// the request head, so it can answer before END_STREAM.
    body_mode: BodyMode = .buffered,
    /// `serve` sets this from the stream. A TLS caller passes the socket handle.
    /// With a handle, a handler deadline can wake the engine during a read.
    /// The engine waits for the plaintext reader, not for socket readiness.
    /// Without a handle, drain, or timer, the next input delivers the wake.
    wait_fd: OptionalFd = .none,
    /// Share one signal across calls. `requestStop` also stops `run` in accept.
    drain: ?*Drain = null,
    /// From the first stop until all streams and output finish. Zero allows
    /// no grace period. Expiry returns `error.Timeout`.
    drain_timeout: Io.Duration = .fromSeconds(5),
    /// Time without a nonempty read or a completed output chunk (up to 4 KiB,
    /// including flush). Partial transport writes do not count. Zero disables it.
    idle_timeout: Io.Duration = .zero,
    /// Connection lifetime from the start of `serveIo`. Zero disables it.
    total_timeout: Io.Duration = .zero,
    /// Time until the first complete request head. Zero disables it.
    head_timeout: Io.Duration = .zero,
    /// Time from each head until END_STREAM or response start. Zero disables it.
    body_timeout: Io.Duration = .zero,
    /// The longest continuous run of zero-byte reads with nothing buffered
    /// before `serveIo` fails with `error.ReaderStalled`. Any other progress
    /// ends the run. Zero disables the bound.
    stall_timeout: Io.Duration = .fromSeconds(10),
};

/// Accept connections until a stop, cancellation, or unrecoverable accept error.
pub fn run(
    io: Io,
    listener: *Io.net.Server,
    handler: Handler,
    config: Config,
) !void {
    while (true) {
        const stream = accept(io, listener, config.drain) catch |err| switch (err) {
            error.ConnectionAborted, error.WouldBlock => continue,
            error.ProcessFdQuotaExceeded,
            error.SystemFdQuotaExceeded,
            error.SystemResources,
            => {
                const retry = Io.Timestamp.now(io, .awake).addDuration(.fromSeconds(1));
                direct_wait.delay(io, config.drain, retry) catch |sleep_err| switch (sleep_err) {
                    error.Canceled => return,
                };
                continue;
            },
            error.Canceled, error.DrainRequested => return,
            else => return err,
        };
        defer stream.close(io);

        serve(io, stream, handler, config) catch |err| {
            if (err == error.Canceled) return;
            if (err == error.Timeout) continue;
            handler.vtable.report_error(handler.ptr, err);
            continue;
        };
    }
}

fn accept(io: Io, listener: *Io.net.Server, drain: ?*Drain) !Io.net.Stream {
    const stop = drain orelse return listener.accept(io);
    if (stop.isRequested()) return error.DrainRequested;
    var waiter: Waiter = .init;
    waiter.attach(io, stop);
    defer waiter.detach(io);
    var task = try io.concurrent(acceptTask, .{ io, listener, &waiter });
    waiter.wait(io, .accept, null) catch |err| {
        // A successful accept can race either stop or cancellation.
        const stream = task.cancel(io) catch return err;
        stream.close(io);
        return err;
    };
    return task.await(io);
}

fn acceptTask(
    io: Io,
    listener: *Io.net.Server,
    waiter: *Waiter,
) Io.net.Server.AcceptError!Io.net.Stream {
    defer waiter.notify(io, .accept);
    return listener.accept(io);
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
    serveIo(io, &reader.interface, &writer.interface, handler, waited) catch |err| {
        if (err == error.ReadFailed) {
            if (reader.err) |cause| if (cause == error.Canceled) return error.Canceled;
        }
        // A drive error can mask cancellation during the final flush. A timeout,
        // however, cancels the write itself and must not stop the accept loop.
        if (err != error.Timeout) {
            if (writer.err) |cause| if (cause == error.Canceled) return error.Canceled;
        }
        return err;
    };
}

/// Serve one connection over an already-open reader/writer pair. This is the
/// TLS seam: a `tls_std` server hands its reader and writer here, and the h2
/// session runs over decrypted bytes.
///
/// `config.read_buffer`, `reader.buffer`, and `writer.buffer` must be disjoint.
/// Overlap returns `error.OverlappingBuffers` before any I/O.
///
/// Timed I/O and drain require `Io.concurrent` and cancelable transport operations.
/// A handler wake leaves one read in flight, so the reader must support a
/// concurrent writer. `tls_std` supports this. Without `wait_fd`, a drain signal,
/// or connection timeouts, the next input delivers the wake.
///
/// A drain sends GOAWAY and lets active streams finish. A connection or drain
/// timeout cancels the transport tasks and returns `error.Timeout`. The engine
/// joins all tasks before it returns. The caller owns transport teardown.
/// Do not flush the writer again after cancellation or a timeout.
///
/// A run of empty reads that lasts for `stall_timeout` causes
/// `error.ReaderStalled`. Signal end of input with `error.EndOfStream`.
pub fn serveIo(
    io: Io,
    reader: *Io.Reader,
    writer: *Io.Writer,
    handler: Handler,
    config: Config,
) !void {
    if (config.read_buffer.len == 0) return error.NoBuffer;
    // A flush can run while the reader owns its destination or while the
    // session still needs the tail of a previous read.
    if (overlaps(config.read_buffer, writer.buffer) or
        overlaps(config.read_buffer, reader.buffer) or
        overlaps(reader.buffer, writer.buffer)) return error.OverlappingBuffers;

    const started: Io.Timestamp = .now(io, .awake);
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
    conn.start(started);

    var timers: Timers = .{
        .config = &config,
        .started = started,
        .last_active = started,
        .waiter = .init,
        .drain_until = null,
    };
    if (config.drain) |stop| timers.waiter.attach(io, stop);
    defer timers.waiter.detach(io);
    var pending: PendingRead = .init;
    defer pending.cancel(io);
    var out_buffer: [4096]u8 = undefined;
    var input: []const u8 = &.{};
    var stall_at: ?Io.Timestamp = null;
    const can_wait = config.wait_fd.get() != null or config.drain != null or timers.enabled();

    while (true) {
        try io.checkCancel();
        try timers.checkStop(io, &conn);
        const now: Io.Timestamp = .now(io, .awake);
        try checkDeadline(timers.closeAt(&conn), now);
        if (input.len != 0) {
            const consumed = conn.receive(input);
            if (consumed == 0) return error.InputFull;
            input = input[consumed..];
        }
        const progress = conn.drive(now) catch |err| {
            // A failed final flush can leave the transport unsafe to reuse.
            _ = timers.flush(io, &conn, writer, &out_buffer) catch |flush_err| switch (flush_err) {
                error.Canceled, error.Timeout => return flush_err,
                else => return err,
            };
            return err;
        };
        const wrote = try timers.flush(io, &conn, writer, &out_buffer);
        if (conn.isClosed()) return;
        if (timers.drain_until != null and !conn.hasActiveStreams()) return;
        // Sending unparks handlers. Give them a turn before the next read.
        if (progress or wrote) stall_at = null;
        if (input.len != 0 or wrote) continue;

        const close_at = timers.closeAt(&conn);
        const wake_at = if (can_wait) earlier(conn.wakeDeadline(), stall_at) else null;
        const until = earlier(close_at, wake_at);
        const n = pending.read(
            io,
            &timers.waiter,
            reader,
            config.read_buffer,
            until,
        ) catch |err| switch (err) {
            error.DrainRequested => continue,
            error.EndOfStream => return,
            error.Timeout => {
                try checkDeadline(close_at, .now(io, .awake));
                if (stall_at) |at| {
                    if (at.nanoseconds == until.?.nanoseconds) return error.ReaderStalled;
                }
                stall_at = null;
                continue;
            },
            else => return err,
        };
        // A late read cannot extend the idle deadline or clear a head/body limit.
        const after: Io.Timestamp = .now(io, .awake);
        try checkDeadline(close_at, after);
        if (n == 0) {
            if (stall_at) |at| {
                if (after.nanoseconds >= at.nanoseconds) return error.ReaderStalled;
            } else if (config.stall_timeout.nanoseconds > 0) {
                stall_at = after.addDuration(config.stall_timeout);
            }
            if (can_wait) {
                const retry_at = after.addDuration(.fromMilliseconds(10));
                const retry = earlier(retry_at, earlier(until, stall_at)).?;
                if (retry.nanoseconds > after.nanoseconds) {
                    try direct_wait.delay(io, timers.waiter.drain, retry);
                }
            }
            continue;
        }
        timers.last_active = after;
        stall_at = null;
        input = config.read_buffer[0..n];
    }
}

fn overlaps(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    const left = @intFromPtr(a.ptr);
    const right = @intFromPtr(b.ptr);
    return if (left <= right) right - left < a.len else left - right < b.len;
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

/// TLS can hold plaintext or whole records outside `Reader.buffered()`. Only
/// a read can tell. A timer must not discard a read that races the wake.
const PendingRead = struct {
    task: ?Io.Future(Io.Reader.Error!usize),

    const init: PendingRead = .{ .task = null };

    fn cancel(self: *PendingRead, io: Io) void {
        if (self.task) |*task| {
            // The connection ends here. Join before the caller reuses the buffer.
            _ = task.cancel(io) catch return;
        }
    }

    fn read(
        self: *PendingRead,
        io: Io,
        waiter: *Waiter,
        reader: *Io.Reader,
        buffer: []u8,
        until: ?Io.Timestamp,
    ) !usize {
        if (until) |at| {
            if (Io.Timestamp.now(io, .awake).nanoseconds >= at.nanoseconds) return error.Timeout;
        }
        if (self.task == null) {
            // `readVec` can block for more after it copies a short buffered tail.
            const buffered = takeBuffered(reader, buffer);
            if (buffered != 0) return buffered;
            if (until == null and waiter.drain == null) return readOnce(reader, buffer);
            self.task = try io.concurrent(readTask, .{ io, reader, buffer, waiter });
        }
        // Only the task touches the reader and its destination until the join.
        try waiter.wait(io, .read, until);
        const result = self.task.?.await(io);
        self.task = null;
        return result;
    }

    fn readTask(io: Io, reader: *Io.Reader, buffer: []u8, waiter: *Waiter) Io.Reader.Error!usize {
        defer waiter.notify(io, .read);
        return readOnce(reader, buffer);
    }

    fn readOnce(reader: *Io.Reader, buffer: []u8) Io.Reader.Error!usize {
        var vecs: [1][]u8 = .{buffer};
        const n = try reader.readVec(&vecs);
        return if (n == 0) takeBuffered(reader, buffer) else n;
    }
};

fn earlier(a: ?Io.Timestamp, b: ?Io.Timestamp) ?Io.Timestamp {
    const left = a orelse return b;
    const right = b orelse return left;
    return if (left.nanoseconds <= right.nanoseconds) left else right;
}

const Timers = struct {
    config: *const Config,
    started: Io.Timestamp,
    last_active: Io.Timestamp,
    waiter: Waiter,
    drain_until: ?Io.Timestamp,

    fn checkStop(self: *Timers, io: Io, conn: *Connection) !void {
        const at = self.waiter.stopTime() orelse return;
        self.waiter.detach(io);
        self.drain_until = at.addDuration(self.config.drain_timeout);
        try conn.beginDrain();
    }

    fn enabled(self: *const Timers) bool {
        return self.config.idle_timeout.nanoseconds > 0 or
            self.config.total_timeout.nanoseconds > 0 or
            self.config.head_timeout.nanoseconds > 0 or
            self.config.body_timeout.nanoseconds > 0;
    }

    fn closeAt(self: *const Timers, conn: *const Connection) ?Io.Timestamp {
        const config = self.config;
        var at: ?Io.Timestamp = null;
        if (config.head_timeout.nanoseconds > 0 or config.body_timeout.nanoseconds > 0) {
            at = conn.deadline();
        }
        if (config.total_timeout.nanoseconds > 0) {
            at = earlier(at, self.started.addDuration(config.total_timeout));
        }
        if (config.idle_timeout.nanoseconds > 0) {
            at = earlier(at, self.last_active.addDuration(config.idle_timeout));
        }
        return earlier(at, self.drain_until);
    }

    fn flush(self: *Timers, io: Io, conn: *Connection, w: *Io.Writer, out: []u8) !bool {
        if (!conn.hasPendingOutput()) return false;
        while (conn.hasPendingOutput()) {
            try self.checkStop(io, conn);
            const n = conn.send(out);
            assert(n != 0);
            if (self.waiter.drain != null or self.closeAt(conn) != null) {
                try self.writeBefore(io, conn, w, out[0..n]);
                const after: Io.Timestamp = .now(io, .awake);
                try checkDeadline(self.closeAt(conn), after);
                self.last_active = after;
            } else {
                try w.writeAll(out[0..n]);
                if (!conn.hasPendingOutput()) try w.flush();
            }
        }
        return true;
    }

    /// A stop can arrive inside `writeAll` or `flush`. Keep the same write
    /// alive, but bound it by the deadline from the first stop.
    fn writeBefore(
        self: *Timers,
        io: Io,
        conn: *Connection,
        w: *Io.Writer,
        bytes: []const u8,
    ) !void {
        const until = self.closeAt(conn);
        try checkDeadline(until, .now(io, .awake));
        var task = try io.concurrent(writeTask, .{ io, w, bytes, &self.waiter });
        errdefer task.cancel(io) catch |err| {
            _ = @errorName(err);
        };
        self.waiter.wait(io, .write, until) catch |err| switch (err) {
            error.DrainRequested => {
                try self.checkStop(io, conn);
                const adjusted = self.closeAt(conn);
                try checkDeadline(adjusted, .now(io, .awake));
                try self.waiter.wait(io, .write, adjusted);
            },
            else => return err,
        };
        try task.await(io);
    }
};

fn checkDeadline(until: ?Io.Timestamp, now: Io.Timestamp) !void {
    if (until) |at| {
        if (now.nanoseconds >= at.nanoseconds) return error.Timeout;
    }
}

fn writeTask(io: Io, w: *Io.Writer, bytes: []const u8, waiter: *Waiter) Io.Writer.Error!void {
    defer waiter.notify(io, .write);
    try w.writeAll(bytes);
    try w.flush();
}
