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

pub const Exchange = common.Exchange;
pub const Handler = common.Handler;
pub const Request = common.Request;
pub const ResponseOptions = common.ResponseOptions;
pub const BodyMode = connection_mod.BodyMode;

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
    /// With `.none` and no connection timeouts, the next input delivers the wake.
    wait_fd: OptionalFd = .none,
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
            if (err == error.Canceled) return;
            if (err == error.Timeout) continue;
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
/// Timed I/O requires `Io.concurrent` and cancelable transport operations.
/// A handler wake leaves one read in flight, so the reader must support a
/// concurrent writer. `tls_std` supports this. Without `wait_fd` or connection
/// timeouts, the next input delivers the wake.
///
/// A connection timeout cancels the transport tasks and returns `error.Timeout`.
/// The engine joins all tasks before it returns. The caller owns transport
/// teardown. Do not flush the writer again after a timeout.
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

    var timers: Timers = .{ .config = &config, .started = started, .last_active = started };
    var pending: PendingRead = .init;
    defer pending.cancel(io);
    var out_buffer: [4096]u8 = undefined;
    var input: []const u8 = &.{};
    var stall_at: ?Io.Timestamp = null;
    const can_wait = config.wait_fd.get() != null or timers.enabled();

    while (true) {
        try io.checkCancel();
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
        // Sending unparks handlers. Give them a turn before the next read.
        if (progress or wrote) stall_at = null;
        if (input.len != 0 or wrote) continue;

        const close_at = timers.closeAt(&conn);
        const wake_at = if (can_wait) earlier(conn.wakeDeadline(), stall_at) else null;
        const until = earlier(close_at, wake_at);
        const n = pending.read(io, reader, config.read_buffer, until) catch |err| switch (err) {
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
            if (can_wait) try retryAfterEmptyRead(io, after, earlier(until, stall_at));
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
    done: Io.Event,
    task: ?Io.Future(Io.Reader.Error!usize),

    const init: PendingRead = .{ .done = .unset, .task = null };

    fn cancel(self: *PendingRead, io: Io) void {
        if (self.task) |*task| {
            // The connection ends here. Join before the caller reuses the buffer.
            _ = task.cancel(io) catch return;
        }
    }

    fn read(
        self: *PendingRead,
        io: Io,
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
            if (until == null) return readOnce(reader, buffer);
            self.done.reset();
            self.task = try io.concurrent(readTask, .{ io, reader, buffer, &self.done });
        }
        // Only the task touches the reader and its destination until the join.
        const timeout: Io.Timeout = if (until) |at|
            .{ .deadline = at.withClock(.awake) }
        else
            .none;
        try self.done.waitTimeout(io, timeout);
        const result = self.task.?.await(io);
        self.task = null;
        return result;
    }

    fn readTask(io: Io, reader: *Io.Reader, buffer: []u8, done: *Io.Event) Io.Reader.Error!usize {
        defer done.set(io);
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

/// Only an empty refill needs a retry delay. Ordinary socket reads sleep in `Io`.
fn retryAfterEmptyRead(io: Io, now: Io.Timestamp, until: ?Io.Timestamp) !void {
    const retry = earlier(now.addDuration(.fromMilliseconds(10)), until).?;
    if (retry.nanoseconds > now.nanoseconds) try retry.withClock(.awake).wait(io);
}

const Timers = struct {
    config: *const Config,
    started: Io.Timestamp,
    last_active: Io.Timestamp,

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
        return at;
    }

    fn flush(self: *Timers, io: Io, conn: *Connection, w: *Io.Writer, out: []u8) !bool {
        if (!conn.hasPendingOutput()) return false;
        while (conn.hasPendingOutput()) {
            const until = self.closeAt(conn);
            const n = conn.send(out);
            assert(n != 0);
            if (until) |at| {
                try writeBefore(io, w, out[0..n], at);
                const after: Io.Timestamp = .now(io, .awake);
                try checkDeadline(at, after);
                self.last_active = after;
            } else {
                try w.writeAll(out[0..n]);
                if (!conn.hasPendingOutput()) try w.flush();
            }
        }
        return true;
    }
};

fn checkDeadline(until: ?Io.Timestamp, now: Io.Timestamp) !void {
    if (until) |at| {
        if (now.nanoseconds >= at.nanoseconds) return error.Timeout;
    }
}

/// A writable socket can still block in either `writeAll` or `flush`. The
/// task borrows only the writer and one output slice, never the connection.
fn writeBefore(io: Io, w: *Io.Writer, bytes: []const u8, until: Io.Timestamp) !void {
    try checkDeadline(until, .now(io, .awake));
    var done: Io.Event = .unset;
    var task = try io.concurrent(writeTask, .{ io, w, bytes, &done });
    errdefer task.cancel(io) catch |err| {
        _ = @errorName(err);
    };
    try done.waitTimeout(io, .{ .deadline = until.withClock(.awake) });
    try task.await(io);
}

fn writeTask(io: Io, w: *Io.Writer, bytes: []const u8, done: *Io.Event) Io.Writer.Error!void {
    defer done.set(io);
    try w.writeAll(bytes);
    try w.flush();
}
