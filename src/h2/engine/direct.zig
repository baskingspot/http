//! An HTTP/2 server engine over std.Io, one connection per call.
//!
//! The engine owns the transport loop, not the exchange state. It feeds the
//! shared `Connection` core, flushes queued output, and waits on reads. One
//! connection is served at a time; the h2c example adds a thread per
//! connection. Handler wakes (`Exchange.setDeadline`) are delivered on the
//! awake clock; the engine's own close deadlines are not enforced, like
//! `h1.engine.direct`. The separate `stall_timeout` bounds reads that make no
//! progress.

const std = @import("std");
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
    /// `serve` sets this from the stream. A TLS caller passes the socket handle.
    /// With a handle, a handler deadline can wake the engine during a read.
    /// The engine waits for the plaintext reader, not for socket readiness.
    /// With `.none`, the next input delivers the wake.
    wait_fd: OptionalFd = .none,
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
        if (err == error.WriteFailed) {
            if (writer.err) |cause| if (cause == error.Canceled) return error.Canceled;
        }
        return err;
    };
}

/// Serve one connection over an already-open reader/writer pair. This is the
/// TLS seam: a `tls_std` server hands its reader and writer here, and the h2
/// session runs over decrypted bytes.
///
/// With `wait_fd` set, `Exchange.setDeadline` requires `Io.concurrent` and a
/// cancelable reader that can run alongside the writer. `tls_std` supports
/// this. A handler wake leaves the read in flight. The engine joins it before
/// it returns. Without `wait_fd`, the next input delivers the wake.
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

    var conn: Connection = try .init(.{
        .allocator = config.allocator,
        .handler = handler,
        .max_streams = config.max_streams,
        .body_bytes = config.common.body_bytes,
        .arena_retain_bytes = config.common.arena_retain_bytes,
        .session = config.session,
        .body_mode = config.body_mode,
    });
    defer conn.deinit();

    var pending: PendingRead = .init;
    defer pending.cancel(io);
    var out_buffer: [4096]u8 = undefined;
    var input: []const u8 = &.{};
    var stall_at: ?Io.Timestamp = null;
    const can_wait = config.wait_fd.get() != null;

    while (true) {
        try io.checkCancel();
        if (input.len != 0) {
            const consumed = conn.receive(input);
            if (consumed == 0) return error.InputFull;
            input = input[consumed..];
        }
        const progress = conn.drive(.now(io, .awake)) catch |err| {
            _ = flush(&conn, writer, &out_buffer) catch |flush_err| {
                _ = @errorName(flush_err);
            };
            return err;
        };
        const wrote = try flush(&conn, writer, &out_buffer);
        if (conn.isClosed()) return;
        // Sending unparks handlers. Give them a turn before the next read.
        if (progress or wrote) stall_at = null;
        if (input.len != 0 or wrote) continue;

        const until = if (can_wait) earlier(conn.wakeDeadline(), stall_at) else null;
        const n = pending.read(io, reader, config.read_buffer, until) catch |err| switch (err) {
            error.EndOfStream => return,
            error.Timeout => {
                if (stall_at) |at| {
                    if (at.nanoseconds == until.?.nanoseconds) return error.ReaderStalled;
                }
                stall_at = null;
                continue;
            },
            else => return err,
        };
        if (n == 0) {
            const now: Io.Timestamp = .now(io, .awake);
            if (stall_at) |at| {
                if (now.nanoseconds >= at.nanoseconds) return error.ReaderStalled;
            } else if (config.stall_timeout.nanoseconds > 0) {
                stall_at = now.addDuration(config.stall_timeout);
            }
            if (can_wait) try retryAfterEmptyRead(io, now, earlier(conn.wakeDeadline(), stall_at));
            continue;
        }
        stall_at = null;
        input = config.read_buffer[0..n];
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

fn flush(conn: *Connection, w: *Io.Writer, out: []u8) !bool {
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
