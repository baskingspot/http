//! The readiness engine shared by the wait backends.
//!
//! Fixed slots, nonblocking sockets, absolute deadlines, accept backoff, and a
//! stop descriptor. A `Waiter` owns registration, the wait, and the platform
//! edge. The slot state machine does not change. io_uring is a separate
//! completion engine.

const std = @import("std");
const assert = std.debug.assert;
const ArenaAllocator = std.heap.ArenaAllocator;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const fd_t = std.posix.fd_t;
const testing = std.testing;

const common = @import("../../engine/common.zig");
const stream_mod = @import("../../engine/stream.zig");
const Header = @import("../../header.zig").Header;
const Status = @import("../../status.zig").Status;
const wait = @import("../../transport/wait.zig");
const wait_kqueue_test = @import("../../transport/wait_kqueue.zig");
const wait_poll_test = @import("../../transport/wait_poll.zig");
const h1 = @import("../root.zig");
const api = @import("common.zig");

pub const Exchange = @import("common.zig").Exchange;
pub const Handler = @import("common.zig").Handler;
pub const PolicyContext = @import("common.zig").PolicyContext;
pub const PolicyResponse = @import("common.zig").PolicyResponse;

// ast-grep-ignore: public-struct-field-default -- options bag; the defaults are the buffer policy
pub const Config = struct {
    allocator: Allocator,
    max_connections: usize,
    common: common.Config = .{},
    request_buffer_bytes: usize = 16 * 1024,
    headers: usize = 64,
    response_head_bytes: usize = 1024,
    /// Coalesce and cap response chunks. Zero preserves separate head/body.
    write_chunk_bytes: usize = 0,
    /// Scratch for the close-after-drain phase. Zero skips the allocation;
    /// a zero `Limits.drain_timeout` also skips the phase and this buffer.
    drain_bytes: usize = 4 * 1024,
    limits: h1.ServerConn.Limits = .{},
    accept_backoff: Io.Duration = .fromMilliseconds(50),
    /// When every slot is busy, new connections stay in the accept backlog
    /// until one frees; they are not accepted and closed.
    ///
    /// Linux `TCP_DEFER_ACCEPT`. The listener wakes only when the peer sends
    /// data, not when the handshake completes. Other platforms ignore it.
    tcp_defer_accept: bool = false,
};

const State = enum { free, read, write, stream_wait, app_wait, drain };
const stream_poll_interval: Io.Duration = .fromMilliseconds(50);

const Slot = struct {
    conn: h1.ServerConn,
    fd: fd_t = -1,
    state: State = .free,
    request: []u8,
    headers: []Header,
    response_head: []u8,
    arena: ArenaAllocator,
    drain: []u8,
    exchange: Exchange,
    exchange_active: bool = false,
    response_stream: ?stream_mod.ResponseStream = null,
    response_options: ?h1.ServerConn.ResponseOptions = null,
    stream_poll_deadline: ?Io.Timestamp = null,
    stream_mode: ?h1.ServerConn.StreamMode = null,
    stream_chunk_header: [24]u8 = undefined,
    stream_chunk_header_len: usize = 0,
    stream_chunk_header_sent: usize = 0,
    stream_body: []const u8 = &.{},
    stream_body_sent: usize = 0,
    stream_total: u64 = 0,
    stream_crlf_only: bool = false,
    stream_terminal: bool = false,

    fn bindExchange(self: *Slot, id: usize, io: Io) void {
        self.exchange = .{
            .id = id,
            .conn = &self.conn,
            .request = undefined,
            .arena = self.arena.allocator(),
            .io = io,
            .defer_supported = true,
        };
    }

    fn initConn(self: *Slot, config: Config) void {
        self.conn = .init(.{
            .request_buffer = self.request,
            .headers = self.headers,
            .response_buffer = self.response_head,
            .limits = limits(config),
            .write_chunk_bytes = config.write_chunk_bytes,
        });
    }
};

pub fn Server(comptime Waiter: type) type {
    const P = Waiter.Platform;
    return struct {
        const Self = @This();

        io: Io,
        allocator: Allocator,
        handler: Handler,
        config: Config,
        listener: P.Listener,
        stop_event: P.Stop,
        wake_event: P.Stop,
        slots: []Slot,
        wait: Waiter,
        active: usize,
        accept_paused_until: ?Io.Timestamp,

        pub fn init(
            io: Io,
            address: Io.net.IpAddress,
            handler: Handler,
            config: Config,
        ) !Self {
            assert(config.max_connections > 0);
            assert(config.response_head_bytes >= 64);
            const allocator = config.allocator;

            var listener = try P.openListener(address, config.tcp_defer_accept);
            errdefer listener.deinit();

            var stop_event = try P.Stop.init();
            errdefer stop_event.deinit();

            var wake_event = try P.Stop.init();
            errdefer wake_event.deinit();

            const slots = try allocator.alloc(Slot, config.max_connections);
            errdefer allocator.free(slots);
            var initialized: usize = 0;
            errdefer for (slots[0..initialized]) |*slot| freeSlotBuffers(allocator, slot);
            for (slots, 0..) |*slot, index| {
                slot.* = try makeSlot(allocator, config);
                slot.bindExchange(index, io);
                initialized += 1;
            }

            var waiter = try Waiter.init(allocator, config.max_connections + 3);
            errdefer waiter.deinit();

            return .{
                .io = io,
                .allocator = allocator,
                .handler = handler,
                .config = config,
                .listener = listener,
                .stop_event = stop_event,
                .wake_event = wake_event,
                .slots = slots,
                .wait = waiter,
                .active = 0,
                .accept_paused_until = null,
            };
        }

        pub fn deinit(self: *Self) void {
            for (self.slots) |*slot| {
                self.finishExchange(slot);
                if (slot.state != .free) {
                    P.close(slot.fd);
                    slot.state = .free;
                }
                freeSlotBuffers(self.allocator, slot);
            }
            self.allocator.free(self.slots);
            self.wait.deinit();
            self.stop_event.deinit();
            self.wake_event.deinit();
            self.listener.deinit();
            self.* = undefined;
        }

        pub fn port(self: *const Self) u16 {
            return self.listener.address.getPort();
        }

        /// Wake `run` and make it return. Safe to call from another thread.
        pub fn stop(self: *const Self) void {
            self.stop_event.wake();
        }

        pub fn run(self: *Self) !void {
            while (true) {
                const now = clock(self.io);
                self.expire(now);

                try self.syncWait();
                const ready = self.wait.wait(self.pollTimeout(now)) catch |err| switch (err) {
                    error.SystemResources => {
                        self.io.sleep(self.config.accept_backoff, .awake) catch |sleep_err| {
                            switch (sleep_err) {
                                error.Canceled => return,
                            }
                        };
                        continue;
                    },
                    else => return err,
                };
                if (ready.len == 0) continue;

                const after = clock(self.io);
                for (ready) |event| {
                    switch (event.owner) {
                        .stop => return,
                        .listener => {
                            if (event.flags.contains(.failed) or event.flags.contains(.hup)) {
                                return error.ListenerFailed;
                            }
                            if (event.flags.contains(.readable)) try self.acceptAll(after);
                        },
                        .wake => self.resumeDeferred(after),
                        .slot => |index| {
                            const slot = &self.slots[index];
                            if (slot.state == .free) continue;
                            self.service(slot, event, after);
                        },
                    }
                }
            }
        }

        fn syncWait(self: *Self) !void {
            try self.wait.set(.stop, self.stop_event.read_fd, .initOne(.read));
            try self.wait.set(.wake, self.wake_event.read_fd, .initOne(.read));

            if (self.active < self.config.max_connections and self.accept_paused_until == null) {
                try self.wait.set(
                    .listener,
                    self.listener.fd,
                    .initOne(.read),
                );
            } else {
                self.wait.remove(.listener);
            }

            for (self.slots, 0..) |*slot, index| {
                if (slot.state == .free) {
                    self.wait.remove(.{ .slot = index });
                    continue;
                }
                if (slot.state == .app_wait) {
                    self.wait.remove(.{ .slot = index });
                    continue;
                }
                const interest: wait.Interest = switch (slot.state) {
                    .read, .drain, .stream_wait => .initOne(.read),
                    .write => .initOne(.write),
                    .free => unreachable,
                    .app_wait => unreachable,
                };
                try self.wait.set(.{ .slot = index }, slot.fd, interest);
            }
        }

        fn pollTimeout(self: *const Self, now: Io.Timestamp) i32 {
            var deadline: ?Io.Timestamp = self.accept_paused_until;
            for (self.slots) |*slot| {
                if (slot.state == .free) continue;
                if (slot.conn.deadline()) |at| {
                    deadline = earliest(deadline, at);
                }
                if (slot.stream_poll_deadline) |at| {
                    deadline = earliest(deadline, at);
                }
                if (slot.exchange.deferred_deadline) |at| {
                    deadline = earliest(deadline, at);
                }
            }
            const at = deadline orelse return -1;
            const ns = now.durationTo(at).nanoseconds;
            if (ns <= 0) return 0;
            const ms = @divTrunc(ns + 999_999, 1_000_000);
            return @intCast(@min(ms, std.math.maxInt(i32)));
        }

        fn expire(self: *Self, now: Io.Timestamp) void {
            if (self.accept_paused_until) |until| {
                if (now.durationTo(until).nanoseconds <= 0) self.accept_paused_until = null;
            }
            for (self.slots) |*slot| {
                if (slot.state == .free) continue;
                if (slot.state == .stream_wait) {
                    self.expireStreamWait(slot, now);
                    continue;
                }
                if (slot.state == .app_wait) {
                    if (slot.exchange.deferred_deadline) |at| {
                        if (now.durationTo(at).nanoseconds <= 0) {
                            self.timeoutDeferred(slot);
                            continue;
                        }
                    }
                    const at = slot.conn.deadline() orelse continue;
                    if (now.durationTo(at).nanoseconds > 0) continue;
                    switch (slot.conn.tick(now)) {
                        .none => {},
                        .reject => |rejection| {
                            self.cancelDeferred(slot);
                            self.reviewPolicy(slot, rejection);
                            slot.state = .write;
                        },
                        .close => self.closeSlot(slot),
                        .source_idle_timeout => unreachable,
                    }
                    continue;
                }
                const at = slot.conn.deadline() orelse continue;
                if (now.durationTo(at).nanoseconds > 0) continue;
                switch (slot.conn.tick(now)) {
                    .none => {},
                    .reject => |rejection| {
                        self.reviewPolicy(slot, rejection);
                        slot.state = .write;
                    },
                    .close => self.closeSlot(slot),
                    .source_idle_timeout => self.timeoutStreamSource(slot),
                }
            }
        }

        fn expireStreamWait(self: *Self, slot: *Slot, now: Io.Timestamp) void {
            if (slot.conn.deadline()) |at| {
                if (now.durationTo(at).nanoseconds <= 0) {
                    switch (slot.conn.tick(now)) {
                        .none => return,
                        .reject => unreachable,
                        .close => self.closeSlot(slot),
                        .source_idle_timeout => self.timeoutStreamSource(slot),
                    }
                    return;
                }
            }
            const poll_at = slot.stream_poll_deadline orelse now;
            if (now.durationTo(poll_at).nanoseconds > 0) return;
            slot.stream_poll_deadline = null;
            slot.state = .write;
            self.writeStreamSlot(slot, now);
        }

        fn timeoutStreamSource(self: *Self, slot: *Slot) void {
            self.report(error.StreamIdleTimeout);
            self.closeSlot(slot);
        }

        fn acceptAll(self: *Self, now: Io.Timestamp) !void {
            var accepted: usize = 0;
            while (accepted < self.config.max_connections) : (accepted += 1) {
                const slot = self.freeSlot() orelse return;
                const maybe_fd = P.accept(self.listener.fd) catch |err| switch (err) {
                    error.ConnectionAborted => continue,
                    error.ListenerFailed => return error.ListenerFailed,
                    error.SystemResources => {
                        self.accept_paused_until = now.addDuration(self.config.accept_backoff);
                        return;
                    },
                };
                const fd = maybe_fd orelse return;
                slot.fd = fd;
                slot.state = .read;
                slot.initConn(self.config);
                slot.conn.start(now);
                self.active += 1;
            }
        }

        fn freeSlot(self: *Self) ?*Slot {
            for (self.slots) |*slot| {
                if (slot.state == .free) return slot;
            }
            return null;
        }

        fn closeSlot(self: *Self, slot: *Slot) void {
            if (slot.state == .free) return;
            if (slot.response_stream) |source| {
                source.stream.close();
                slot.response_stream = null;
                slot.response_options = null;
            }
            slot.stream_mode = null;
            slot.stream_poll_deadline = null;
            slot.exchange.response_stream = null;
            slot.exchange.response_options = null;
            self.cancelDeferred(slot);
            slot.exchange.waker = null;
            self.finishExchange(slot);
            self.wait.remove(.{ .slot = slot.exchange.id });
            P.close(slot.fd);
            slot.fd = -1;
            slot.state = .free;
            assert(self.active > 0);
            self.active -= 1;
        }

        fn finishExchange(self: *Self, slot: *Slot) void {
            if (!slot.exchange_active) {
                common.resetArena(&slot.arena, self.config.common.arena_retain_bytes);
                return;
            }
            slot.exchange_active = false;
            self.handler.vtable.complete(self.handler.ptr, &slot.exchange);
            common.resetArena(&slot.arena, self.config.common.arena_retain_bytes);
            slot.exchange.request = undefined;
        }

        fn service(self: *Self, slot: *Slot, ready: wait.Ready, now: Io.Timestamp) void {
            switch (slot.state) {
                .free => return,
                .read => {
                    if (ready.flags.contains(.readable) or ready.flags.contains(.hup)) {
                        self.readSlot(slot, now);
                    }
                    if (slot.state == .free) return;
                    if (ready.flags.contains(.failed)) {
                        self.closeSlot(slot);
                        return;
                    }
                    if (slot.state == .read and ready.flags.contains(.hup)) self.closeSlot(slot);
                },
                .write => {
                    if (ready.flags.contains(.writable) or
                        ready.flags.contains(.failed) or
                        ready.flags.contains(.hup))
                    {
                        self.writeSlot(slot, now);
                    }
                    if (slot.state == .free) return;
                    if (ready.flags.contains(.failed) or ready.flags.contains(.hup)) {
                        self.closeSlot(slot);
                    }
                },
                .drain => {
                    if (ready.flags.contains(.readable) or ready.flags.contains(.hup)) {
                        self.drainSlot(slot);
                    }
                    if (slot.state == .free) return;
                    if (ready.flags.contains(.failed) or ready.flags.contains(.hup)) {
                        self.closeSlot(slot);
                    }
                },
                .stream_wait => {
                    if (ready.flags.contains(.failed) or
                        ready.flags.contains(.hup) or
                        ready.flags.contains(.readable))
                    {
                        self.closeSlot(slot);
                    }
                },
                .app_wait => {
                    // Readable can be a pipelined request. Keep it for the
                    // keep-alive read after the deferred response.
                    if (ready.flags.contains(.failed) or ready.flags.contains(.hup)) {
                        self.closeSlot(slot);
                    }
                },
            }
        }

        fn readSlot(self: *Self, slot: *Slot, now: Io.Timestamp) void {
            while (true) {
                const dst = slot.conn.recvBuffer();
                if (dst.len == 0) {
                    self.closeSlot(slot);
                    return;
                }
                const n = P.read(slot.fd, dst) catch |err| switch (err) {
                    error.WouldBlock => return,
                    else => {
                        self.closeSlot(slot);
                        return;
                    },
                };
                if (n == 0) {
                    const event = slot.conn.eof(now);
                    if (self.handleReadEvent(slot, event)) return;
                    return;
                }
                const event = slot.conn.received(n, now);
                if (self.handleReadEvent(slot, event)) return;
            }
        }

        /// Returns true when the read loop must stop.
        fn handleReadEvent(self: *Self, slot: *Slot, event: h1.ServerConn.Event) bool {
            switch (event) {
                .request_head => {
                    return self.handleReadEvent(slot, slot.conn.bufferBody());
                },
                .need_more => {
                    if (slot.conn.sendSlices().head.len != 0) {
                        slot.state = .write;
                        return true;
                    }
                    return false;
                },
                .request => |request| {
                    if (self.handleRequest(slot, request)) {
                        if (slot.state != .app_wait) slot.state = .write;
                    }
                    return true;
                },
                .reject => |rejection| {
                    self.reviewPolicy(slot, rejection);
                    slot.state = .write;
                    return true;
                },
                .closed => {
                    self.closeSlot(slot);
                    return true;
                },
            }
        }

        fn handleRequest(self: *Self, slot: *Slot, request: h1.ServerConn.Request) bool {
            assert(!slot.exchange_active);
            slot.exchange.request = request;
            slot.exchange_active = true;
            slot.exchange.waker = self.waker();
            self.handler.vtable.handle(self.handler.ptr, &slot.exchange) catch |err| {
                self.report(err);
                slot.exchange.deferred_deadline = null;
                slot.exchange.deferred_on_timeout = null;
                if (slot.exchange.response_stream) |source| {
                    source.stream.close();
                    slot.exchange.response_stream = null;
                    slot.exchange.response_options = null;
                }
                self.cancelDeferred(slot);
            };
            if (slot.exchange.deferred != null) {
                if (slot.exchange.response_stream != null or
                    slot.conn.sendSlices().head.len != 0)
                {
                    self.cancelDeferred(slot);
                } else {
                    slot.state = .app_wait;
                    return true;
                }
            }
            if (slot.exchange.response_stream) |source| {
                if (!self.startStream(slot, source)) {
                    self.closeSlot(slot);
                    return false;
                }
                return true;
            }
            if (slot.conn.sendSlices().head.len == 0) {
                slot.exchange.respond(.{ .status = .internal_server_error }, "") catch {
                    self.closeSlot(slot);
                    return false;
                };
                self.reviewPolicy(slot, .{
                    .status = .internal_server_error,
                    .reason = .internal_error,
                });
            }
            return true;
        }

        fn reviewPolicy(self: *Self, slot: *Slot, rejection: h1.ServerConn.Rejection) void {
            api.review(
                self.handler,
                slot.exchange.id,
                slot.arena.allocator(),
                &slot.conn,
                rejection,
            ) catch self.closeSlot(slot);
        }

        fn writeSlot(self: *Self, slot: *Slot, now: Io.Timestamp) void {
            if (slot.response_stream != null) {
                self.writeStreamSlot(slot, now);
                return;
            }
            while (true) {
                const slices = slot.conn.sendSlices();
                if (slices.head.len == 0 and slices.body.len == 0) {
                    self.closeSlot(slot);
                    return;
                }
                const n = P.send(slot.fd, slices.head, slices.body) catch |err| switch (err) {
                    error.WouldBlock => return,
                    else => {
                        self.closeSlot(slot);
                        return;
                    },
                };
                if (n == 0) {
                    self.closeSlot(slot);
                    return;
                }

                switch (slot.conn.sent(n, now)) {
                    .more => continue,
                    .read => {
                        slot.state = .read;
                        return;
                    },
                    .keep_alive => {
                        self.finishExchange(slot);
                        const event = slot.conn.advance(now);
                        self.afterKeepAlive(slot, event);
                        return;
                    },
                    .switched => {
                        self.finishExchange(slot);
                        self.closeSlot(slot);
                        return;
                    },
                    .close => {
                        self.finishExchange(slot);
                        self.closeSlot(slot);
                        return;
                    },
                    .close_after_drain => {
                        self.finishExchange(slot);
                        slot.state = .drain;
                        return;
                    },
                }
            }
        }

        fn startStream(
            self: *Self,
            slot: *Slot,
            source: stream_mod.ResponseStream,
        ) bool {
            _ = self;
            const options = slot.exchange.response_options orelse return false;
            const mode = slot.conn.beginStream(options, source.content_length) catch return false;

            slot.response_stream = source;
            slot.response_options = options;
            slot.stream_poll_deadline = null;
            slot.stream_mode = mode;
            slot.stream_chunk_header_len = 0;
            slot.stream_chunk_header_sent = 0;
            slot.stream_body = &.{};
            slot.stream_body_sent = 0;
            slot.stream_total = 0;
            slot.stream_crlf_only = false;
            slot.stream_terminal = false;
            slot.state = .write;
            return true;
        }

        fn finishStreamSlot(
            self: *Self,
            slot: *Slot,
            now: Io.Timestamp,
        ) void {
            if (slot.response_stream) |source| {
                source.stream.close();
                slot.response_stream = null;
            }
            slot.response_options = null;
            slot.exchange.response_stream = null;
            slot.exchange.response_options = null;
            slot.stream_poll_deadline = null;
            slot.stream_mode = null;
            const done = slot.conn.finishStream(now);
            self.finishExchange(slot);
            switch (done) {
                .keep_alive => {
                    const event = slot.conn.advance(now);
                    self.afterKeepAlive(slot, event);
                },
                .close, .switched => self.closeSlot(slot),
                .close_after_drain => slot.state = .drain,
                .read, .more => self.closeSlot(slot),
            }
        }

        fn writeStreamSlot(self: *Self, slot: *Slot, now: Io.Timestamp) void {
            const source = slot.response_stream orelse {
                self.closeSlot(slot);
                return;
            };
            const mode = slot.stream_mode orelse {
                self.closeSlot(slot);
                return;
            };

            while (true) {
                // The response head is queued in ServerConn and sent first.
                const slices = slot.conn.sendSlices();
                if (slices.head.len != 0) {
                    const n = P.send(slot.fd, slices.head, "") catch |err| switch (err) {
                        error.WouldBlock => return,
                        else => {
                            self.closeSlot(slot);
                            return;
                        },
                    };
                    if (n == 0) {
                        self.closeSlot(slot);
                        return;
                    }
                    _ = slot.conn.sent(n, now);
                    continue;
                }

                if (mode == .none) {
                    self.finishStreamSlot(slot, now);
                    return;
                }

                if (slot.stream_terminal) {
                    if (slot.stream_chunk_header_sent < slot.stream_chunk_header_len) {
                        const hdr = slot.stream_chunk_header;
                        const start = slot.stream_chunk_header_sent;
                        const end = slot.stream_chunk_header_len;
                        const n = P.send(slot.fd, hdr[start..end], "") catch |err| switch (err) {
                            error.WouldBlock => return,
                            else => {
                                self.closeSlot(slot);
                                return;
                            },
                        };
                        if (n == 0) {
                            self.closeSlot(slot);
                            return;
                        }
                        slot.stream_chunk_header_sent += n;
                        slot.conn.streamSent(now);
                        continue;
                    }
                    self.finishStreamSlot(slot, now);
                    return;
                }

                if (slot.stream_chunk_header_sent < slot.stream_chunk_header_len) {
                    const hdr = slot.stream_chunk_header;
                    const start = slot.stream_chunk_header_sent;
                    const end = slot.stream_chunk_header_len;
                    const header = hdr[start..end];
                    const body = slot.stream_body[slot.stream_body_sent..];
                    const n = P.send(slot.fd, header, body) catch |err| switch (err) {
                        error.WouldBlock => return,
                        else => {
                            self.closeSlot(slot);
                            return;
                        },
                    };
                    if (n == 0) {
                        self.closeSlot(slot);
                        return;
                    }
                    if (n <= header.len) {
                        slot.stream_chunk_header_sent += n;
                    } else {
                        slot.stream_chunk_header_sent = slot.stream_chunk_header_len;
                        slot.stream_body_sent += n - header.len;
                    }
                    slot.conn.streamSent(now);
                    continue;
                }

                if (slot.stream_body_sent < slot.stream_body.len) {
                    const n = P.send(
                        slot.fd,
                        "",
                        slot.stream_body[slot.stream_body_sent..],
                    ) catch |err| switch (err) {
                        error.WouldBlock => return,
                        else => {
                            self.closeSlot(slot);
                            return;
                        },
                    };
                    if (n == 0) {
                        self.closeSlot(slot);
                        return;
                    }
                    slot.stream_body_sent += n;
                    slot.conn.streamSent(now);
                    continue;
                }

                // The current chunk, when chunked, still needs its CRLF.
                if (mode == .chunked and slot.stream_chunk_header_len != 0) {
                    if (slot.stream_body.len == 0) {
                        if (slot.stream_crlf_only) {
                            slot.stream_crlf_only = false;
                            slot.stream_chunk_header_len = 0;
                            slot.stream_chunk_header_sent = 0;
                            continue;
                        }
                        // A chunk with an empty body: send the CRLF as the
                        // chunk's trailer.
                        @memcpy(slot.stream_chunk_header[0..2], "\r\n");
                        slot.stream_chunk_header_len = 2;
                        slot.stream_chunk_header_sent = 0;
                        slot.stream_crlf_only = true;
                        continue;
                    }
                    @memcpy(slot.stream_chunk_header[0..2], "\r\n");
                    slot.stream_chunk_header_len = 2;
                    slot.stream_chunk_header_sent = 0;
                    slot.stream_crlf_only = true;
                    slot.stream_body = &.{};
                    slot.stream_body_sent = 0;
                    continue;
                }

                if (mode == .length and slot.stream_total == source.content_length.?) {
                    self.finishStreamSlot(slot, now);
                    return;
                }

                const result = source.stream.next() catch |err| switch (err) {
                    error.EndOfStream => {
                        if (mode == .length) {
                            self.closeSlot(slot);
                            return;
                        }
                        if (mode == .chunked) {
                            slot.conn.streamSent(now);
                            @memcpy(slot.stream_chunk_header[0..5], "0\r\n\r\n");
                            slot.stream_chunk_header_len = 5;
                            slot.stream_chunk_header_sent = 0;
                            slot.stream_terminal = true;
                            continue;
                        }
                        self.finishStreamSlot(slot, now);
                        return;
                    },
                    error.Pending => {
                        slot.conn.streamPending(now);
                        slot.stream_poll_deadline = now.addDuration(stream_poll_interval);
                        slot.state = .stream_wait;
                        return;
                    },
                    else => {
                        self.closeSlot(slot);
                        return;
                    },
                };
                if (result.data.len == 0) {
                    self.closeSlot(slot);
                    return;
                }
                slot.conn.streamSent(now);
                slot.stream_total = std.math.add(
                    u64,
                    slot.stream_total,
                    result.data.len,
                ) catch {
                    self.closeSlot(slot);
                    return;
                };
                if (mode == .length and slot.stream_total > source.content_length.?) {
                    self.closeSlot(slot);
                    return;
                }
                slot.stream_body = result.data;
                slot.stream_body_sent = 0;
                slot.stream_chunk_header_len = 0;
                slot.stream_chunk_header_sent = 0;
                slot.stream_crlf_only = false;
                if (mode == .chunked) {
                    var header: Io.Writer = .fixed(&slot.stream_chunk_header);
                    header.print("{x}\r\n", .{result.data.len}) catch {
                        self.closeSlot(slot);
                        return;
                    };
                    slot.stream_chunk_header_len = header.buffered().len;
                }
            }
        }

        fn cancelDeferred(self: *Self, slot: *Slot) void {
            _ = self;
            if (slot.exchange.deferred) |deferred| {
                slot.exchange.deferred = null;
                deferred.cancel(deferred.context);
            }
            slot.exchange.deferred_deadline = null;
            slot.exchange.deferred_on_timeout = null;
        }

        fn timeoutDeferred(self: *Self, slot: *Slot) void {
            const response: common.PolicyResponse = slot.exchange.deferred_on_timeout orelse .{
                .options = .{ .status = .internal_server_error },
                .body = "",
            };
            self.cancelDeferred(slot);
            slot.exchange.respond(response.options, response.body) catch {
                self.closeSlot(slot);
                return;
            };
            slot.state = .write;
        }

        fn waker(self: *Self) common.Waker {
            return .{ .ptr = &self.wake_event, .vtable = &waker_vtable };
        }

        fn wakeEvent(ptr: *anyopaque) void {
            const wake_stop: *P.Stop = @ptrCast(@alignCast(ptr));
            wake_stop.wake();
        }

        const waker_vtable: common.Waker.VTable = .{ .wake = wakeEvent };

        fn drainWake(self: *Self) void {
            var buffer: [64]u8 = undefined;
            while (true) {
                const n = P.read(self.wake_event.read_fd, &buffer) catch return;
                if (n == 0) return;
            }
        }

        fn resumeDeferred(self: *Self, now: Io.Timestamp) void {
            _ = now;
            self.drainWake();
            for (self.slots) |*slot| {
                if (slot.state != .app_wait) continue;
                const deferred = slot.exchange.deferred orelse {
                    self.closeSlot(slot);
                    continue;
                };
                slot.exchange.deferred = null;
                const result = deferred.callback(deferred.context, &slot.exchange) catch |err| {
                    self.handler.vtable.report_error(self.handler.ptr, err);
                    deferred.cancel(deferred.context);
                    self.failDeferred(slot);
                    continue;
                };
                if (result == .waiting) {
                    slot.exchange.deferred = deferred;
                    continue;
                }

                slot.exchange.deferred_deadline = null;
                slot.exchange.deferred_on_timeout = null;
                if (slot.exchange.response_stream) |source| {
                    if (!self.startStream(slot, source)) {
                        self.closeSlot(slot);
                        continue;
                    }
                } else if (slot.conn.sendSlices().head.len == 0) {
                    self.failDeferred(slot);
                    continue;
                }
                slot.state = .write;
            }
        }

        fn failDeferred(self: *Self, slot: *Slot) void {
            slot.exchange.respond(.{ .status = .internal_server_error }, "") catch {
                self.closeSlot(slot);
                return;
            };
            self.reviewPolicy(slot, .{
                .status = .internal_server_error,
                .reason = .internal_error,
            });
            slot.state = .write;
        }

        fn afterKeepAlive(self: *Self, slot: *Slot, event: h1.ServerConn.Event) void {
            switch (event) {
                .request_head => self.afterKeepAlive(slot, slot.conn.bufferBody()),
                .request => |request| {
                    if (self.handleRequest(slot, request)) {
                        if (slot.state != .app_wait) slot.state = .write;
                    }
                },
                .need_more => {
                    slot.state = if (slot.conn.sendSlices().head.len != 0) .write else .read;
                },
                .reject => |rejection| {
                    self.reviewPolicy(slot, rejection);
                    slot.state = .write;
                },
                .closed => self.closeSlot(slot),
            }
        }

        fn drainSlot(self: *Self, slot: *Slot) void {
            while (true) {
                const n = P.read(slot.fd, slot.drain) catch |err| switch (err) {
                    error.WouldBlock => return,
                    else => {
                        self.closeSlot(slot);
                        return;
                    },
                };
                if (n == 0) {
                    self.closeSlot(slot);
                    return;
                }
            }
        }

        fn report(self: *Self, err: anyerror) void {
            self.handler.vtable.report_error(self.handler.ptr, err);
        }
    };
}

fn makeSlot(allocator: Allocator, config: Config) !Slot {
    const request = try allocator.alloc(u8, config.request_buffer_bytes);
    errdefer allocator.free(request);
    const headers = try allocator.alloc(Header, config.headers);
    errdefer allocator.free(headers);
    const response_head = try allocator.alloc(u8, config.response_head_bytes);
    errdefer allocator.free(response_head);
    var arena: ArenaAllocator = .init(allocator);
    errdefer arena.deinit();
    const drain: []u8 = if (config.drain_bytes == 0 or
        limits(config).drain_timeout.nanoseconds == 0)
        @constCast(&.{})
    else
        try allocator.alloc(u8, config.drain_bytes);

    return .{
        .conn = .init(.{
            .request_buffer = request,
            .headers = headers,
            .response_buffer = response_head,
            .limits = limits(config),
            .write_chunk_bytes = config.write_chunk_bytes,
        }),
        .request = request,
        .headers = headers,
        .response_head = response_head,
        .arena = arena,
        .drain = drain,
        .exchange = undefined,
    };
}

fn limits(config: Config) h1.ServerConn.Limits {
    var value = config.limits;
    value.body_bytes = config.common.body_bytes;
    return value;
}

fn freeSlotBuffers(allocator: Allocator, slot: *Slot) void {
    allocator.free(slot.request);
    allocator.free(slot.headers);
    allocator.free(slot.response_head);
    slot.arena.deinit();
    if (slot.drain.len != 0) allocator.free(slot.drain);
}

fn earliest(a: ?Io.Timestamp, b: Io.Timestamp) Io.Timestamp {
    const at = a orelse return b;
    return if (at.nanoseconds <= b.nanoseconds) at else b;
}

fn clock(io: Io) Io.Timestamp {
    return Io.Clock.now(.awake, io);
}

const DeadListenerHandler = struct {
    fn handle(_: *anyopaque, _: *Exchange) anyerror!void {}
    fn complete(_: *anyopaque, _: *Exchange) void {}
    fn report(_: *anyopaque, _: anyerror) void {}
    fn policy(
        _: *anyopaque,
        context: common.PolicyContext,
    ) anyerror!common.PolicyResponse {
        return .{ .options = .{ .status = context.status }, .body = "" };
    }

    fn value() Handler {
        return .{ .ptr = undefined, .vtable = &.{
            .handle = handle,
            .complete = complete,
            .report_error = report,
            .policy_response = policy,
        } };
    }
};

fn testDeadListener(comptime Wait: type) !void {
    const ServerType = Server(Wait);
    var server: ServerType = try .init(
        testing.io,
        try .parseLiteral("127.0.0.1:0"),
        DeadListenerHandler.value(),
        .{
            .allocator = testing.allocator,
            .max_connections = 1,
        },
    );
    defer server.deinit();

    const fd = server.listener.fd;
    Wait.Platform.close(fd);
    server.listener.fd = -1;
    try testing.expectError(error.ListenerFailed, server.acceptAll(Io.Timestamp.zero));
}

test "a dead listener returns ListenerFailed" {
    const builtin = @import("builtin");
    if (builtin.os.tag == .linux) {
        try testDeadListener(wait_poll_test.Wait);
    } else if (builtin.os.tag == .macos) {
        try testDeadListener(wait_kqueue_test.Wait);
    } else {
        return error.SkipZigTest;
    }
}
