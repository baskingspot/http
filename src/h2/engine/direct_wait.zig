//! A direct connection can wait for an I/O task or the shared stop signal.
//! Only registration, removal, and the stop itself take the shared lock.

const std = @import("std");
const assert = std.debug.assert;
const Io = std.Io;

/// A one-shot stop signal for any number of direct connections. Keep this
/// value at a stable address until all calls return. Use the same `Io` for
/// `requestStop` and the connections. No descriptor or teardown is necessary.
pub const Drain = struct {
    mutex: Io.Mutex,
    waiters: std.DoublyLinkedList,
    requested: Io.Event,
    started: Io.Timestamp,

    pub const init: Drain = .{
        .mutex = .init,
        .waiters = .{},
        .requested = .unset,
        .started = .zero,
    };

    /// Stop new work and start every connection's grace period at the same
    /// instant. Another call does not extend the deadline.
    pub fn requestStop(self: *Drain, io: Io) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (self.isRequested()) return;
        self.started = .now(io, .awake);
        self.requested.set(io);
        var node = self.waiters.first;
        while (node) |entry| : (node = entry.next) {
            const waiter: *Waiter = @fieldParentPtr("node", entry);
            waiter.notify(io, null);
        }
    }

    pub fn isRequested(self: *const Drain) bool {
        return self.requested.isSet();
    }
};

/// Interrupt a retry delay without an extra timer or watcher task.
pub fn delay(io: Io, drain: ?*Drain, until: Io.Timestamp) Io.Cancelable!void {
    const stop = drain orelse return until.withClock(.awake).wait(io);
    const timeout: Io.Timeout = .{ .deadline = until.withClock(.awake) };
    stop.requested.waitTimeout(io, timeout) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.Timeout => return,
    };
}

/// One driver waits at a time. Both a retained read and a write can finish
/// while the driver waits for just one of them. Keep the other completion.
pub const Waiter = struct {
    pub const Operation = enum { accept, read, write };

    node: std.DoublyLinkedList.Node,
    drain: ?*Drain,
    mutex: Io.Mutex,
    changed: Io.Condition,
    completed: std.enums.EnumSet(Operation),

    pub const init: Waiter = .{
        .node = .{},
        .drain = null,
        .mutex = .init,
        .changed = .init,
        .completed = .empty,
    };

    pub fn attach(self: *Waiter, io: Io, drain: *Drain) void {
        assert(self.drain == null);
        drain.mutex.lockUncancelable(io);
        defer drain.mutex.unlock(io);
        self.drain = drain;
        drain.waiters.append(&self.node);
    }

    pub fn detach(self: *Waiter, io: Io) void {
        const drain = self.drain orelse return;
        drain.mutex.lockUncancelable(io);
        defer drain.mutex.unlock(io);
        drain.waiters.remove(&self.node);
        self.drain = null;
    }

    /// Only the driver reads `drain`. The event publishes the timestamp.
    pub fn stopTime(self: *const Waiter) ?Io.Timestamp {
        const drain = self.drain orelse return null;
        return if (drain.isRequested()) drain.started else null;
    }

    /// Stop takes the shared lock before the local lock. A transport task
    /// only takes the local lock, and the driver never takes them in reverse.
    pub fn notify(self: *Waiter, io: Io, completed: ?Operation) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (completed) |op| {
            assert(!self.completed.contains(op));
            self.completed.insert(op);
        }
        self.changed.signal(io);
    }

    /// A stop interrupts the wait, not the operation. The driver can detach
    /// and wait on the same task again with the new absolute deadline.
    pub fn wait(self: *Waiter, io: Io, op: Operation, until: ?Io.Timestamp) !void {
        const timeout: Io.Timeout = if (until) |at|
            .{ .deadline = at.withClock(.awake) }
        else
            .none;
        try self.mutex.lock(io);
        defer self.mutex.unlock(io);
        while (true) {
            if (self.stopTime() != null) return error.DrainRequested;
            if (self.completed.contains(op)) {
                self.completed.remove(op);
                return;
            }
            try self.changed.waitTimeout(io, &self.mutex, timeout);
        }
    }
};
