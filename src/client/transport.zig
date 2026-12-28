//! The dial seam for the client.
//!
//! A `Connector` turns a parsed URL into a byte transport: a reader, a writer,
//! the protocol the transport negotiated, and the one deadline both directions
//! honor. `http` ships a cleartext connector and never names a TLS type, so an
//! `https` peer needs a connector from `http.tls` or from any other module that
//! implements this vtable.
//!
//! The seam sits above the protocol adapters, not below them. `client.Client`
//! still takes the reader and writer and does the exchange; a connector only
//! provides them, which keeps dialing and HTTP framing independent.
//!
//! The handle is a type-erased pointer to the connector's own state. Initialize
//! the connector in its final location and keep it there while any connection
//! it made is alive.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const time = @import("stdx").time;

const Url = @import("../uri.zig").Url;
const common = @import("common.zig");

pub const Protocol = common.Protocol;

/// A step of a connection attempt, reported to `Progress`.
pub const Phase = enum {
    /// Turning the host into addresses.
    resolve,
    /// Reaching one address.
    connect,
    /// A transport handshake, such as TLS.
    handshake,
    /// A read on an established connection. A transport consults this while a
    /// read waits, so a caller can stop a stream it is blocked on.
    transfer,
};

/// A caller hook between blocking steps. A connector calls it before each
/// blocking step, and a read or handshake that waits in slices calls it between
/// them. Returning false abandons the step: the dial reports `error.Stopped`,
/// and a transfer read reports `error.Canceled` through the body's outcome.
///
/// A transport keeps the hook for the connection's lifetime, so `context` must
/// outlive the connection. The flag behind it may change at any time, which is
/// what lets another task stop a read.
pub const Progress = struct {
    context: *anyopaque,
    /// Return false to abandon the attempt. A connector that sees false stops
    /// and reports `error.Stopped`.
    step: *const fn (context: *anyopaque, phase: Phase) bool,

    pub fn run(self: Progress, phase: Phase) bool {
        return self.step(self.context, phase);
    }
};

/// The earlier of two deadlines. `.none` loses to any value, and two `.none`
/// values stay `.none`.
pub fn earlier(a: time.OptionalTimestamp, b: time.OptionalTimestamp) time.OptionalTimestamp {
    const left = a.get() orelse return b;
    const right = b.get() orelse return a;
    return if (left.nanoseconds <= right.nanoseconds) a else b;
}

/// An HTTP proxy, spoken to in cleartext. A request for an `http` URL goes to it
/// in absolute form (RFC 9112 §3.2.2), and an `https` request opens a tunnel
/// with CONNECT (RFC 9110 §9.3.6), so the proxy sees only the host and port.
///
/// Which requests go through a proxy is the caller's choice: nothing here reads
/// the environment. The slices are borrowed for the call they are passed to.
// ast-grep-ignore: public-struct-field-default -- options bag; most proxies ask for no credentials
pub const Proxy = struct {
    /// An address without brackets, or a DNS name.
    host: []const u8,
    port: u16,
    /// The whole `Proxy-Authorization` value, such as `Basic dTpw`. Only the
    /// proxy gets it, also after a redirect. Empty sends none.
    authorization: []const u8 = "",
};

// ast-grep-ignore: public-struct-field-default -- options bag; no deadline by default
pub const Context = struct {
    io: Io,
    gpa: Allocator,
    url: Url,
    /// One absolute monotonic deadline for the whole attempt and every later
    /// read and write on the connection. `.none` waits indefinitely.
    deadline: time.OptionalTimestamp = .none,
    /// Budget for resolve, connect, and handshake only. It bounds a black-holed
    /// dial even when `deadline` is `.none`, and the earlier of the two wins.
    /// Later reads and writes use `deadline`, never this.
    connect_deadline: time.OptionalTimestamp = .none,
    /// Connect here instead of resolving `url.host`. For a test peer, a pinned
    /// endpoint, or a name this process resolves differently. The host in the
    /// URL still drives the `Host` field, SNI, and certificate names. With a
    /// proxy, this is where the proxy is.
    address: ?Io.net.IpAddress = null,
    /// Reach the URL through this proxy. A connector must not ignore it;
    /// `client.plain.connectStream` returns a stream that is past the tunnel.
    proxy: ?Proxy = null,
    progress: ?Progress = null,

    /// The deadline a connector applies to resolve, connect, and handshake.
    pub fn dialDeadline(self: Context) time.OptionalTimestamp {
        if (self.connect_deadline.get() == null) return self.deadline;
        if (self.deadline.get() == null) return self.connect_deadline;
        return earlier(self.connect_deadline, self.deadline);
    }
};

pub const Connector = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        /// Dial `context.url` and return the transport. The connection's
        /// storage belongs to the connector, and `Connection.deinit` releases
        /// it. The error set stays open because each transport has its own
        /// failures; a connector documents the names it raises.
        connect: *const fn (ptr: *anyopaque, context: Context) anyerror!Connection,
    };

    pub fn connect(self: Connector, context: Context) anyerror!Connection {
        return self.vtable.connect(self.ptr, context);
    }
};

/// A live byte transport. `reader` and `writer` point into the connector's
/// storage and stay valid until `deinit`.
pub const Connection = struct {
    reader: *Io.Reader,
    writer: *Io.Writer,
    /// The negotiated protocol. Cleartext connectors report prior knowledge;
    /// a TLS connector reports the ALPN selection.
    protocol: Protocol,
    ptr: *anyopaque,
    vtable: *const VTable,

    // ast-grep-ignore: public-struct-field-default -- new member, old connectors
    pub const VTable = struct {
        /// Close the socket and release the connection. TLS state is released
        /// first.
        deinit: *const fn (ptr: *anyopaque) void,
        /// Set the absolute monotonic deadline for later reads and writes.
        /// A transport that cannot bound a wait reports
        /// `error.DeadlineUnsupported` rather than accepting a deadline it
        /// will ignore.
        setDeadline: *const fn (
            ptr: *anyopaque,
            deadline: time.OptionalTimestamp,
        ) error{DeadlineUnsupported}!void,
        /// Why the last read failed, for `client.Config.read_cause`. The
        /// reader surface has no room for a cause, so the transport keeps it.
        readCause: *const fn (ptr: *const anyopaque) ?anyerror,
        /// Why the last write failed.
        writeCause: *const fn (ptr: *const anyopaque) ?anyerror,
        /// Replace the transfer hook. A pooled connection outlives the request
        /// that dialed it, so the hook must be re-bound before each use; the
        /// old context may be gone.
        setCancel: *const fn (ptr: *anyopaque, cancel: ?Progress) void,
        /// Wake a read blocked on another thread. Closing a socket does not
        /// interrupt a blocked `read` on every platform; a multiplexed client
        /// stops its pump by shutting the socket down first. The default does
        /// nothing, which is enough for one-request-at-a-time transports.
        shutdown: *const fn (ptr: *anyopaque) void = noopShutdown,
    };

    fn noopShutdown(_: *anyopaque) void {}

    pub fn deinit(self: *Connection) void {
        self.vtable.deinit(self.ptr);
        self.* = undefined;
    }

    pub fn setDeadline(
        self: *Connection,
        deadline: time.OptionalTimestamp,
    ) error{DeadlineUnsupported}!void {
        return self.vtable.setDeadline(self.ptr, deadline);
    }

    pub fn readCause(self: *const Connection) ?anyerror {
        return self.vtable.readCause(self.ptr);
    }

    pub fn writeCause(self: *const Connection) ?anyerror {
        return self.vtable.writeCause(self.ptr);
    }

    pub fn setCancel(self: *Connection, cancel: ?Progress) void {
        self.vtable.setCancel(self.ptr, cancel);
    }

    /// Wake a read blocked on another thread so the owner can tear the
    /// connection down. The transport stays open until `deinit`.
    pub fn shutdown(self: *Connection) void {
        self.vtable.shutdown(self.ptr);
    }

    /// Bind this transport to a response body, so a deadline expiry reads as
    /// `.local = .timed_out` instead of a peer truncation.
    pub fn cause(self: *const Connection) common.ReadCause {
        return .{ .context = self.ptr, .cause = self.vtable.readCause };
    }
};
