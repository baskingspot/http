//! The HTTP client: one type for a caller that owns its socket and for one
//! that wants the client to dial.
//!
//! `attached` takes a reader and writer somebody else opened, and dispatches
//! the exchange to the h1 or h2 adapter. `send` dials through a
//! `client.transport.Connector` first: the connector decides plain or TLS, the
//! ALPN selection decides the adapter, and one deadline covers the dial and
//! every read and write after it.
//!
//! A client holds at most one connection. `send` closes the previous one, and
//! the response body borrows the current one, so close the body before the next
//! `send` or `deinit`.

const std = @import("std");
const Io = std.Io;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;

const time = @import("stdx").time;

const h1 = @import("../h1/client/streaming.zig");
const h2 = @import("../h2/client/client.zig");
const Header = @import("../header.zig").Header;
const Headers = @import("../header.zig").Headers;
const Method = @import("../method.zig").Method;
const uri = @import("../uri.zig");
const Url = uri.Url;
const common = @import("common.zig");
const plain = @import("plain.zig");
const ProxyEnv = @import("proxy_env.zig").ProxyEnv;
const transport = @import("transport.zig");

pub const Protocol = common.Protocol;
pub const Request = common.Request;
pub const Response = common.Response;
pub const Scheme = common.Scheme;

// ast-grep-ignore: public-struct-field-default -- options bag; h1 is the cleartext default
pub const Config = struct {
    protocol: Protocol = .h1,
    common: common.Config,
};

// ast-grep-ignore: public-struct-field-default -- options bag; cleartext h1 by default
pub const Options = struct {
    /// Cleartext settings, used for `http` URLs. `.protocol = .h2` is h2c
    /// prior knowledge.
    plain: plain.Config = .{},
    /// Connector for `https` URLs, from `http.tls.client.Connector.handle` or
    /// another transport. Null makes an `https` URL `error.TlsUnsupported`.
    /// The connector behind it must outlive the client.
    tls: ?transport.Connector = null,
    /// Largest response field section, in bytes.
    max_header_bytes: usize = 16 * 1024,
    /// Largest response field count.
    max_headers: usize = 128,
    /// Deadline for every exchange that does not set its own.
    deadline: time.OptionalTimestamp = .none,
    /// Dial budget for every exchange that does not set its own. Bounds resolve,
    /// connect, and handshake even when `deadline` is `.none`.
    connect_deadline: time.OptionalTimestamp = .none,
};

// ast-grep-ignore: public-struct-field-default -- options bag; a GET without a body
pub const RequestOptions = struct {
    /// The request method.
    method: Method,
    headers: []const Header = &.{},
    /// The whole body, sent in one call. Empty when `body_reader` is used.
    body: []const u8 = "",
    /// The body is read from here until end of stream. On h1 the request is
    /// chunked; on h2 it goes out as DATA. Mutually exclusive with `body`.
    body_reader: ?*Io.Reader = null,
    /// Absolute deadline for this exchange, overriding the client's.
    deadline: time.OptionalTimestamp = .none,
    /// Dial budget for this exchange, overriding the client's.
    connect_deadline: time.OptionalTimestamp = .none,
    /// Runs during resolve and between connect poll slices.
    progress: ?transport.Progress = null,
    /// Connect here instead of resolving the URL's host, or the proxy's.
    address: ?Io.net.IpAddress = null,
    /// Use this proxy for every hop. An explicit proxy overrides `proxy_env`.
    proxy: ?transport.Proxy = null,
    /// Select a proxy for each URL from caller-supplied values. The client
    /// never reads the environment. Without an explicit proxy, do not combine
    /// this option with `address` or a `Proxy-Authorization` header.
    proxy_env: ?ProxyEnv = null,
    /// Follow a `Location` on 301, 302, 303, 307, and 308.
    follow_redirects: bool = true,
    /// Refuse a chain longer than this with `error.TooManyRedirects`.
    max_redirects: u8 = 10,

    fn selector(self: *const RequestOptions) error{InvalidConfig}!?ProxyEnv {
        if (self.proxy != null or self.proxy_env == null) return null;
        // An address pin overrides the dial destination. A raw proxy credential
        // can reach a direct origin or travel inside a tunnel (RFC 9110 §11.7.2).
        const headers: Headers = .{ .items = self.headers };
        if (self.address != null or headers.get("Proxy-Authorization") != null) {
            return error.InvalidConfig;
        }
        return self.proxy_env;
    }
};

pub const Client = struct {
    /// The adapter for the open connection. Null before the first exchange and
    /// after the previous one closed.
    inner: ?Inner,
    /// The dialing form. Null when the caller attached a reader and writer.
    dialing: ?Dialing,
    /// The allocator this client was made with, so `deinit` can free the final
    /// URL and `destroy` can free the client.
    allocator: Allocator,
    /// The absolute URL the last `send` reached, owned by this client and
    /// replaced on the next `send`. Null before a dialing `send`.
    final_url: ?[]u8,
    /// A transport cause latched when a failing exchange closed the connection
    /// before the caller could ask it. `readCause` and `writeCause` fall back
    /// to these.
    last_read_cause: ?anyerror,
    last_write_cause: ?anyerror,

    const Inner = union(Protocol) {
        h1: h1.Client,
        h2: h2.Client,
    };

    const Dialing = struct {
        io: Io,
        allocator: Allocator,
        /// The cleartext connector, in place so the client owns its storage.
        plain_transport: plain.Connector,
        /// The caller's `https` connector, borrowed for the client's lifetime.
        tls: ?transport.Connector,
        max_header_bytes: usize,
        max_headers: usize,
        deadline: time.OptionalTimestamp,
        connect_deadline: time.OptionalTimestamp,
        /// The byte transport behind `inner`, when one is open.
        connection: ?transport.Connection = null,
        /// What the open connection reaches, for reuse. Null when nothing is
        /// open.
        key: ?Key = null,
        /// Whether the open connection was dialed with a transfer hook. A hook
        /// cannot be installed after the fact, so reuse requires a match.
        hooked: bool = false,
    };

    /// The origin a pooled connection serves, and the way there: scheme, host,
    /// port, and proxy.
    const Key = struct {
        scheme: Scheme,
        port: u16,
        host_len: u8,
        host: [Io.net.HostName.max_len]u8,
        /// `hashProxy` of the proxy, whose credentials have no bound to store.
        proxy: ?u64,

        fn init(url: Url, proxy: ?transport.Proxy) ?Key {
            if (url.host.len > Io.net.HostName.max_len) return null;
            var key: Key = .{
                .scheme = url.scheme,
                .port = url.port,
                .host_len = @intCast(url.host.len),
                .host = undefined,
                .proxy = hashProxy(proxy),
            };
            @memcpy(key.host[0..url.host.len], url.host);
            return key;
        }

        fn hostSlice(self: *const Key) []const u8 {
            return self.host[0..self.host_len];
        }

        fn hashProxy(proxy: ?transport.Proxy) ?u64 {
            const value = proxy orelse return null;
            var hash: std.hash.Wyhash = .init(0);
            hash.update(mem.asBytes(&value.port));
            hash.update(value.host);
            // No host holds a zero, so the two strings cannot run together.
            hash.update(&.{0});
            hash.update(value.authorization);
            return hash.final();
        }

        fn matches(self: *const Key, url: Url, proxy: ?transport.Proxy) bool {
            return self.scheme == url.scheme and
                self.port == url.port and
                self.proxy == hashProxy(proxy) and
                mem.eql(u8, self.hostSlice(), url.host);
        }
    };

    /// Initialize a client that dials for itself. Initialize in the final
    /// location: the default connector points into this value.
    pub fn init(self: *Client, allocator: Allocator, io: Io, options: Options) !void {
        if (options.max_headers == 0) return error.InvalidConfig;
        self.* = .{
            .inner = null,
            .allocator = allocator,
            .final_url = null,
            .last_read_cause = null,
            .last_write_cause = null,
            .dialing = .{
                .io = io,
                .allocator = allocator,
                .plain_transport = .init(options.plain),
                .tls = options.tls,
                .max_header_bytes = options.max_header_bytes,
                .max_headers = options.max_headers,
                .deadline = options.deadline,
                .connect_deadline = options.connect_deadline,
                .connection = null,
            },
        };
    }

    /// Allocate a client and initialize it. Release it with `destroy`, which
    /// also frees the client itself.
    pub fn create(allocator: Allocator, io: Io, options: Options) !*Client {
        const self = try allocator.create(Client);
        errdefer allocator.destroy(self);
        try self.init(allocator, io, options);
        return self;
    }

    /// Release a client made by `create`.
    pub fn destroy(self: *Client) void {
        const allocator = self.allocator;
        self.deinit();
        allocator.destroy(self);
    }

    /// Initialize a client over a reader and writer somebody else opened, and
    /// which the caller keeps alive. Nothing about that socket is dialed,
    /// bounded, or closed here.
    pub fn attached(
        self: *Client,
        reader: *Io.Reader,
        writer: *Io.Writer,
        config: Config,
    ) !void {
        self.* = .{
            .inner = null,
            .dialing = null,
            .allocator = config.common.allocator,
            .final_url = null,
            .last_read_cause = null,
            .last_write_cause = null,
        };
        try self.openAdapter(reader, writer, config);
    }

    /// Close the open connection, if any.
    pub fn deinit(self: *Client) void {
        self.closeConnection();
        if (self.final_url) |url| self.allocator.free(url);
        self.* = undefined;
    }

    /// Send one request over the open connection. `send` is the entry point
    /// that dials; use it unless the transport is already yours.
    pub fn request(self: *Client, value: Request) !Response {
        return switch (self.inner orelse return error.NotOpen) {
            .h1 => |*client| client.request(value),
            .h2 => |*client| client.request(value),
        } catch |err| {
            // A failing send closes the connection on the way out, so keep the
            // cause the caller can no longer reach.
            self.latchCause();
            return err;
        };
    }

    /// Send one request whose body is read from `body_reader` until end of
    /// stream. The adapter frames it: chunked on h1, DATA on h2.
    pub fn requestStream(
        self: *Client,
        value: Request,
        body_reader: *Io.Reader,
    ) !Response {
        return switch (self.inner orelse return error.NotOpen) {
            .h1 => |*client| client.requestStream(value, body_reader),
            .h2 => |*client| client.requestStream(value, body_reader),
        } catch |err| {
            self.latchCause();
            return err;
        };
    }

    /// The request call that both the fresh and the reused path share.
    fn exchange(self: *Client, url: Url, options: RequestOptions) !Response {
        if (options.body_reader != null and options.body.len != 0) {
            return error.BodyNotAllowed;
        }
        var value: Request = .{
            .method = options.method,
            .scheme = url.scheme,
            .authority = url.authority,
            .target = url.target,
            .headers = options.headers,
            .body = options.body,
        };
        var target: []const u8 = "";
        defer self.allocator.free(target);
        var headers: []const Header = &.{};
        defer self.allocator.free(headers);
        // A tunnel hides the request from the proxy, so only cleartext changes.
        if (options.proxy) |proxy| if (url.scheme == .http) {
            target = try self.allocator.print("http://{s}{s}", .{ url.authority, url.target });
            value.target = target;
            if (proxy.authorization.len != 0) {
                headers = try mem.concat(self.allocator, Header, &.{ options.headers, &.{
                    .{ .name = "Proxy-Authorization", .value = proxy.authorization },
                } });
                value.headers = headers;
            }
        };
        if (options.body_reader) |reader| return self.requestStream(value, reader);
        return self.request(value);
    }

    /// Dial and send one request to `url_text`. The URL is parsed with this
    /// client's allocator and released before the response is returned.
    pub fn fetch(self: *Client, url_text: []const u8, options: RequestOptions) !Response {
        const allocator = if (self.dialing) |dialing|
            dialing.allocator
        else
            return error.NotDialing;
        var url: Url = try .parse(allocator, url_text);
        defer url.deinit(allocator);
        return self.send(url, options);
    }

    /// One `GET`. The common case.
    pub fn get(self: *Client, url_text: []const u8) !Response {
        return self.fetch(url_text, .{ .method = .GET });
    }

    /// Dial `url` and send one request over the new connection. The previous
    /// connection is closed first, so the body of its response must already be
    /// closed.
    ///
    /// A stop from `RequestOptions.progress` leaves this function as
    /// `error.Stopped` from a cleartext dial, `error.Canceled` from a TLS dial,
    /// or `error.ReadFailed` when it ended a read, with `error.Canceled` on
    /// `readCause`. The connection is closed by then, so the causes are kept
    /// for exactly this check.
    pub fn send(self: *Client, url: Url, options: RequestOptions) !Response {
        // `url` may borrow the previous final URL, so keep that buffer alive
        // through the whole call, including redirect resolution.
        const previous = self.final_url;
        self.final_url = null;
        defer if (previous) |old| self.allocator.free(old);
        const selector = try options.selector();
        var attempt = options;
        var current = url;
        var hops: u8 = 0;
        // Two buffers ping-pong: the URL being resolved borrows one while the
        // next one is written into the other.
        var storage = [2]std.ArrayList(u8){ .empty, .empty };
        defer for (&storage) |*buffer| buffer.deinit(self.allocator);
        var next_storage: usize = 0;
        var filtered: ?[]Header = null;
        defer if (filtered) |headers| self.allocator.free(headers);

        while (true) {
            // Allocate before freeing the prior one so an allocation failure
            // leaves any current value owned by the client.
            const final_url = try self.allocator.print("{s}://{s}{s}", .{
                current.scheme.token(), current.authority, current.target,
            });
            if (self.final_url) |old| self.allocator.free(old);
            self.final_url = final_url;
            attempt.headers = if (filtered) |headers| headers else options.headers;
            if (selector) |env| attempt.proxy = try env.proxyFor(current);
            var response = try self.sendOnce(current, attempt);
            response.final_url = self.final_url;

            if (!options.follow_redirects) return response;
            const code = response.head.status.code();
            const follows = switch (code) {
                301, 302, 303, 307, 308 => true,
                else => false,
            };
            if (!follows) return response;
            const location = response.head.headers.get("Location") orelse return response;
            if (hops >= options.max_redirects) {
                response.body.close();
                return error.TooManyRedirects;
            }

            const next = try uri.resolveInto(
                self.allocator,
                current,
                location,
                &storage[next_storage],
            );

            // 303 always becomes GET; 301 and 302 do for a non-GET, non-HEAD.
            const to_get = code == 303 or
                ((code == 301 or code == 302) and
                    attempt.method != .GET and
                    attempt.method != .HEAD);
            if (to_get) {
                attempt.method = .GET;
                attempt.body = "";
                attempt.body_reader = null;
            } else if (attempt.body_reader != null) {
                // The reader is spent, so a method-preserving redirect cannot
                // replay the body. Report the redirect instead.
                return response;
            }

            // Strip credentials once. Even a redirect back to the first
            // origin must not restore them.
            if (filtered == null and !sameOrigin(current, next)) {
                filtered = try stripCredentials(self.allocator, options.headers);
            }

            response.body.close();
            current = next;
            next_storage = 1 - next_storage;
            hops += 1;
        }
    }

    // RFC 9110 §4.3.1: Url already normalizes the scheme and port.
    fn sameOrigin(a: Url, b: Url) bool {
        return a.scheme == b.scheme and a.port == b.port and
            std.ascii.eqlIgnoreCase(a.host, b.host);
    }

    /// Expose the credential filter to the tests next to the client.
    pub fn stripForTest(allocator: Allocator, headers: []const Header) ![]Header {
        return stripCredentials(allocator, headers);
    }

    /// Expose which proxies share a connection to the same tests.
    pub fn sameWayForTest(a: ?transport.Proxy, b: ?transport.Proxy) bool {
        return Key.hashProxy(a) == Key.hashProxy(b);
    }

    /// The caller's fields minus the credentials, for a redirect that leaves
    /// the origin. Names compare case-insensitively.
    fn stripCredentials(allocator: Allocator, headers: []const Header) ![]Header {
        var kept: std.ArrayList(Header) = .empty;
        errdefer kept.deinit(allocator);
        for (headers) |header| {
            if (std.ascii.eqlIgnoreCase(header.name, "authorization") or
                std.ascii.eqlIgnoreCase(header.name, "cookie") or
                std.ascii.eqlIgnoreCase(header.name, "proxy-authorization")) continue;
            try kept.append(allocator, header);
        }
        return kept.toOwnedSlice(allocator);
    }

    /// One exchange, no redirect policy. The caller owns `url` and `options`.
    fn sendOnce(self: *Client, url: Url, options: RequestOptions) !Response {
        const dialing = if (self.dialing) |*dialing| dialing else return error.NotDialing;
        self.last_read_cause = null;
        self.last_write_cause = null;

        const deadline = if (options.deadline.get() != null)
            options.deadline
        else
            dialing.deadline;

        // A kept-alive connection to the same origin carries the request when
        // the previous body was finished and the hook shape still fits.
        if (self.canReuse(&url, options)) {
            const connection = &dialing.connection.?;
            try connection.setDeadline(deadline);
            connection.setCancel(options.progress);
            return self.exchange(url, options) catch |err| {
                // A streamed body is spent once the exchange starts, so a
                // retry could send an empty or truncated body.
                if (options.body_reader != null) return err;
                // An idle connection can be closed by the peer between
                // requests, so one fresh dial is safe for a stale close.
                if (!self.staleReuse(
                    err,
                    connection.readCause(),
                    connection.writeCause(),
                )) return err;
                self.closeConnection();
                return self.dialAndSend(url, options, deadline);
            };
        }

        self.closeConnection();
        return self.dialAndSend(url, options, deadline);
    }

    /// Whether a failed exchange on a reused connection is the peer closing an
    /// idle connection, so one fresh dial is safe.
    ///
    /// A retry replays the request, so it applies only before any response
    /// evidence arrives. A 1xx head, a partial head, or a response frame is a
    /// response that must surface unchanged. Both adapters track response
    /// evidence per exchange, so an idle h2 clean EOF still retries until a
    /// response event or buffered frame bytes arrive.
    /// A TLS peer that closes without a `close_notify` alert makes the reader
    /// report `error.ReadFailed` with `error.UnexpectedEof` instead of a clean
    /// end (RFC 8446 §6.1). Any other read cause must surface unchanged. A
    /// write to a peer that already closed fails with `error.WriteFailed`
    /// caused by a broken pipe, reset, or unconnected socket, or the
    /// underlying error directly from a connector that does not wrap it.
    fn staleReuse(
        self: *const Client,
        err: anyerror,
        read_cause: ?anyerror,
        write_cause: ?anyerror,
    ) bool {
        if (!self.responseEmpty()) return false;
        return switch (err) {
            error.EndOfStream => true,
            error.ReadFailed => if (read_cause) |cause|
                cause == error.UnexpectedEof
            else
                false,
            error.WriteFailed => if (write_cause) |cause|
                cause == error.BrokenPipe or
                    cause == error.ConnectionResetByPeer or
                    cause == error.SocketUnconnected
            else
                false,
            error.BrokenPipe,
            error.ConnectionResetByPeer,
            error.SocketUnconnected,
            => true,
            else => false,
        };
    }

    /// True when the adapter received no response bytes for the current
    /// exchange. A partial head or a 1xx head is a response, not an idle close.
    fn responseEmpty(self: *const Client) bool {
        return switch (self.inner orelse return false) {
            .h1 => |*client| !client.response_started,
            .h2 => |*client| !client.response_started and
                client.session.in_len == client.session.in_start and
                client.net_start == client.net_end and
                !client.session.block.isAssembling(),
        };
    }

    fn dialAndSend(
        self: *Client,
        url: Url,
        options: RequestOptions,
        deadline: time.OptionalTimestamp,
    ) !Response {
        const dialing = if (self.dialing) |*dialing| dialing else return error.NotDialing;
        const connect_deadline = if (options.connect_deadline.get() != null)
            options.connect_deadline
        else
            dialing.connect_deadline;
        if (options.proxy != null and
            url.scheme == .http and
            dialing.plain_transport.config.protocol == .h2) return error.ProxyUnsupported;
        // The scheme chooses the transport: cleartext, or the TLS connector the
        // caller supplied. A client without one cannot reach `https`.
        const connector = switch (url.scheme) {
            .http => dialing.plain_transport.handle(),
            .https => dialing.tls orelse return error.TlsUnsupported,
        };
        var connection = try connector.connect(.{
            .io = dialing.io,
            .gpa = dialing.allocator,
            .url = url,
            .deadline = deadline,
            .connect_deadline = connect_deadline,
            .progress = options.progress,
            .address = options.address,
            .proxy = options.proxy,
        });
        // The connection is deinit'ed exactly once: here until the client
        // owns it, and through closeConnection after that.
        var connection_owned = true;
        errdefer if (connection_owned) connection.deinit();

        try self.openAdapter(connection.reader, connection.writer, .{
            .protocol = connection.protocol,
            .common = .{
                .allocator = dialing.allocator,
                .max_header_bytes = dialing.max_header_bytes,
                .max_headers = dialing.max_headers,
                .read_cause = connection.cause(),
            },
        });
        dialing.connection = connection;
        dialing.key = Key.init(url, options.proxy);
        dialing.hooked = options.progress != null;
        connection_owned = false;
        errdefer self.closeConnection();

        return self.exchange(url, options);
    }

    /// The protocol of the open connection, or null when none is open.
    pub fn protocol(self: *const Client) ?Protocol {
        if (self.inner) |inner| return inner;
        return null;
    }

    /// Why the last read on the open connection failed. Valid while a response
    /// body is open: it names a truncation, a reset, a protocol fault, or a
    /// local cause such as a deadline. `Body.outcome` carries the same
    /// information on the body itself.
    pub fn readCause(self: *const Client) ?anyerror {
        if (self.dialing) |dialing| {
            if (dialing.connection) |connection| return connection.readCause();
        }
        return self.last_read_cause;
    }

    /// Why the last write on the open connection failed. Falls back to the cause
    /// latched by a failing exchange, which closed the connection.
    pub fn writeCause(self: *const Client) ?anyerror {
        if (self.dialing) |dialing| {
            if (dialing.connection) |connection| return connection.writeCause();
        }
        return self.last_write_cause;
    }

    /// Keep the transport's causes before a failure closes the connection.
    fn latchCause(self: *Client) void {
        const dialing = if (self.dialing) |*dialing| dialing else return;
        const connection = if (dialing.connection) |*connection| connection else return;
        self.last_read_cause = connection.readCause();
        self.last_write_cause = connection.writeCause();
    }

    fn openAdapter(
        self: *Client,
        reader: *Io.Reader,
        writer: *Io.Writer,
        config: Config,
    ) !void {
        switch (config.protocol) {
            .h1 => {
                self.inner = .{ .h1 = undefined };
                self.inner.?.h1.init(reader, writer, config.common) catch |err| {
                    self.inner = null;
                    return err;
                };
            },
            .h2 => {
                self.inner = .{ .h2 = undefined };
                self.inner.?.h2.init(reader, writer, config.common) catch |err| {
                    self.inner = null;
                    return err;
                };
            },
        }
    }

    /// True when the open connection reaches `url` and can carry another
    /// request: its last body was finished and the connection stayed clean.
    fn canReuse(self: *Client, url: *const Url, options: RequestOptions) bool {
        const dialing = if (self.dialing) |*dialing| dialing else return false;
        if (dialing.connection == null) return false;
        const key = dialing.key orelse return false;
        if (!key.matches(url.*, options.proxy)) return false;
        // A hook cannot be added to a connection dialed without one.
        if ((options.progress != null) != dialing.hooked) return false;
        return switch (self.inner orelse return false) {
            .h1 => |*client| client.reusable(),
            .h2 => |*client| client.reusable(),
        };
    }

    fn closeConnection(self: *Client) void {
        if (self.inner) |*inner| switch (inner.*) {
            .h1 => |*client| client.deinit(),
            .h2 => |*client| client.deinit(),
        };
        self.inner = null;
        if (self.dialing) |*dialing| {
            if (dialing.connection) |*connection| connection.deinit();
            dialing.connection = null;
            dialing.key = null;
            dialing.hooked = false;
        }
    }
};

test "redirect origins normalize host case and the default port (RFC 9110 §4.3.1)" {
    const origin: Url = try .parse(testing.allocator, "https://Example.test/");
    const same: Url = try .parse(testing.allocator, "https://example.test:443/path");
    const port: Url = try .parse(testing.allocator, "https://example.test:8443/");
    const host: Url = try .parse(testing.allocator, "https://sub.example.test/");
    try testing.expect(Client.sameOrigin(origin, same));
    try testing.expect(!Client.sameOrigin(origin, port));
    try testing.expect(!Client.sameOrigin(origin, host));
}

test "attached mode reaches the h1 adapter" {
    var reader = Io.Reader.failing;
    var out: [1024]u8 = undefined;
    var writer = Io.Writer.fixed(&out);
    var client: Client = undefined;
    try client.attached(&reader, &writer, .{
        .protocol = .h1,
        .common = .{ .allocator = testing.allocator },
    });
    defer client.deinit();

    try testing.expectEqual(@as(?Protocol, .h1), client.protocol());
    try testing.expectError(error.ReadFailed, client.request(.{
        .method = .POST,
        .scheme = .http,
        .authority = "example.com",
        .target = "/",
        .body = "x",
    }));
}

test "a client that only attached a socket cannot dial" {
    var failing_reader = Io.Reader.failing;
    var failing_writer = Io.Writer.failing;
    var client: Client = undefined;
    try client.attached(&failing_reader, &failing_writer, .{
        .common = .{ .allocator = testing.allocator },
    });
    defer client.deinit();

    const url: Url = try .parse(testing.allocator, "http://127.0.0.1:1/");
    defer url.deinit(testing.allocator);
    try testing.expectError(error.NotDialing, client.send(url, .{ .method = .GET }));
}

test "a dialing client with no request yet has no protocol" {
    var client: Client = undefined;
    try client.init(testing.allocator, testing.io, .{});
    defer client.deinit();
    try testing.expectEqual(@as(?Protocol, null), client.protocol());
    try testing.expectError(error.NotOpen, client.request(.{
        .method = .GET,
        .scheme = .http,
        .authority = "example.com",
        .target = "/",
    }));
}

test "send releases the connection once when the head exchange fails" {
    const Fake = struct {
        const Self = @This();

        reader: Io.Reader = Io.Reader.failing,
        writer: Io.Writer = Io.Writer.failing,
        deinits: *usize,

        fn release(ptr: *anyopaque) void {
            const self: *Self = @ptrCast(@alignCast(ptr));
            self.deinits.* += 1;
            self.* = undefined;
        }

        fn setDeadline(
            _: *anyopaque,
            _: time.OptionalTimestamp,
        ) error{DeadlineUnsupported}!void {}

        fn readCause(_: *const anyopaque) ?anyerror {
            return error.Canceled;
        }

        fn writeCause(_: *const anyopaque) ?anyerror {
            return error.TimedOut;
        }

        fn setCancel(_: *anyopaque, _: ?transport.Progress) void {}

        const connection_vtable: transport.Connection.VTable = .{
            .deinit = release,
            .setDeadline = setDeadline,
            .readCause = readCause,
            .writeCause = writeCause,
            .setCancel = setCancel,
        };

        fn connect(ptr: *anyopaque, _: transport.Context) anyerror!transport.Connection {
            const self: *Self = @ptrCast(@alignCast(ptr));
            return .{
                .reader = &self.reader,
                .writer = &self.writer,
                .protocol = .h1,
                .ptr = self,
                .vtable = &connection_vtable,
            };
        }

        const connector_vtable: transport.Connector.VTable = .{ .connect = connect };

        fn handle(self: *Self) transport.Connector {
            return .{ .ptr = self, .vtable = &connector_vtable };
        }
    };

    var deinits: usize = 0;
    var fake: Fake = .{ .deinits = &deinits };
    var client: Client = undefined;
    try client.init(testing.allocator, testing.io, .{ .tls = fake.handle() });
    defer client.deinit();

    // https selects the fake TLS connector; http would dial the real plain one.
    const url: Url = try .parse(testing.allocator, "https://example.com/");
    defer url.deinit(testing.allocator);

    if (client.send(url, .{ .method = .GET })) |_| {
        return error.TestExpectedError;
    } else |_| {}

    try testing.expectEqual(@as(usize, 1), deinits);
    // The connection is gone by now, so the causes have to survive it.
    try testing.expectEqual(@as(?anyerror, error.Canceled), client.readCause());
    try testing.expectEqual(@as(?anyerror, error.TimedOut), client.writeCause());
}

test "an https URL needs a TLS connector" {
    var client: Client = undefined;
    try client.init(testing.allocator, testing.io, .{});
    defer client.deinit();
    try testing.expectError(error.TlsUnsupported, client.get("https://example.com/"));
}

test "a client that only attached a socket has no URL entry point" {
    var failing_reader = Io.Reader.failing;
    var failing_writer = Io.Writer.failing;
    var client: Client = undefined;
    try client.attached(&failing_reader, &failing_writer, .{
        .common = .{ .allocator = testing.allocator },
    });
    defer client.deinit();
    try testing.expectError(error.NotDialing, client.get("http://127.0.0.1:1/"));
}

/// A fake TLS connector for the reused-connection retry tests. It hands out two
/// h1 connections: the first answers one request and then fails the next
/// exchange with `failure`, and the second answers normally.
const RetryFake = struct {
    const Failure = union(enum) {
        read: anyerror,
        write: anyerror,
        /// A clean transport end of stream, as a TCP close reports.
        eof,
    };

    const Connection = struct {
        server: *RetryFake = undefined,
        index: usize = 0,
        proxy: ?transport.Proxy = null,
        reader: Io.Reader = undefined,
        writer: Io.Writer = undefined,
        offset: usize = 0,
        partial_offset: usize = 0,
        read_cause: ?anyerror = null,
        write_cause: ?anyerror = null,

        fn release(ptr: *anyopaque) void {
            const self: *Connection = @ptrCast(@alignCast(ptr));
            if (self.index == 0) {
                self.server.stale_released = true;
            } else {
                self.server.fresh_released = true;
            }
        }

        fn setDeadline(
            _: *anyopaque,
            _: time.OptionalTimestamp,
        ) error{DeadlineUnsupported}!void {}

        fn readCause(ptr: *const anyopaque) ?anyerror {
            const self: *const Connection = @ptrCast(@alignCast(ptr));
            return self.read_cause;
        }

        fn writeCause(ptr: *const anyopaque) ?anyerror {
            const self: *const Connection = @ptrCast(@alignCast(ptr));
            return self.write_cause;
        }

        fn setCancel(_: *anyopaque, _: ?transport.Progress) void {}

        /// Copy as much of `source` starting at `offset` as `data` holds.
        fn fill(source: []const u8, offset: *usize, data: [][]u8) usize {
            var copied: usize = 0;
            for (data) |buffer| {
                if (offset.* == source.len) break;
                const take = @min(buffer.len, source.len - offset.*);
                @memcpy(buffer[0..take], source[offset.*..][0..take]);
                offset.* += take;
                copied += take;
            }
            return copied;
        }

        fn readVec(erased: *Io.Reader, data: [][]u8) Io.Reader.Error!usize {
            const self: *Connection = @fieldParentPtr("reader", erased);
            const response = self.server.response;
            if (self.offset == response.len) {
                if (self.index == 0) {
                    if (self.server.failure) |failure| {
                        if (self.server.partial) |partial| {
                            if (self.partial_offset < partial.len) {
                                return fill(partial, &self.partial_offset, data);
                            }
                        }
                        switch (failure) {
                            .read => |cause| {
                                self.read_cause = cause;
                                self.server.stale_failed = true;
                                return error.ReadFailed;
                            },
                            .write => return error.EndOfStream,
                            .eof => {
                                self.server.stale_failed = true;
                                return error.EndOfStream;
                            },
                        }
                    }
                }
                return error.EndOfStream;
            }
            return fill(response, &self.offset, data);
        }

        fn stream(
            erased: *Io.Reader,
            w: *Io.Writer,
            limit: Io.Limit,
        ) Io.Reader.StreamError!usize {
            const destination = limit.slice(try w.writableSliceGreedy(1));
            if (destination.len == 0) return 0;
            var buffers: [1][]u8 = .{destination};
            const count = try readVec(erased, &buffers);
            w.advance(count);
            return count;
        }

        fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
            const self: *Connection = @fieldParentPtr("writer", w);
            if (self.index == 0 and self.offset == self.server.response.len) {
                if (self.server.failure) |failure| switch (failure) {
                    .write => |cause| {
                        self.write_cause = cause;
                        self.server.stale_failed = true;
                        return error.WriteFailed;
                    },
                    .read, .eof => {},
                };
            }
            w.end = 0;
            return Io.Writer.countSplat(data, splat);
        }

        const connection_vtable: transport.Connection.VTable = .{
            .deinit = release,
            .setDeadline = setDeadline,
            .readCause = readCause,
            .writeCause = writeCause,
            .setCancel = setCancel,
        };
    };

    response: []const u8 = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    /// Bytes the stale connection delivers before its read failure on the
    /// reused exchange. Null sends no bytes first.
    partial: ?[]const u8 = null,
    failure: ?Failure = null,
    dials: usize = 0,
    stale_failed: bool = false,
    stale_released: bool = false,
    fresh_released: bool = false,
    connections: [2]Connection = undefined,

    const reader_vtable: Io.Reader.VTable = .{
        .stream = Connection.stream,
        .readVec = Connection.readVec,
    };

    const writer_vtable: Io.Writer.VTable = .{ .drain = Connection.drain };

    fn connect(ptr: *anyopaque, context: transport.Context) anyerror!transport.Connection {
        const self: *RetryFake = @ptrCast(@alignCast(ptr));
        if (self.dials >= self.connections.len) return error.TooManyDials;
        const connection = &self.connections[self.dials];
        connection.* = .{
            .server = self,
            .index = self.dials,
            .proxy = context.proxy,
            .reader = .{ .vtable = &reader_vtable, .buffer = &.{}, .seek = 0, .end = 0 },
            .writer = .{ .vtable = &writer_vtable, .buffer = &.{}, .end = 0 },
        };
        self.dials += 1;
        return .{
            .reader = &connection.reader,
            .writer = &connection.writer,
            .protocol = .h1,
            .ptr = connection,
            .vtable = &Connection.connection_vtable,
        };
    }

    const connector_vtable: transport.Connector.VTable = .{ .connect = connect };

    fn handle(self: *RetryFake) transport.Connector {
        return .{ .ptr = self, .vtable = &connector_vtable };
    }
};

test "NO_PROXY prevents reuse of a tunnel to the same URL (RFC 9110 §9.3.6)" {
    var fake: RetryFake = .{ .failure = .{ .read = error.Canceled } };
    var client: Client = undefined;
    try client.init(testing.allocator, testing.io, .{ .tls = fake.handle() });
    defer client.deinit();
    for ([_][]const u8{ "", "example.test" }) |exceptions| {
        var response = try client.fetch("https://example.test/", .{
            .method = .GET,
            .proxy_env = .{
                .http_proxy = "other:8080",
                .https_proxy = "proxy:3128",
                .no_proxy = exceptions,
            },
        });
        const body = try response.readBody(testing.allocator, .limited(16));
        defer testing.allocator.free(body);
        response.body.close();
    }
    try testing.expectEqual(2, fake.dials);
    try testing.expect(!fake.stale_failed);
    const proxy = fake.connections[0].proxy orelse return error.MissingProxy;
    try testing.expectEqualStrings("proxy", proxy.host);
    try testing.expectEqual(3128, proxy.port);
    try testing.expectEqual(null, fake.connections[1].proxy);
}

test "a scheme-only redirect validates the next proxy before the dial (RFC 9110 §15.4)" {
    const NeverDial = struct {
        fn stop(_: *anyopaque, _: transport.Phase) bool {
            return false;
        }
    };
    var fake: RetryFake = .{
        .response = "HTTP/1.1 302 Found\r\nLocation: http://origin.test:8443/next\r\n" ++
            "Content-Length: 0\r\n\r\n",
    };
    var client: Client = undefined;
    try client.init(testing.allocator, testing.io, .{ .tls = fake.handle() });
    defer client.deinit();
    try testing.expectError(error.InvalidProxy, client.fetch("https://origin.test:8443/", .{
        .method = .GET,
        .progress = .{ .context = undefined, .step = NeverDial.stop },
        .proxy_env = .{
            .http_proxy = "user:pass@proxy",
            .https_proxy = "proxy:3128",
            .no_proxy = null,
        },
    }));
    try testing.expectEqual(1, fake.dials);
}

test "proxy_env refuses a fixed destination or raw proxy credentials (RFC 9110 §11.7.2)" {
    var client: Client = undefined;
    try client.init(testing.allocator, testing.io, .{});
    defer client.deinit();
    const url = "https://example.test/";
    try testing.expectError(error.InvalidConfig, client.fetch(url, .{
        .method = .GET,
        .proxy_env = .{ .http_proxy = null, .https_proxy = "proxy", .no_proxy = null },
        .address = try .parseLiteral("127.0.0.1:443"),
    }));
    try testing.expectError(error.InvalidConfig, client.fetch(url, .{
        .method = .GET,
        .proxy_env = .{ .http_proxy = null, .https_proxy = null, .no_proxy = "*" },
        .headers = &.{.{ .name = "PrOxY-Authorization", .value = "Basic private" }},
    }));
}

test "a reused h1 connection retries an unexpected TLS EOF before the response head" {
    // RFC 8446 §6.1: a TCP close without close_notify is a truncation, so the
    // TLS reader reports ReadFailed with UnexpectedEof rather than EndOfStream.
    var fake: RetryFake = .{ .failure = .{ .read = error.UnexpectedEof } };
    var client: Client = undefined;
    try client.init(testing.allocator, testing.io, .{ .tls = fake.handle() });
    defer client.deinit();
    const url: Url = try .parse(testing.allocator, "https://example.com/");
    defer url.deinit(testing.allocator);

    for (0..2) |_| {
        var response = try client.send(url, .{ .method = .GET });
        try testing.expectEqual(@as(?Protocol, .h1), client.protocol());
        try testing.expectEqual(@as(u16, 200), response.head.status.code());
        const body = try response.readBody(testing.allocator, .limited(16));
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("ok", body);
        response.body.close();
    }

    try testing.expectEqual(@as(usize, 2), fake.dials);
    try testing.expect(fake.stale_failed);
    try testing.expect(fake.stale_released);
    try testing.expect(!fake.fresh_released);
}

test "a reused h1 connection does not retry an unexpected TLS EOF after a partial response head" {
    // RFC 8446 §6.1: the TLS reader reports a close without close_notify as
    // ReadFailed/UnexpectedEof. Once response-head bytes arrived that is a
    // truncated response, not an idle connection, so it must surface.
    var fake: RetryFake = .{
        .failure = .{ .read = error.UnexpectedEof },
        .partial = "HTTP/1.1",
    };
    var client: Client = undefined;
    try client.init(testing.allocator, testing.io, .{ .tls = fake.handle() });
    defer client.deinit();
    const url: Url = try .parse(testing.allocator, "https://example.com/");
    defer url.deinit(testing.allocator);

    {
        var response = try client.send(url, .{ .method = .GET });
        const body = try response.readBody(testing.allocator, .limited(16));
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("ok", body);
        response.body.close();
    }
    try testing.expectError(error.ReadFailed, client.send(url, .{ .method = .GET }));
    try testing.expectEqual(@as(usize, 1), fake.dials);
    try testing.expect(fake.stale_failed);
    try testing.expectEqual(@as(?anyerror, error.UnexpectedEof), client.readCause());
}

test "a reused h1 connection does not retry an unexpected TLS EOF after a complete 1xx head" {
    // RFC 9110 §15.2: a 1xx response is an interim head, and its bytes are
    // already response bytes. The next failure must surface.
    var fake: RetryFake = .{
        .failure = .{ .read = error.UnexpectedEof },
        .partial = "HTTP/1.1 100 Continue\r\n\r\n",
    };
    var client: Client = undefined;
    try client.init(testing.allocator, testing.io, .{ .tls = fake.handle() });
    defer client.deinit();
    const url: Url = try .parse(testing.allocator, "https://example.com/");
    defer url.deinit(testing.allocator);

    {
        var response = try client.send(url, .{ .method = .GET });
        const body = try response.readBody(testing.allocator, .limited(16));
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("ok", body);
        response.body.close();
    }
    try testing.expectError(error.ReadFailed, client.send(url, .{
        .method = .POST,
        .body = "payload",
    }));
    try testing.expectEqual(@as(usize, 1), fake.dials);
    try testing.expect(fake.stale_failed);
    try testing.expectEqual(@as(?anyerror, error.UnexpectedEof), client.readCause());
}

test "a reused h1 connection does not retry a clean EndOfStream after a complete 1xx head" {
    // RFC 9110 §15.2: a clean close after an interim head follows response
    // bytes, so the exchange is not an empty connection.
    var fake: RetryFake = .{
        .failure = .eof,
        .partial = "HTTP/1.1 100 Continue\r\n\r\n",
    };
    var client: Client = undefined;
    try client.init(testing.allocator, testing.io, .{ .tls = fake.handle() });
    defer client.deinit();
    const url: Url = try .parse(testing.allocator, "https://example.com/");
    defer url.deinit(testing.allocator);

    {
        var response = try client.send(url, .{ .method = .GET });
        const body = try response.readBody(testing.allocator, .limited(16));
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("ok", body);
        response.body.close();
    }
    try testing.expectError(error.EndOfStream, client.send(url, .{
        .method = .POST,
        .body = "payload",
    }));
    try testing.expectEqual(@as(usize, 1), fake.dials);
    try testing.expect(fake.stale_failed);
}

test "a reused connection retries a write-side stale peer close" {
    for ([_]anyerror{
        error.BrokenPipe,
        error.ConnectionResetByPeer,
        error.SocketUnconnected,
    }) |cause| {
        var fake: RetryFake = .{ .failure = .{ .write = cause } };
        var client: Client = undefined;
        try client.init(testing.allocator, testing.io, .{ .tls = fake.handle() });
        defer client.deinit();
        const url: Url = try .parse(testing.allocator, "https://example.com/");
        defer url.deinit(testing.allocator);

        for (0..2) |_| {
            var response = try client.send(url, .{ .method = .GET });
            const body = try response.readBody(testing.allocator, .limited(16));
            defer testing.allocator.free(body);
            try testing.expectEqualStrings("ok", body);
            response.body.close();
        }

        try testing.expectEqual(@as(usize, 2), fake.dials);
        try testing.expect(fake.stale_failed);
        try testing.expect(fake.stale_released);
    }
}

test "a reused connection does not retry a body_reader after a stale write close" {
    var fake: RetryFake = .{ .failure = .{ .write = error.BrokenPipe } };
    var client: Client = undefined;
    try client.init(testing.allocator, testing.io, .{ .tls = fake.handle() });
    defer client.deinit();
    const url: Url = try .parse(testing.allocator, "https://example.com/");
    defer url.deinit(testing.allocator);

    {
        var response = try client.send(url, .{ .method = .GET });
        const body = try response.readBody(testing.allocator, .limited(16));
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("ok", body);
        response.body.close();
    }
    var body_reader: Io.Reader = .fixed("payload");
    try testing.expectError(error.WriteFailed, client.send(url, .{
        .method = .POST,
        .body_reader = &body_reader,
    }));
    try testing.expectEqual(@as(usize, 1), fake.dials);
    try testing.expect(fake.stale_failed);
}

test "h2 stale retry is gated by response_started" {
    var reader = Io.Reader.failing;
    var out: [4096]u8 = undefined;
    var writer = Io.Writer.fixed(&out);
    var client: Client = undefined;
    try client.attached(&reader, &writer, .{
        .protocol = .h2,
        .common = .{ .allocator = testing.allocator },
    });
    defer client.deinit();
    const h2_client = switch (client.inner.?) {
        .h2 => |*inner| inner,
        .h1 => return error.TestUnexpectedResult,
    };

    try testing.expect(!h2_client.response_started);
    try testing.expect(client.staleReuse(error.EndOfStream, null, null));
    h2_client.response_started = true;
    try testing.expect(!client.staleReuse(error.EndOfStream, null, null));
}

test "a reused h2 connection does not retry after a partial trailing frame" {
    // RFC 9113 §6.5: an empty server SETTINGS frame on stream 0.
    // RFC 9113 §6.2: a HEADERS frame with END_HEADERS declares a two-byte
    // field block but supplies only one byte. The session leaves it buffered
    // at EOF, so the close is not an empty idle connection.
    const server_bytes = [_]u8{
        0,    0, 0, 0x4, 0,   0, 0, 0, 0,
        0,    0, 2, 0x1, 0x4, 0, 0, 0, 1,
        0x88,
    };
    var reader = Io.Reader.fixed(&server_bytes);
    var out: [4096]u8 = undefined;
    var writer = Io.Writer.fixed(&out);
    var client: Client = undefined;
    try client.attached(&reader, &writer, .{
        .protocol = .h2,
        .common = .{ .allocator = testing.allocator },
    });
    defer client.deinit();
    const h2_client = switch (client.inner.?) {
        .h2 => |*inner| inner,
        .h1 => return error.TestUnexpectedResult,
    };

    const body_writer = try h2_client.begin(.{
        .method = .GET,
        .scheme = .http,
        .authority = "example.com",
        .target = "/",
    });
    body_writer.close();
    try testing.expectError(error.EndOfStream, h2_client.response());

    // The incomplete HEADERS frame never produced an event, so this is the
    // state responseEmpty must reject on buffered bytes alone.
    h2_client.response_started = false;
    try testing.expect(h2_client.session.in_len != h2_client.session.in_start);
    try testing.expect(!client.staleReuse(error.EndOfStream, null, null));
}

test "a reused h2 connection does not retry after a complete HEADERS frame without END_HEADERS" {
    // RFC 9113 §6.5: an empty server SETTINGS frame on stream 0.
    // RFC 9113 §6.2: a HEADERS frame without END_HEADERS opens the field block
    // on the current stream. Its 0x88 payload is the indexed HPACK static-table
    // entry 8 (:status: 200). The session consumes the complete frame into the
    // block assembler, produces no event, and leaves no frame bytes buffered.
    const server_bytes = [_]u8{
        0,    0, 0, 0x4, 0, 0, 0, 0, 0,
        0,    0, 1, 0x1, 0, 0, 0, 0, 1,
        0x88,
    };
    var reader = Io.Reader.fixed(&server_bytes);
    var out: [4096]u8 = undefined;
    var writer = Io.Writer.fixed(&out);
    var client: Client = undefined;
    try client.attached(&reader, &writer, .{
        .protocol = .h2,
        .common = .{ .allocator = testing.allocator },
    });
    defer client.deinit();
    const h2_client = switch (client.inner.?) {
        .h2 => |*inner| inner,
        .h1 => return error.TestUnexpectedResult,
    };

    const body_writer = try h2_client.begin(.{
        .method = .GET,
        .scheme = .http,
        .authority = "example.com",
        .target = "/",
    });
    body_writer.close();
    try testing.expectError(error.EndOfStream, h2_client.response());

    try testing.expect(!h2_client.response_started);
    try testing.expectEqual(@as(usize, 0), h2_client.session.in_start);
    try testing.expectEqual(@as(usize, 0), h2_client.session.in_len);
    try testing.expectEqual(@as(usize, 0), h2_client.net_start);
    try testing.expectEqual(@as(usize, 0), h2_client.net_end);
    try testing.expect(h2_client.session.block.isAssembling());
    try testing.expect(!client.staleReuse(error.EndOfStream, null, null));
}

test "a reused h2 connection does not retry after HEADERS and CONTINUATION without END_HEADERS" {
    // RFC 9113 §6.5: an empty server SETTINGS frame on stream 0.
    // RFC 9113 §6.2 and §6.10: a HEADERS frame without END_HEADERS opens the
    // field block, and the CONTINUATION without END_HEADERS that immediately
    // follows keeps it open. Both 0x88 payloads are the indexed HPACK
    // static-table entry 8 (:status: 200). The session consumes both complete
    // frames into the block assembler, produces no event, and leaves no frame
    // bytes buffered.
    const server_bytes = [_]u8{
        0,    0,    0, 0x4, 0,   0, 0, 0, 0,
        0,    0,    1, 0x1, 0,   0, 0, 0, 1,
        0x88, 0,    0, 1,   0x9, 0, 0, 0, 0,
        1,    0x88,
    };
    var reader = Io.Reader.fixed(&server_bytes);
    var out: [4096]u8 = undefined;
    var writer = Io.Writer.fixed(&out);
    var client: Client = undefined;
    try client.attached(&reader, &writer, .{
        .protocol = .h2,
        .common = .{ .allocator = testing.allocator },
    });
    defer client.deinit();
    const h2_client = switch (client.inner.?) {
        .h2 => |*inner| inner,
        .h1 => return error.TestUnexpectedResult,
    };

    const body_writer = try h2_client.begin(.{
        .method = .GET,
        .scheme = .http,
        .authority = "example.com",
        .target = "/",
    });
    body_writer.close();
    try testing.expectError(error.EndOfStream, h2_client.response());

    try testing.expect(!h2_client.response_started);
    try testing.expectEqual(@as(usize, 0), h2_client.session.in_start);
    try testing.expectEqual(@as(usize, 0), h2_client.session.in_len);
    try testing.expectEqual(@as(usize, 0), h2_client.net_start);
    try testing.expectEqual(@as(usize, 0), h2_client.net_end);
    try testing.expect(h2_client.session.block.isAssembling());
    try testing.expect(!client.staleReuse(error.EndOfStream, null, null));
}

test "a reused connection does not retry an unrelated ReadFailed cause" {
    for ([_]anyerror{ error.TimedOut, error.Canceled }) |cause| {
        var fake: RetryFake = .{ .failure = .{ .read = cause } };
        var client: Client = undefined;
        try client.init(testing.allocator, testing.io, .{ .tls = fake.handle() });
        defer client.deinit();
        const url: Url = try .parse(testing.allocator, "https://example.com/");
        defer url.deinit(testing.allocator);

        {
            var response = try client.send(url, .{ .method = .GET });
            const body = try response.readBody(testing.allocator, .limited(16));
            defer testing.allocator.free(body);
            try testing.expectEqualStrings("ok", body);
            response.body.close();
        }
        try testing.expectError(error.ReadFailed, client.send(url, .{ .method = .GET }));
        try testing.expectEqual(@as(usize, 1), fake.dials);
        try testing.expect(fake.stale_failed);
        try testing.expectEqual(@as(?anyerror, cause), client.readCause());
    }
}
