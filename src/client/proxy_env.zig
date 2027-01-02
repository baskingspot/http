//! Proxy selection from values the caller supplies. No environment or DNS lookup.

const std = @import("std");
const ascii = std.ascii;
const Io = std.Io;
const HostName = Io.net.HostName;
const IpAddress = Io.net.IpAddress;
const mem = std.mem;
const testing = std.testing;

const HostPort = @import("stdx").net.HostPort;

const token_list = @import("../token_list.zig");
const Url = @import("../uri.zig").Url;
const Proxy = @import("transport.zig").Proxy;

/// Borrowed proxy variables. The caller chooses the source and case of each
/// variable. In CGI, a request header can set `HTTP_PROXY`.
pub const ProxyEnv = struct {
    /// HTTP proxy for an `http` destination. Empty or absent means direct.
    http_proxy: ?[]const u8,
    /// HTTP proxy for an `https` destination. The connector uses CONNECT.
    https_proxy: ?[]const u8,
    /// Comma-separated exceptions: `*`, DNS domains or literal IP addresses.
    /// A leading dot matches only subdomains. A port limits an entry to that port.
    no_proxy: ?[]const u8,

    /// Direct for both schemes until the caller supplies a proxy.
    pub const default: ProxyEnv = .{
        .http_proxy = null,
        .https_proxy = null,
        .no_proxy = null,
    };

    /// Select a route for one URL. A null result means direct. The returned
    /// host borrows the selected value. An invalid setting never falls back
    /// to a direct connection.
    pub fn proxyFor(self: ProxyEnv, url: Url) !?Proxy {
        const value = switch (url.scheme) {
            .http => self.http_proxy,
            .https => self.https_proxy,
        } orelse return null;
        if (value.len == 0) return null;
        const proxy = try parseProxy(value);
        if (self.no_proxy) |list| {
            if (try bypass(list, url)) return null;
        }
        return proxy;
    }
};

fn parseProxy(value: []const u8) error{InvalidProxy}!Proxy {
    const prefix = "http://";
    var authority = mem.trim(u8, value, " \t");
    if (ascii.startsWithIgnoreCase(authority, prefix)) authority = authority[prefix.len..];
    if (mem.endsWith(u8, authority, "/")) authority = authority[0 .. authority.len - 1];
    const hp = HostPort.parse(authority, Url.defaultPort(.http)) catch return error.InvalidProxy;
    // HostPort splits the authority but deliberately accepts arbitrary host bytes.
    if (authority[0] == '[') {
        _ = IpAddress.parseIp6(hp.host, 0) catch return error.InvalidProxy;
    } else {
        HostName.validate(hp.host) catch return error.InvalidProxy;
    }
    return .{ .host = hp.host, .port = hp.port };
}

fn dnsName(host: []const u8) !HostName {
    var name: HostName = try .init(host);
    if (mem.endsWith(u8, host, ".")) name.bytes = host[0 .. host.len - 1];
    return name;
}

fn bypass(list: []const u8, url: Url) error{ InvalidNoProxy, InvalidHost }!bool {
    // The shared comma iterator stores a u32 offset past the final element.
    if (list.len >= std.math.maxInt(u32)) return error.InvalidNoProxy;
    const ip = IpAddress.parse(url.host, url.port) catch null;
    const name = if (ip == null) dnsName(url.host) catch return error.InvalidHost else null;
    var entries = token_list.iterator(list);
    // Validate the entire list even after a match. An invalid entry must not
    // silently change the route when a redirect picks another destination.
    var matched = false;
    while (entries.next()) |entry| {
        if (mem.eql(u8, entry, "*")) {
            matched = true;
            continue;
        }
        const rule = HostPort.parse(entry, url.port) catch {
            // A bare IPv6 address has no port. A port requires brackets.
            const address = IpAddress.parseIp6(entry, url.port) catch return error.InvalidNoProxy;
            if (ip) |target| matched = matched or target.eql(&address);
            continue;
        };
        if (IpAddress.parse(rule.host, rule.port)) |address| {
            if (entry[0] == '[' and address != .ip6) return error.InvalidNoProxy;
            if (ip) |target| matched = matched or target.eql(&address);
            continue;
        } else |_| {}
        if (entry[0] == '[') return error.InvalidNoProxy;
        const subdomains_only = rule.host[0] == '.';
        const suffix = if (subdomains_only) rule.host[1..] else rule.host;
        const parent = dnsName(suffix) catch return error.InvalidNoProxy;
        const child = name orelse continue;
        if (rule.port != url.port) continue;
        if (subdomains_only and parent.eql(child)) continue;
        if (parent.sameParentDomain(child)) matched = true;
    }
    return matched;
}

test "the destination scheme selects the HTTP proxy (RFC 9110 §9.3.6)" {
    const plain: Url = try .parse(testing.allocator, "http://localhost/");
    const secure: Url = try .parse(testing.allocator, "https://localhost/");
    var env: ProxyEnv = .default;
    try testing.expectEqual(null, env.http_proxy);
    try testing.expectEqual(null, env.https_proxy);
    try testing.expectEqual(null, env.no_proxy);
    try testing.expectEqual(null, try env.proxyFor(plain));
    try testing.expectEqual(null, try env.proxyFor(secure));

    env.http_proxy = " proxy.test:3128\t";
    try testing.expectEqual(null, try env.proxyFor(secure));
    const a = (try env.proxyFor(plain)).?;
    try testing.expectEqualStrings("proxy.test", a.host);
    try testing.expectEqual(3128, a.port);
    env.https_proxy = "http://[2001:db8::1]/";
    const b = (try env.proxyFor(secure)).?;
    try testing.expectEqualStrings("2001:db8::1", b.host);
    try testing.expectEqual(80, b.port);
    try testing.expectEqualStrings("", b.authorization);
    env.http_proxy = "";
    try testing.expectEqual(null, try env.proxyFor(plain));
}

test "NO_PROXY matches DNS labels, IP addresses and effective ports (RFC 9110 §4.3.1)" {
    const cases = [_]struct { []const u8, []const u8, bool }{
        .{ "*", "localhost", true },
        .{ "", "127.0.0.1", false },
        .{ " ,other,\tExample.test ,", "EXAMPLE.test.", true },
        .{ "example.test.", "sub.example.test", true },
        .{ "example.test", "notexample.test", false },
        .{ "example.test", "example.test.other", false },
        .{ ".example.test", "example.test", false },
        .{ ".example.test:443", "a.b.example.test", true },
        .{ "example.test:443", "example.test:8443", false },
        .{ "127.0.0.1", "a.127.0.0.1", false },
        .{ "0.1", "127.0.0.1", false },
        .{ "127.0.0.1:443", "127.0.0.1", true },
        .{ "127.0.0.1:80", "127.0.0.1", false },
        .{ "::1", "[::1]:8443", true },
        .{ "[2001:db8::1]", "[2001:0db8:0::1]", true },
        .{ "[::1]:8443", "[::1]:8443", true },
        .{ "[::1]:8443", "[::1]", false },
        .{ "::1", "[::2]", false },
    };
    for (cases) |case| {
        var buffer: [128]u8 = undefined;
        const text = try mem.print(&buffer, "https://{s}/", .{case[1]});
        const url: Url = try .parse(testing.allocator, text);
        var env: ProxyEnv = .default;
        env.https_proxy = "proxy";
        env.no_proxy = case[0];
        try testing.expectEqual(case[2], try env.proxyFor(url) == null);
    }
}

test "invalid proxy variables never select a different route" {
    const url: Url = try .parse(testing.allocator, "http://example.test/");
    for ([_][]const u8{
        " ",             "http://",     "https://proxy", "socks5://proxy", "user:pass@proxy:80",
        "proxy:0",       "proxy:65536", "proxy:",        "host/path",      "host?query",
        "host#fragment", "host\r\nX:1", "[host]",        "[::1",           "::1",
        "[::1]:bad",
    }) |value| {
        var env: ProxyEnv = .default;
        env.http_proxy = value;
        try testing.expectError(error.InvalidProxy, env.proxyFor(url));
    }
    for ([_][]const u8{
        "*example.test", "example.test:0", "[::1]:bad", "[host]", "..test", "*,10.0.0.0/8",
    }) |value| {
        var env: ProxyEnv = .default;
        env.http_proxy = "proxy";
        env.no_proxy = value;
        try testing.expectError(error.InvalidNoProxy, env.proxyFor(url));
    }
}

test "fuzz proxy and NO_PROXY values" {
    try testing.fuzz({}, struct {
        fn run(_: void, smith: *testing.Smith) !void {
            const url: Url = try .parse(testing.allocator, "http://a.example.test/");
            var buf: [258]u8 = undefined;
            const len = smith.slice(buf[2..]);
            const value = buf[2..][0..len];
            if (parseProxy(value)) |proxy| {
                try testing.expect(proxy.port != 0 and proxy.host.len != 0);
                try testing.expect(mem.find(u8, value, proxy.host) != null);
            } else |_| {}
            buf[0..2].* = "*,".*;
            const with_star = bypass(buf[0 .. len + 2], url);
            if (bypass(value, url)) |_| {
                try testing.expect(try with_star);
            } else |err| {
                try testing.expectError(err, with_star);
            }
        }
    }.run, .{ .corpus = &.{ "proxy:80", "http://[::1]", "a,.b,*,c", "[::1]:123,foo", "" } });
}
