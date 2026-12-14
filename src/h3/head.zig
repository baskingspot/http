//! HTTP/3 request-head validation (RFC 9114 §4.2–4.4).
//!
//! The shared field syntax, the response head, the trailer section, and the
//! outbound response check live in `field_section`. This module owns the
//! request rules that differ from HTTP/2:
//!
//! - A request whose scheme has a mandatory authority (`http` and `https`)
//!   carries `:authority`, `Host`, or both, and both must match (§4.3.1).
//!   `Host` is an ordinary field and stays in `headers`; `RequestHead.authority`
//!   is the pseudo-header alone, so a caller that wants the effective authority
//!   falls back to `headers.get("host")`.
//! - CONNECT omits `:scheme` and `:path` and requires `:authority` (§4.4).
//!   Extended CONNECT adds `:protocol` and the three fields (RFC 9220).
//!
//! The input is the decoded field list from QPACK, pseudo-headers included and
//! in wire order. Every slice is borrowed.

const std = @import("std");
const mem = std.mem;
const testing = std.testing;

const field_section = @import("../field_section.zig");
const Header = @import("../header.zig").Header;
const Headers = @import("../header.zig").Headers;
const Method = @import("../method.zig").Method;

pub const Error = field_section.Error || error{
    /// An http or https request has neither `:authority` nor `Host`.
    MissingAuthority,
    /// `:authority` and `Host` are both present and differ.
    MismatchedAuthority,
    /// More than one `Host` field.
    DuplicateHost,
};

pub const RequestHead = field_section.RequestHead;
pub const ResponseHead = field_section.ResponseHead;
pub const response = field_section.response;
pub const trailers = field_section.trailers;
pub const validateResponse = field_section.validateResponse;

const Pseudo = field_section.Pseudo;

pub fn request(fields: Headers) Error!RequestHead {
    var method: ?[]const u8 = null;
    var scheme: ?[]const u8 = null;
    var authority: ?[]const u8 = null;
    var path: ?[]const u8 = null;
    var protocol: ?[]const u8 = null;
    var host: ?[]const u8 = null;
    var seen_regular = false;
    var regular_start: usize = fields.items.len;

    for (fields.items, 0..) |field, index| {
        try field_section.validateValue(field.value);
        if (field.name.len != 0 and field.name[0] == ':') {
            if (seen_regular) return error.PseudoAfterField;
            switch (try Pseudo.fromString(field.name)) {
                .@":method" => {
                    if (method != null) return error.DuplicatePseudo;
                    if (!field_section.validToken(field.value)) return error.InvalidMethod;
                    method = field.value;
                },
                .@":scheme" => {
                    if (scheme != null) return error.DuplicatePseudo;
                    if (!field_section.validScheme(field.value)) return error.InvalidScheme;
                    scheme = field.value;
                },
                .@":authority" => {
                    if (authority != null) return error.DuplicatePseudo;
                    if (field.value.len == 0) return error.InvalidAuthority;
                    authority = field.value;
                },
                .@":path" => {
                    if (path != null) return error.DuplicatePseudo;
                    if (field.value.len == 0) return error.InvalidPath;
                    path = field.value;
                },
                .@":protocol" => {
                    if (protocol != null) return error.DuplicatePseudo;
                    if (!field_section.validToken(field.value)) return error.InvalidProtocol;
                    protocol = field.value;
                },
                .@":status" => return error.UnknownPseudo,
            }
        } else {
            try field_section.validateFieldName(field.name);
            try field_section.validateRegularField(field);
            if (mem.eql(u8, field.name, "host")) {
                if (host != null) return error.DuplicateHost;
                host = field.value;
            }
            if (!seen_regular) {
                seen_regular = true;
                regular_start = index;
            }
        }
    }

    const method_token = method orelse return error.MissingPseudo;
    const request_method: Method = .parse(method_token);

    if (request_method == .CONNECT) {
        if (protocol != null) {
            // RFC 9220: extended CONNECT carries scheme, path, and authority.
            if (scheme == null or path == null) return error.MissingPseudo;
            if (authority == null) return error.MissingPseudo;
            if (!field_section.validPath(path.?, request_method)) return error.InvalidPath;
        } else {
            // RFC 9114 §4.4: CONNECT omits scheme and path.
            if (scheme != null) return error.InvalidScheme;
            if (path != null) return error.InvalidPath;
            if (authority == null) return error.MissingPseudo;
        }
    } else {
        if (protocol != null) return error.InvalidProtocol;
        if (scheme == null or path == null) return error.MissingPseudo;
        if (!field_section.validPath(path.?, request_method)) return error.InvalidPath;
    }

    if (authority != null and host != null) {
        if (!mem.eql(u8, authority.?, host.?)) return error.MismatchedAuthority;
    }

    if (scheme) |s| {
        if (field_section.isHttpScheme(s)) {
            const effective = authority orelse host orelse return error.MissingAuthority;
            if (effective.len == 0) return error.InvalidAuthority;
            if (mem.findScalar(u8, effective, '@') != null) return error.InvalidAuthority;
        }
    }

    return .{
        .method = request_method,
        .scheme = scheme,
        .authority = authority,
        .path = path,
        .protocol = protocol,
        .headers = .{ .items = fields.items[regular_start..] },
    };
}

test "a request with :authority validates" {
    const head = try request(.{ .items = &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "example.com" },
        .{ .name = ":path", .value = "/index.html" },
        .{ .name = "user-agent", .value = "test/1.0" },
    } });
    try testing.expectEqual(Method.GET, head.method);
    try testing.expectEqualStrings("https", head.scheme.?);
    try testing.expectEqualStrings("example.com", head.authority.?);
    try testing.expectEqualStrings("/index.html", head.path.?);
    try testing.expectEqual(@as(usize, 1), head.headers.items.len);
}

test "Host substitutes for :authority, and both must match" {
    const via_host = try request(.{ .items = &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = "host", .value = "example.com" },
    } });
    try testing.expect(via_host.authority == null);
    try testing.expectEqualStrings("example.com", via_host.headers.get("host").?);

    _ = try request(.{ .items = &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "example.com" },
        .{ .name = ":path", .value = "/" },
        .{ .name = "host", .value = "example.com" },
    } });

    try testing.expectError(error.MismatchedAuthority, request(.{ .items = &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "example.com" },
        .{ .name = ":path", .value = "/" },
        .{ .name = "host", .value = "other.example" },
    } }));
}

test "http and https require an authority; other schemes do not" {
    try testing.expectError(error.MissingAuthority, request(.{ .items = &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
    } }));

    const ftp = try request(.{ .items = &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "ftp" },
        .{ .name = ":path", .value = "/" },
    } });
    try testing.expect(ftp.authority == null);
}

test "an empty or repeated Host is invalid" {
    try testing.expectError(error.InvalidAuthority, request(.{ .items = &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = "host", .value = "" },
    } }));

    try testing.expectError(error.DuplicateHost, request(.{ .items = &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = "host", .value = "a.example" },
        .{ .name = "host", .value = "b.example" },
    } }));
}

test "CONNECT omits scheme and path" {
    const head = try request(.{ .items = &.{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":authority", .value = "example.com:443" },
    } });
    try testing.expectEqual(Method.CONNECT, head.method);
    try testing.expect(head.scheme == null);
    try testing.expect(head.path == null);

    try testing.expectError(error.InvalidScheme, request(.{ .items = &.{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "example.com:443" },
    } }));
    try testing.expectError(error.MissingPseudo, request(.{ .items = &.{
        .{ .name = ":method", .value = "CONNECT" },
    } }));
}

test "extended CONNECT carries :protocol, scheme, path, and authority" {
    const head = try request(.{ .items = &.{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":protocol", .value = "websocket" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/chat" },
        .{ .name = ":authority", .value = "example.com" },
    } });
    try testing.expectEqualStrings("websocket", head.protocol.?);

    try testing.expectError(error.InvalidProtocol, request(.{ .items = &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":protocol", .value = "websocket" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":authority", .value = "example.com" },
    } }));
}

test "pseudo-header order, duplication, and direction" {
    try testing.expectError(error.PseudoAfterField, request(.{ .items = &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = "x-first", .value = "v" },
        .{ .name = ":authority", .value = "example.com" },
    } }));

    try testing.expectError(error.DuplicatePseudo, request(.{ .items = &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":authority", .value = "example.com" },
    } }));

    try testing.expectError(error.UnknownPseudo, request(.{ .items = &.{
        .{ .name = ":status", .value = "200" },
    } }));

    try testing.expectError(error.InvalidFieldName, request(.{ .items = &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = "X-Upper", .value = "v" },
    } }));
}

test "connection-specific fields and TE stay forbidden" {
    const base = [_]Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":authority", .value = "example.com" },
    };

    try testing.expectError(error.ForbiddenField, request(.{ .items = &(base ++ [_]Header{
        .{ .name = "connection", .value = "close" },
    }) }));
    try testing.expectError(error.ForbiddenField, request(.{ .items = &(base ++ [_]Header{
        .{ .name = "te", .value = "gzip" },
    }) }));
    _ = try request(.{ .items = &(base ++ [_]Header{
        .{ .name = "te", .value = "trailers" },
    }) });
}

test "options may use the asterisk path form" {
    const head = try request(.{ .items = &.{
        .{ .name = ":method", .value = "OPTIONS" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "*" },
        .{ .name = ":authority", .value = "example.com" },
    } });
    try testing.expectEqualStrings("*", head.path.?);

    try testing.expectError(error.InvalidPath, request(.{ .items = &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "*" },
        .{ .name = ":authority", .value = "example.com" },
    } }));
}

test "the response and trailer rules are the shared ones" {
    const head = try response(.{ .items = &.{
        .{ .name = ":status", .value = "204" },
        .{ .name = "x-check", .value = "done" },
    } });
    try testing.expectEqual(@as(u16, 204), head.status.code());

    try testing.expectError(error.UnknownPseudo, trailers(.{ .items = &.{
        .{ .name = ":status", .value = "200" },
    } }));
}

// The fuzz target below reads a field list out of raw bytes: a length byte,
// the name, a length byte, the value, repeated. The corpus seeds use the same
// encoding, so `seedBytes` turns the RFC vectors from the tests above into
// inputs a mutation can wander away from. A length that runs past the storage
// or the input ends the list, so a truncated list is a prefix, not a failure.
const fuzz_input_len = 256;
const fuzz_max_fields = 16;
const fuzz_max_name = 24;
const fuzz_max_value = 32;

/// A corpus entry for a target that reads its input with `Smith.slice`: the
/// length as four little-endian bytes, then the encoded field list.
fn seedBytes(comptime fields: []const Header) []const u8 {
    const body_len = comptime blk: {
        if (fields.len > fuzz_max_fields) {
            @compileError("seed has more fields than the target stores");
        }
        var len: usize = 0;
        for (fields) |field| {
            if (field.name.len > fuzz_max_name) @compileError("seed field name is too long");
            if (field.value.len > fuzz_max_value) @compileError("seed field value is too long");
            len += 1 + field.name.len + 1 + field.value.len;
        }
        if (len > fuzz_input_len) @compileError("seed field list is longer than the target reads");
        break :blk len;
    };
    const body = comptime blk: {
        var bytes: [body_len]u8 = undefined;
        var at: usize = 0;
        for (fields) |field| {
            bytes[at] = @intCast(field.name.len);
            at += 1;
            @memcpy(bytes[at..][0..field.name.len], field.name);
            at += field.name.len;
            bytes[at] = @intCast(field.value.len);
            at += 1;
            @memcpy(bytes[at..][0..field.value.len], field.value);
            at += field.value.len;
        }
        break :blk bytes;
    };
    return comptime blk: {
        var prefixed: [4 + body_len]u8 = undefined;
        mem.writeInt(u32, prefixed[0..4], @intCast(body_len), .little);
        @memcpy(prefixed[4..], &body);
        const entry = prefixed;
        break :blk &entry;
    };
}

const FieldList = struct {
    items: []Header,
    /// The last byte of the input that became a field. A truncated tail is
    /// not consumed, so this never runs past the input.
    consumed: usize,
};

/// Split an encoded fuzz input into field lines, borrowing the caller's
/// storage. A list that runs out of storage, that names a length past the
/// input, or that stops mid-field ends where the last complete field ends.
fn splitFields(
    input: []const u8,
    name_bytes: []u8,
    value_bytes: []u8,
    items: []Header,
) FieldList {
    var at: usize = 0;
    var count: usize = 0;
    var consumed: usize = 0;
    while (count < items.len and at < input.len) {
        const name_len: usize = input[at];
        at += 1;
        if (name_len > fuzz_max_name or input.len - at < name_len) break;
        const name_start = count * fuzz_max_name;
        @memcpy(name_bytes[name_start..][0..name_len], input[at..][0..name_len]);
        at += name_len;

        if (at == input.len) break;
        const value_len: usize = input[at];
        at += 1;
        if (value_len > fuzz_max_value or input.len - at < value_len) break;
        const value_start = count * fuzz_max_value;
        @memcpy(value_bytes[value_start..][0..value_len], input[at..][0..value_len]);
        at += value_len;

        items[count] = .{
            .name = name_bytes[name_start..][0..name_len],
            .value = value_bytes[value_start..][0..value_len],
        };
        count += 1;
        consumed = at;
    }
    return .{ .items = items[0..count], .consumed = consumed };
}

/// The structural facts a parse must agree with, read from the field list
/// alone. Nothing here validates a value; it records where the pseudo-headers
/// end, which ones appeared, and whether the order or a duplicate broke them.
const Model = struct {
    /// The index of the first regular field, or the field count when every
    /// field is a pseudo-header. `RequestHead.headers` starts here.
    split: usize,
    method: ?[]const u8 = null,
    scheme: ?[]const u8 = null,
    authority: ?[]const u8 = null,
    path: ?[]const u8 = null,
    protocol: ?[]const u8 = null,
    host: ?[]const u8 = null,
    second_host: bool = false,
    duplicate_pseudo: bool = false,
    pseudo_after_field: bool = false,
    unknown_pseudo: bool = false,
    /// A request has no `:status`. The production parser rejects it as an
    /// unknown pseudo-header for this direction, so a successful parse must
    /// never see one.
    request_status: bool = false,

    fn of(fields: []const Header) Model {
        var seen: [6]?[]const u8 = @splat(null);
        var model: Model = .{ .split = fields.len };
        for (fields, 0..) |field, index| {
            if (field.name.len != 0 and field.name[0] == ':') {
                if (model.split != fields.len) model.pseudo_after_field = true;
                const pseudo = Pseudo.fromString(field.name) catch {
                    model.unknown_pseudo = true;
                    continue;
                };
                if (pseudo == Pseudo.@":status") model.request_status = true;
                const slot = &seen[@backingInt(pseudo)];
                if (slot.* != null) model.duplicate_pseudo = true;
                slot.* = field.value;
                continue;
            }
            if (model.split == fields.len) model.split = index;
            if (mem.eql(u8, field.name, "host")) {
                if (model.host == null) {
                    model.host = field.value;
                } else {
                    model.second_host = true;
                }
            }
        }
        model.method = seen[@backingInt(Pseudo.@":method")];
        model.scheme = seen[@backingInt(Pseudo.@":scheme")];
        model.authority = seen[@backingInt(Pseudo.@":authority")];
        model.path = seen[@backingInt(Pseudo.@":path")];
        model.protocol = seen[@backingInt(Pseudo.@":protocol")];
        return model;
    }
};

test "fuzz request heads against a bounded model" {
    try testing.fuzz({}, struct {
        fn run(_: void, smith: *testing.Smith) anyerror!void {
            var buf: [fuzz_input_len]u8 = undefined;
            const input = buf[0..smith.slice(&buf)];

            var name_bytes: [fuzz_max_fields * fuzz_max_name]u8 = undefined;
            var value_bytes: [fuzz_max_fields * fuzz_max_value]u8 = undefined;
            var items: [fuzz_max_fields]Header = undefined;
            const list = splitFields(input, &name_bytes, &value_bytes, &items);
            const fields = list.items;
            const want: Model = .of(fields);

            // The split consumed at most the input it was given, and every
            // field the parse sees is one of those consumed bytes.
            try testing.expect(list.consumed <= input.len);
            try testing.expect(fields.len <= fuzz_max_fields);

            const head = request(.{ .items = fields }) catch |err| {
                // A rejection is a pure answer about this list: the same bytes
                // fail the same way, and a valid request still parses after.
                try testing.expectError(err, request(.{ .items = fields }));
                const valid = [_]Header{
                    .{ .name = ":method", .value = "GET" },
                    .{ .name = ":scheme", .value = "https" },
                    .{ .name = ":authority", .value = "example.com" },
                    .{ .name = ":path", .value = "/" },
                };
                const again = try request(.{ .items = &valid });
                try testing.expectEqual(Method.GET, again.method);
                return;
            };

            // A successful parse accepted the whole list: no ordering
            // violation, no duplicate pseudo-header, no unknown one, and no
            // second Host.
            try testing.expect(!want.pseudo_after_field);
            try testing.expect(!want.duplicate_pseudo);
            try testing.expect(!want.unknown_pseudo);
            try testing.expect(!want.request_status);
            try testing.expect(!want.second_host);
            try testing.expect(want.method != null);

            // Every field is either a pseudo-header or in `headers`, in wire
            // order, and `headers` never carries a pseudo-header.
            try testing.expectEqual(fields.len, want.split + head.headers.items.len);
            for (head.headers.items, fields[want.split..]) |got, item| {
                try testing.expectEqualStrings(item.name, got.name);
                try testing.expectEqualStrings(item.value, got.value);
                try testing.expect(got.name.len != 0);
                try testing.expect(got.name[0] != ':');
                try testing.expect(within(&name_bytes, got.name));
                try testing.expect(within(&value_bytes, got.value));
            }

            // The method keeps the wire token, and each slice field is the one
            // the input carried, borrowed from the split, never invented.
            try testing.expectEqualStrings(want.method.?, head.method.token());
            inline for (.{
                .{ want.scheme, head.scheme },
                .{ want.authority, head.authority },
                .{ want.path, head.path },
                .{ want.protocol, head.protocol },
            }) |pair| {
                try testing.expect((pair[0] == null) == (pair[1] == null));
                if (pair[1]) |value| try testing.expect(within(&value_bytes, value));
                if (pair[0]) |value| try testing.expectEqualStrings(value, pair[1].?);
            }

            // The request shape the version depends on: CONNECT carries an
            // authority and omits scheme and path unless `:protocol` makes it
            // extended, every other method carries all three, and an http or
            // https scheme settles on a non-empty authority with no userinfo.
            if (mem.eql(u8, want.method.?, "CONNECT")) {
                try testing.expect(head.authority != null);
                if (head.protocol != null) {
                    try testing.expect(head.scheme != null and head.path != null);
                } else {
                    try testing.expect(head.scheme == null and head.path == null);
                }
            } else {
                try testing.expect(head.protocol == null);
                try testing.expect(head.scheme != null and head.path != null);
            }
            if (head.path) |path| {
                try testing.expect(path[0] == '/' or
                    (head.method == .OPTIONS and mem.eql(u8, path, "*")));
            }
            if (want.authority != null and want.host != null) {
                try testing.expectEqualStrings(want.authority.?, want.host.?);
            }
            if (head.scheme) |scheme| {
                if (field_section.isHttpScheme(scheme)) {
                    try testing.expect(head.authority != null or want.host != null);
                    const effective = head.authority orelse want.host.?;
                    try testing.expect(effective.len != 0);
                    try testing.expect(mem.findScalar(u8, effective, '@') == null);
                }
            }
        }
    }.run, .{
        .corpus = &.{
            // The request the tests above accept, and the Host forms.
            seedBytes(&.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":authority", .value = "example.com" },
                .{ .name = ":path", .value = "/index.html" },
                .{ .name = "user-agent", .value = "test/1.0" },
            }),
            // An otherwise valid request carrying `:status`. A request has no
            // `:status`, so the parser must reject it; a parser that accepts it
            // must fail the success assertions rather than pass quietly.
            seedBytes(&.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":authority", .value = "example.com" },
                .{ .name = ":status", .value = "200" },
                .{ .name = ":path", .value = "/" },
            }),
            seedBytes(&.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":path", .value = "/" },
                .{ .name = "host", .value = "example.com" },
            }),
            seedBytes(&.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":authority", .value = "example.com" },
                .{ .name = ":path", .value = "/" },
                .{ .name = "host", .value = "example.com" },
            }),
            seedBytes(&.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":authority", .value = "example.com" },
                .{ .name = ":path", .value = "/" },
                .{ .name = "host", .value = "other.example" },
            }),
            // Neither :authority nor Host, an empty Host, and a repeated one.
            seedBytes(&.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":path", .value = "/" },
            }),
            seedBytes(&.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":path", .value = "/" },
                .{ .name = "host", .value = "" },
            }),
            seedBytes(&.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":path", .value = "/" },
                .{ .name = "host", .value = "a.example" },
                .{ .name = "host", .value = "b.example" },
            }),
            // A scheme without a mandatory authority, and userinfo in one.
            seedBytes(&.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":scheme", .value = "ftp" },
                .{ .name = ":path", .value = "/" },
            }),
            seedBytes(&.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":path", .value = "/" },
                .{ .name = ":authority", .value = "user@example.com" },
            }),
            // CONNECT, plain and extended, and the rules around them.
            seedBytes(&.{
                .{ .name = ":method", .value = "CONNECT" },
                .{ .name = ":authority", .value = "example.com:443" },
            }),
            seedBytes(&.{
                .{ .name = ":method", .value = "CONNECT" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":authority", .value = "example.com:443" },
            }),
            seedBytes(&.{
                .{ .name = ":method", .value = "CONNECT" },
                .{ .name = ":protocol", .value = "websocket" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":path", .value = "/chat" },
                .{ .name = ":authority", .value = "example.com" },
            }),
            seedBytes(&.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":protocol", .value = "websocket" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":path", .value = "/" },
                .{ .name = ":authority", .value = "example.com" },
            }),
            // Order, duplication, direction, and an unknown pseudo-header.
            seedBytes(&.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":path", .value = "/" },
                .{ .name = "x-first", .value = "v" },
                .{ .name = ":authority", .value = "example.com" },
            }),
            seedBytes(&.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":method", .value = "POST" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":path", .value = "/" },
                .{ .name = ":authority", .value = "example.com" },
            }),
            seedBytes(&.{.{ .name = ":status", .value = "200" }}),
            // An uppercase name, an empty one, and the forbidden fields.
            seedBytes(&.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":path", .value = "/" },
                .{ .name = "X-Upper", .value = "v" },
            }),
            seedBytes(&.{.{ .name = "", .value = "v" }}),
            seedBytes(&.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":path", .value = "/" },
                .{ .name = ":authority", .value = "example.com" },
                .{ .name = "connection", .value = "close" },
            }),
            seedBytes(&.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":path", .value = "/" },
                .{ .name = ":authority", .value = "example.com" },
                .{ .name = "te", .value = "gzip" },
            }),
            seedBytes(&.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":path", .value = "/" },
                .{ .name = ":authority", .value = "example.com" },
                .{ .name = "te", .value = "trailers" },
            }),
            // NUL and control bytes in a value, and edge whitespace.
            seedBytes(&.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":path", .value = "/" },
                .{ .name = ":authority", .value = "example.com" },
                .{ .name = "x-check", .value = "a\x00b" },
            }),
            seedBytes(&.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":path", .value = "/" },
                .{ .name = ":authority", .value = "example.com" },
                .{ .name = "x-check", .value = "\x01" },
            }),
            seedBytes(&.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":path", .value = "/" },
                .{ .name = ":authority", .value = "example.com" },
                .{ .name = "x-check", .value = " v" },
            }),
            // The asterisk path form, allowed and not.
            seedBytes(&.{
                .{ .name = ":method", .value = "OPTIONS" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":path", .value = "*" },
                .{ .name = ":authority", .value = "example.com" },
            }),
            seedBytes(&.{
                .{ .name = ":method", .value = "GET" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":path", .value = "*" },
                .{ .name = ":authority", .value = "example.com" },
            }),
        },
    });
}

fn within(outer: []const u8, inner: []const u8) bool {
    const base = @intFromPtr(outer.ptr);
    const start = @intFromPtr(inner.ptr);
    return start >= base and start + inner.len <= base + outer.len;
}
