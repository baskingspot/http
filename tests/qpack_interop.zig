//! QPACK interop: field sections from quic-go and ls-qpack, decoded by this
//! package, and this package's static-only blocks that both of them read back
//! when the fixture is generated.
//!
//! This is a second test artifact because `testingx.fixtures` reads the archive
//! at compile time and testingx is a lazy, dev-only dependency. The `http`
//! module never imports it; the fixture and this file stay out of the package
//! tarball too, because `build.zig.zon` lists only `src`.
//!
//! The archive's comment carries the provenance, including why quic-go's half
//! has no dynamic-table cases: that package has no dynamic table and no encoder
//! stream. It is an interop fixture, not the specification: RFC 9204 Appendix B
//! is the conformance set.

const std = @import("std");
const testing = std.testing;
const mem = std.mem;

const http = @import("http");
const testingx = @import("testingx");

const fixtures = testingx.fixtures(@embedFile("qpack-interop.txtar"));

// The sections between a `connection-N.max_capacity` marker and the next one
// share a decoder and its dynamic table, in archive order.
test "the fixture's sections decode and re-encode, connection by connection" {
    var memory: http.qpack.TableStorage.Buffer(4096) = undefined;
    var decoder: ?http.qpack.Decoder = null;

    var got: [32]http.Header = undefined;
    var got_count: usize = 0;
    var field_bytes: [16 * 1024]u8 = undefined;
    var encoded: [16 * 1024]u8 = undefined;
    var scratch: [1024]u8 = undefined;
    var scratch_out: [1024]u8 = undefined;
    var expected_bytes: [16 * 1024]u8 = undefined;

    // The case the preceding `.wire` section named; `.fields` and `.ours`
    // must belong to the same one.
    var case: ?[]const u8 = null;

    for (fixtures.files) |section| {
        if (mem.startsWith(u8, section.name, "connection-")) {
            const capacity = try std.fmt.parseInt(usize, mem.trim(u8, section.text, " \r\n"), 10);
            decoder = http.qpack.Decoder.init(
                try http.qpack.TableStorage.initBuffer(&memory, capacity),
            );
            case = null;
            continue;
        }

        const d = if (decoder) |*d| d else return error.SectionBeforeConnection;

        if (mem.endsWith(u8, section.name, ".encoder_stream")) {
            // The decoder's table is the peer's; the instructions come in
            // order and every one must apply (RFC 9204 §4.3).
            const bytes = try decodeHex(&scratch_out, section.text);
            var cursor: http.Cursor = .init(bytes);
            while (!cursor.atEnd()) {
                const instruction = try http.qpack.encoder_stream.parse(&cursor, &scratch);
                try http.qpack.encoder_stream.apply(instruction, &d.table, &scratch);
            }
        } else if (mem.endsWith(u8, section.name, ".wire")) {
            case = section.name[0 .. section.name.len - ".wire".len];

            const bytes = try decodeHex(&scratch_out, section.text);
            const result = try d.decode(bytes, &got, &field_bytes);
            const fields = switch (result) {
                .fields => |fields| fields,
                .blocked => return error.UnexpectedlyBlocked,
            };
            got_count = fields.headers.items.len;
        } else if (mem.endsWith(u8, section.name, ".fields")) {
            try sameCase(case, section.name, ".fields");
            try expectFields(got[0..got_count], section.text);
        } else if (mem.endsWith(u8, section.name, ".ours")) {
            try sameCase(case, section.name, ".ours");

            var encoder = http.qpack.Encoder.init();
            const encoded_block = try encoder.encode(
                &encoded,
                .{ .items = got[0..got_count] },
            );
            const expected = try decodeHex(&expected_bytes, section.text);
            try testing.expectEqualSlices(u8, expected, encoded_block);
        } else if (mem.endsWith(u8, section.name, ".source")) {
            try testing.expect(section.text.len > 1);
        } else {
            return error.UnknownSection;
        }
    }
}

/// Check this section belongs to the case the last `.wire` named.
fn sameCase(case: ?[]const u8, name: []const u8, suffix: []const u8) !void {
    const current = case orelse return error.SectionOutOfOrder;
    if (!mem.eql(u8, current, name[0 .. name.len - suffix.len])) return error.CaseMismatch;
}

/// One `name: value` line per field, in order. The first `": "` separates,
/// because a field name cannot contain a colon while a value can. HTTP field
/// values cannot contain CR, LF, or NUL, so a line stays the whole value.
fn expectFields(got: []const http.Header, text: []const u8) !void {
    var expected: [64]http.Header = undefined;
    var count: usize = 0;
    var lines = mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        if (count == expected.len) return error.FixtureTooLong;
        const separator = mem.find(u8, line, ": ") orelse return error.FixtureSyntax;
        expected[count] = .{
            .name = line[0..separator],
            .value = line[separator + 2 ..],
        };
        count += 1;
    }

    try testing.expectEqual(count, got.len);
    for (expected[0..count], got) |want, have| {
        try testing.expectEqualStrings(want.name, have.name);
        try testing.expectEqualStrings(want.value, have.value);
    }
}

/// Hex with the newlines the fixture uses to wrap long sections.
fn decodeHex(out: []u8, text: []const u8) ![]u8 {
    var clean: [16 * 1024]u8 = undefined;
    var len: usize = 0;
    for (text) |c| {
        if (std.ascii.isWhitespace(c)) continue;
        if (len == clean.len) return error.HexTooLong;
        clean[len] = c;
        len += 1;
    }
    return std.fmt.hexToBytes(out, clean[0..len]);
}
