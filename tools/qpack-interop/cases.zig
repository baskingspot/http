//! Encode the QPACK interop fixture's cases with this package's static-only
//! encoder.
//!
//! The generator in tools/qpack-interop writes one `NAME.fields` section per
//! case, in connection order, and reads back one `NAME.ours` section with the
//! hex block. Both foreign decoders then check those bytes, so the fixture
//! proves the encoder interoperates rather than only that it round-trips
//! through our own decoder.
//!
//! Run it through `zig build qpack-fixture-cases -- <in> <out>`. It is a
//! maintenance tool, not a build step.

const std = @import("std");
const mem = std.mem;

const http = @import("http");

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 3) {
        std.debug.print("usage: qpack-fixture-cases <cases> <out>\n", .{});
        return error.InvalidArguments;
    }

    const text = try std.Io.Dir.cwd().readFileAlloc(io, args[1], arena, .limited(1 << 20));
    var out: std.ArrayList(u8) = .empty;

    var name: ?[]const u8 = null;
    var headers: [64]http.Header = undefined;
    var count: usize = 0;

    var pos: usize = 0;
    while (pos < text.len) {
        const end = mem.indexOfScalarPos(u8, text, pos, '\n') orelse text.len;
        const line = text[pos..end];
        pos = if (end < text.len) end + 1 else text.len;

        if (markerName(line)) |section| {
            try flush(&out, arena, name, headers[0..count]);
            name = if (mem.endsWith(u8, section, ".fields"))
                section[0 .. section.len - ".fields".len]
            else
                null;
            count = 0;
            continue;
        }

        if (name == null or line.len == 0) continue;
        if (count == headers.len) return error.TooManyFields;
        const separator = mem.find(u8, line, ": ") orelse return error.Syntax;
        headers[count] = .{
            .name = line[0..separator],
            .value = line[separator + 2 ..],
        };
        count += 1;
    }
    try flush(&out, arena, name, headers[0..count]);

    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = args[2], .data = out.items });
}

/// The section name on a `-- name --` line.
fn markerName(line: []const u8) ?[]const u8 {
    if (!mem.startsWith(u8, line, "-- ") or !mem.endsWith(u8, line, " --")) return null;
    return line[3 .. line.len - 3];
}

fn flush(
    out: *std.ArrayList(u8),
    allocator: mem.Allocator,
    name: ?[]const u8,
    headers: []const http.Header,
) !void {
    const case = name orelse return;

    var buffer: [8192]u8 = undefined;
    var encoder = http.qpack.Encoder.init();
    const block = try encoder.encode(&buffer, .{ .items = headers });

    try out.print(allocator, "-- {s}.ours --\n", .{case});
    var at: usize = 0;
    while (at < block.len) : (at += 16) {
        for (block[at..@min(at + 16, block.len)]) |byte| {
            try out.print(allocator, "{x:0>2}", .{byte});
        }
        try out.append(allocator, '\n');
    }
}
