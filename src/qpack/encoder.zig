//! QPACK field-section encoding (RFC 9204 §4.5).
//!
//! `Encoder.init()` is the static-only encoder: the 99-entry static table and
//! no dynamic table. Required Insert Count and Base are both zero, so the
//! section never blocks and needs no encoder stream. `Encoder.initDynamic()`
//! adds a caller-supplied table and an instruction buffer.
//!
//! The dynamic encoder never blocks a stream. It references an entry only
//! while the entry's absolute index is below the peer's Known Received Count,
//! and that count moves only when the peer's decoder stream sends an Insert
//! Count Increment. A referenced entry is therefore already at the peer, so
//! the Required Insert Count is covered and no section waits on the encoder
//! stream. Fields that are not yet acknowledged are encoded as literals; the
//! insert still goes out so a later section can use it.
//!
//! Entries the peer has not acknowledged are not evictable (RFC 9204 §2.1.1).
//! `setCapacity` and every insert check that rule before they touch the table;
//! when an insert cannot fit without evicting an unacknowledged entry, the
//! field is encoded literally and the table is left alone. An acknowledged
//! entry that the current section references is also protected.
//!
//! The Required Insert Count is one larger than the largest absolute index the
//! section references, and Base equals it, so every reference is pre-Base
//! (§4.5.1.2). The table holds at most `MaxEntries` entries, so every live
//! reference is inside the window the modulo count can reconstruct (§4.5.1.1).
//!
//! The `N` bit is per field. A field with `N` set must use a literal
//! representation (§4.5.4), so an exact static match is not used for it and it
//! is never inserted. `encode` leaves `N` clear; `encodeFlags` takes one flag
//! per field.

const std = @import("std");
const testing = std.testing;
const assert = std.debug.assert;
const mem = std.mem;

const Header = @import("../header.zig").Header;
const Headers = @import("../header.zig").Headers;
const prefix_int = @import("../prefix_int.zig");
const static_table = @import("static_table.zig");
const string = @import("string.zig");
const dynamic_table = @import("dynamic_table.zig");
const encoder_stream = @import("encoder_stream.zig");
const DynamicTable = dynamic_table.DynamicTable;
const TableStorage = @import("../TableStorage.zig");

pub const Error = error{
    /// The destination buffer is smaller than `encodedLen`.
    NoSpace,
    /// The encoder has no dynamic table.
    NoDynamicTable,
    /// The capacity is above the peer's limit or the storage.
    CapacityTooLarge,
    /// The change would evict an entry the peer has not acknowledged.
    EvictionBlocked,
    /// The peer acknowledged more inserts than the encoder sent.
    InvalidIncrement,
};

pub const Encoder = struct {
    /// The dynamic table, or null for the static-only encoder.
    table: ?DynamicTable,
    /// The peer's SETTINGS_QPACK_MAX_TABLE_CAPACITY, which fixes `MaxEntries`
    /// for the Required Insert Count. Zero until the peer says otherwise.
    max_table_capacity: u64,
    /// The total number of inserts the peer's decoder has acknowledged.
    known_received_count: u64,
    /// Encoder-stream instructions produced since the caller last drained them.
    pending: []u8,
    pending_len: usize,

    pub fn init() Encoder {
        return .{
            .table = null,
            .max_table_capacity = 0,
            .known_received_count = 0,
            .pending = &.{},
            .pending_len = 0,
        };
    }

    /// Create an encoder with a dynamic table. `pending` holds the encoder
    /// stream instructions the caller drains with `pendingInstructions`.
    /// `max_table_capacity` stays zero (the RFC default) until the peer's
    /// SETTINGS arrive; call `setMaxTableCapacity` first (§3.2.3).
    pub fn initDynamic(storage: TableStorage, pending: []u8) Encoder {
        return .{
            .table = DynamicTable.init(storage),
            .max_table_capacity = 0,
            .known_received_count = 0,
            .pending = pending,
            .pending_len = 0,
        };
    }

    /// Set the maximum table capacity the peer advertised. This only fixes the
    /// arithmetic; `setCapacity` decides what the table actually uses.
    pub fn setMaxTableCapacity(self: *Encoder, capacity: u64) void {
        self.max_table_capacity = capacity;
    }

    /// Apply one Insert Count Increment from the peer's decoder stream
    /// (RFC 9204 §4.4.3). A zero increment, or one past the inserts sent, is a
    /// QPACK_DECODER_STREAM_ERROR.
    pub fn acknowledge(self: *Encoder, increment: u62) Error!void {
        const table = if (self.table) |*t| t else return error.InvalidIncrement;
        if (increment == 0) return error.InvalidIncrement;
        const next = self.known_received_count + increment;
        if (next > table.insert_count) return error.InvalidIncrement;
        self.known_received_count = next;
    }

    /// The encoder-stream instructions produced since the last drain.
    pub fn pendingInstructions(self: *const Encoder) []const u8 {
        return self.pending[0..self.pending_len];
    }

    /// Drop the instructions `pendingInstructions` returned, after queueing
    /// them on the encoder stream.
    pub fn clearPending(self: *Encoder) void {
        self.pending_len = 0;
    }

    /// Set the table capacity and queue a Set Dynamic Table Capacity
    /// instruction. Reducing the capacity never evicts an entry whose insertion
    /// the peer has not acknowledged; a reduction that would is
    /// `error.EvictionBlocked` and changes nothing.
    pub fn setCapacity(self: *Encoder, capacity: usize) Error!void {
        const table = if (self.table) |*t| t else return error.NoDynamicTable;
        if (capacity == table.capacity) return;
        if (capacity > table.max_capacity) return error.CapacityTooLarge;
        if (@as(u64, capacity) > self.max_table_capacity) return error.CapacityTooLarge;

        // The entries at or above the Known Received Count are not evictable.
        var protected_size: usize = 0;
        var absolute = table.dropped();
        while (absolute < table.insert_count) : (absolute += 1) {
            if (absolute < self.known_received_count) continue;
            const entry = table.get(absolute) orelse continue;
            protected_size += entry.name.len + entry.value.len + dynamic_table.entry_overhead;
        }
        if (capacity < protected_size) return error.EvictionBlocked;

        // Check the instruction buffer first; a failure leaves the table as it
        // was.
        const instruction: encoder_stream.Instruction = .{
            .set_capacity = @intCast(capacity),
        };
        const len = encoder_stream.encodedLen(instruction);
        if (self.pending_len + len > self.pending.len) return error.NoSpace;

        table.setCapacity(capacity) catch return error.CapacityTooLarge;
        const written = encoder_stream.write(
            self.pending[self.pending_len..],
            instruction,
        ) catch unreachable;
        self.pending_len += written.len;
    }

    pub fn encodedLen(self: *const Encoder, headers: Headers) usize {
        return self.encodedLenFlags(headers, &.{});
    }

    pub fn encodedLenFlags(
        self: *const Encoder,
        headers: Headers,
        never_indexed: []const bool,
    ) usize {
        return self.plan(headers, never_indexed).len;
    }

    pub fn encode(self: *Encoder, buf: []u8, headers: Headers) Error![]u8 {
        return self.encodeFlags(buf, headers, &.{});
    }

    /// Encode one field section. A short buffer is `error.NoSpace` and writes
    /// nothing. `never_indexed` may be shorter than the field list; a missing
    /// entry means false.
    pub fn encodeFlags(
        self: *Encoder,
        buf: []u8,
        headers: Headers,
        never_indexed: []const bool,
    ) Error![]u8 {
        const section = self.plan(headers, never_indexed);
        if (buf.len < section.len) return error.NoSpace;

        const table = self.tablePtr();
        const floor = if (table) |t| t.dropped() else 0;
        const prefix = try writePrefix(
            buf,
            section.required_insert_count,
            self.maxEntries(),
        );
        var pos = prefix.len;
        for (headers.items, 0..) |header, index| {
            const never = neverAt(never_indexed, index);
            const representation = self.choose(header, never, table, floor);
            const written = try encodeHeader(
                buf[pos..],
                header,
                representation,
                section.required_insert_count,
                never,
            );
            pos += written.len;
            if (self.shouldInsert(header, never, representation)) {
                self.insert(header, section.min_reference);
            }
        }
        return buf[0..pos];
    }

    fn tablePtr(self: *const Encoder) ?*const DynamicTable {
        if (self.table) |*table| return table;
        return null;
    }

    const Plan = struct {
        required_insert_count: u64,
        /// The smallest absolute index the section references, or null for a
        /// section with no dynamic references.
        min_reference: ?u64,
        len: usize,
    };

    fn plan(self: *const Encoder, headers: Headers, never_indexed: []const bool) Plan {
        const table = self.tablePtr();
        const floor = if (table) |t| t.dropped() else 0;

        var max_reference: ?u64 = null;
        var min_reference: ?u64 = null;
        for (headers.items, 0..) |header, index| {
            switch (self.choose(header, neverAt(never_indexed, index), table, floor)) {
                .indexed_dynamic, .literal_dynamic => |absolute| {
                    max_reference = if (max_reference) |current|
                        @max(current, absolute)
                    else
                        absolute;
                    min_reference = if (min_reference) |current|
                        @min(current, absolute)
                    else
                        absolute;
                },
                else => {},
            }
        }

        const required_insert_count: u64 = if (max_reference) |absolute| absolute + 1 else 0;
        var len = prefixLen(required_insert_count, self.maxEntries());
        for (headers.items, 0..) |header, index| {
            const representation = self.choose(header, neverAt(never_indexed, index), table, floor);
            len += headerLen(representation, header, required_insert_count);
        }
        return .{
            .required_insert_count = required_insert_count,
            .min_reference = min_reference,
            .len = len,
        };
    }

    fn choose(
        self: *const Encoder,
        header: Header,
        never_indexed: bool,
        table: ?*const DynamicTable,
        floor: u64,
    ) Representation {
        if (!never_indexed) {
            if (static_table.find(header.name, header.value)) |index| {
                return .{ .indexed_static = @intCast(index) };
            }
            if (table) |t| {
                if (self.findReference(t, header.name, header.value, floor)) |absolute| {
                    return .{ .indexed_dynamic = absolute };
                }
            }
        }
        if (static_table.findName(header.name)) |index| {
            return .{ .literal_static = @intCast(index) };
        }
        if (!never_indexed) {
            if (table) |t| {
                if (self.findReference(t, header.name, null, floor)) |absolute| {
                    return .{ .literal_dynamic = absolute };
                }
            }
        }
        return .literal_name;
    }

    /// The newest acknowledged entry at or above `floor` whose name and, when
    /// `value` is not null, value match. Entries the peer has not acknowledged
    /// are never returned, and inserts made while the section is written are
    /// above the Known Received Count, so the plan cannot see them.
    fn findReference(
        self: *const Encoder,
        table: *const DynamicTable,
        name: []const u8,
        value: ?[]const u8,
        floor: u64,
    ) ?u64 {
        var absolute = @min(self.known_received_count, table.insert_count);
        while (absolute > floor) {
            absolute -= 1;
            const entry = table.get(absolute) orelse continue;
            if (!mem.eql(u8, entry.name, name)) continue;
            if (value) |want| {
                if (!mem.eql(u8, entry.value, want)) continue;
            }
            return absolute;
        }
        return null;
    }

    fn shouldInsert(
        self: *const Encoder,
        header: Header,
        never_indexed: bool,
        representation: Representation,
    ) bool {
        if (never_indexed) return false;
        switch (representation) {
            .indexed_static, .indexed_dynamic => return false,
            else => {},
        }
        const table = self.tablePtr() orelse return false;
        if (table.capacity == 0 or self.max_table_capacity == 0) return false;
        // An exact entry that is still live will become referenceable when the
        // peer acknowledges it; a duplicate would only consume the table.
        return table.find(header) == null;
    }

    /// Insert the field and queue the instruction. This is best effort: when
    /// the table has no room that respects the eviction rules, or the
    /// instruction buffer is full, the field keeps its literal representation
    /// and the table is unchanged.
    fn insert(self: *Encoder, header: Header, min_reference: ?u64) void {
        const table = if (self.table) |*t| t else return;
        if (table.capacity == 0 or self.max_table_capacity == 0) return;
        if (!self.canInsert(table, header, min_reference)) return;

        const instruction = insertInstruction(header);
        const len = encoder_stream.encodedLen(instruction);
        if (self.pending_len + len > self.pending.len) return;

        // A dynamic name reference is deliberately not used here: the name may
        // live in the entry this insert evicts, and `DynamicTable.insert`
        // rejects a name that points into the table.
        switch (instruction) {
            .insert_name_ref => |ref| {
                const entry = static_table.get(ref.index) orelse return;
                table.insert(entry.name, ref.value) catch return;
            },
            .insert_literal => |literal| {
                table.insert(literal.name, literal.value) catch return;
            },
            else => unreachable,
        }
        const written = encoder_stream.write(
            self.pending[self.pending_len..],
            instruction,
        ) catch unreachable;
        self.pending_len += written.len;
    }

    fn canInsert(
        self: *const Encoder,
        table: *const DynamicTable,
        header: Header,
        min_reference: ?u64,
    ) bool {
        const entry_size = header.name.len + header.value.len + dynamic_table.entry_overhead;
        if (entry_size > table.capacity) return false;

        var size = table.size;
        var position: usize = 0;
        while (size + entry_size > table.capacity) {
            if (position >= table.count) return false;
            const absolute = table.dropped() + position;
            // An unacknowledged entry is not evictable (RFC 9204 §2.1.1), and
            // an entry this section references must survive the section.
            if (absolute >= self.known_received_count) return false;
            if (min_reference) |floor| {
                if (absolute >= floor) return false;
            }
            const entry = table.get(absolute) orelse return false;
            size -= entry.name.len + entry.value.len + dynamic_table.entry_overhead;
            position += 1;
        }
        return true;
    }

    fn maxEntries(self: *const Encoder) u64 {
        return self.max_table_capacity / @as(u64, dynamic_table.entry_overhead);
    }
};

const Representation = union(enum) {
    indexed_static: u62,
    /// An exact dynamic entry, by absolute index.
    indexed_dynamic: u64,
    literal_static: u62,
    /// A literal whose name comes from a dynamic entry.
    literal_dynamic: u64,
    literal_name,
};

fn insertInstruction(header: Header) encoder_stream.Instruction {
    if (static_table.findName(header.name)) |index| {
        return .{ .insert_name_ref = .{
            .is_static = true,
            .index = @intCast(index),
            .value = header.value,
        } };
    }
    return .{ .insert_literal = .{ .name = header.name, .value = header.value } };
}

fn neverAt(never_indexed: []const bool, index: usize) bool {
    return index < never_indexed.len and never_indexed[index];
}

fn relative(required_insert_count: u64, absolute: u64) u62 {
    assert(required_insert_count > absolute);
    return @intCast(required_insert_count - 1 - absolute);
}

fn headerLen(representation: Representation, header: Header, ric: u64) usize {
    return switch (representation) {
        .indexed_static => |index| prefix_int.encodedLenWide(index, 6),
        .indexed_dynamic => |absolute| prefix_int.encodedLenWide(relative(ric, absolute), 6),
        .literal_static => |index| prefix_int.encodedLenWide(index, 4) +
            string.encodedLen(header.value, 8),
        .literal_dynamic => |absolute| prefix_int.encodedLenWide(relative(ric, absolute), 4) +
            string.encodedLen(header.value, 8),
        .literal_name => string.encodedLen(header.name, 4) +
            string.encodedLen(header.value, 8),
    };
}

fn encodeHeader(
    buf: []u8,
    header: Header,
    representation: Representation,
    ric: u64,
    never_indexed: bool,
) Error![]u8 {
    switch (representation) {
        .indexed_static => |index| {
            const written = try prefix_int.encodeWide(buf, index, 6);
            written[0] |= 0xc0;
            return written;
        },
        .indexed_dynamic => |absolute| {
            const written = try prefix_int.encodeWide(buf, relative(ric, absolute), 6);
            written[0] |= 0x80;
            return written;
        },
        .literal_static => |index| {
            const index_bytes = try prefix_int.encodeWide(buf, index, 4);
            index_bytes[0] |= 0x40 | 0x10;
            if (never_indexed) index_bytes[0] |= 0x20;
            const value = try string.write(buf[index_bytes.len..], header.value, 8);
            return buf[0 .. index_bytes.len + value.len];
        },
        .literal_dynamic => |absolute| {
            const index_bytes = try prefix_int.encodeWide(buf, relative(ric, absolute), 4);
            index_bytes[0] |= 0x40;
            if (never_indexed) index_bytes[0] |= 0x20;
            const value = try string.write(buf[index_bytes.len..], header.value, 8);
            return buf[0 .. index_bytes.len + value.len];
        },
        .literal_name => {
            const name = try string.write(buf, header.name, 4);
            name[0] |= 0x20;
            if (never_indexed) name[0] |= 0x10;
            const value = try string.write(buf[name.len..], header.value, 8);
            return buf[0 .. name.len + value.len];
        },
    }
}

fn prefixLen(ric: u64, max_entries: u64) usize {
    if (ric == 0) return 2;
    return prefix_int.encodedLenWide(encodedInsertCount(ric, max_entries), 8) + 1;
}

fn writePrefix(buf: []u8, ric: u64, max_entries: u64) Error![]u8 {
    if (ric == 0) {
        buf[0] = 0;
        buf[1] = 0;
        return buf[0..2];
    }
    const ric_bytes = try prefix_int.encodeWide(buf, encodedInsertCount(ric, max_entries), 8);
    // Base equals the Required Insert Count, so Sign and Delta Base are zero.
    const base_bytes = try prefix_int.encodeWide(buf[ric_bytes.len..], 0, 7);
    return buf[0 .. ric_bytes.len + base_bytes.len];
}

fn encodedInsertCount(ric: u64, max_entries: u64) u62 {
    const full_range = 2 * max_entries;
    assert(full_range != 0);
    return @intCast((ric % full_range) + 1);
}

const decoder_mod = @import("decoder.zig");
const Cursor = @import("../Cursor.zig");

fn roundTrip(headers: Headers) !void {
    var encoder = Encoder.init();
    var buf: [1024]u8 = undefined;
    const block = try encoder.encode(&buf, headers);
    try testing.expectEqual(encoder.encodedLen(headers), block.len);

    var memory: TableStorage.Buffer(256) = undefined;
    var decoder = decoder_mod.Decoder.init(try TableStorage.initBuffer(&memory, 256));
    var out: [32]Header = undefined;
    var bytes: [1024]u8 = undefined;
    const fields = (try decoder.decode(block, &out, &bytes)).fields.headers;

    try testing.expectEqual(headers.items.len, fields.items.len);
    for (headers.items, fields.items) |want, got| {
        try testing.expectEqualStrings(want.name, got.name);
        try testing.expectEqualStrings(want.value, got.value);
    }
}

fn applyPending(encoder: *Encoder, decoder: *decoder_mod.Decoder) !void {
    var cursor = Cursor.init(encoder.pendingInstructions());
    var out: [512]u8 = undefined;
    var scratch: [512]u8 = undefined;
    while (!cursor.atEnd()) {
        const instruction = try encoder_stream.parse(&cursor, &out);
        try encoder_stream.apply(instruction, &decoder.table, &scratch);
    }
    encoder.clearPending();
}

test "RFC 9204 §4.5.2, an exact static pair is an indexed field line" {
    var encoder = Encoder.init();
    var buf: [8]u8 = undefined;
    const block = try encoder.encode(&buf, .{ .items = &.{
        .{ .name = ":method", .value = "GET" },
    } });

    try testing.expectEqualSlices(u8, &.{ 0x00, 0x00, 0xd1 }, block);
    try roundTrip(.{ .items = &.{.{ .name = ":method", .value = "GET" }} });
}

test "a static name and a literal value use a name reference" {
    var encoder = Encoder.init();
    var buf: [64]u8 = undefined;
    const block = try encoder.encode(&buf, .{ .items = &.{
        .{ .name = ":path", .value = "/index.html" },
    } });

    try testing.expectEqual(@as(u8, 0x51), block[2]);
    try roundTrip(.{ .items = &.{.{ .name = ":path", .value = "/index.html" }} });
}

test "a name outside the static table is a literal name" {
    var encoder = Encoder.init();
    var buf: [64]u8 = undefined;
    const block = try encoder.encode(&buf, .{ .items = &.{
        .{ .name = "x-custom", .value = "value" },
    } });

    try testing.expectEqual(@as(u8, 0x20), block[2] & 0xe0); // the 001 tag
    try roundTrip(.{ .items = &.{.{ .name = "x-custom", .value = "value" }} });
}

test "the N bit forces a literal and reaches the decoder" {
    var encoder = Encoder.init();
    var buf: [64]u8 = undefined;

    // An exact static pair cannot use the indexed form when N is set.
    const block = try encoder.encodeFlags(&buf, .{ .items = &.{
        .{ .name = ":method", .value = "GET" },
    } }, &.{true});
    try testing.expectEqual(@as(u8, 0x7f), block[2]); // 01 N=1 T=1, index 17 continues

    var memory: TableStorage.Buffer(256) = undefined;
    var decoder = decoder_mod.Decoder.init(try TableStorage.initBuffer(&memory, 256));
    var out: [4]Header = undefined;
    var bytes: [64]u8 = undefined;
    var flags: [4]bool = undefined;
    const fields = (try decoder.decodeFlags(block, &out, &bytes, &flags)).fields.headers;

    try testing.expectEqual(@as(usize, 1), fields.items.len);
    try testing.expectEqualStrings(":method", fields.items[0].name);
    try testing.expectEqualStrings("GET", fields.items[0].value);
    try testing.expect(flags[0]);
}

test "an empty field section is the two-byte prefix" {
    var encoder = Encoder.init();
    var buf: [2]u8 = undefined;
    const block = try encoder.encode(&buf, .{ .items = &.{} });
    try testing.expectEqualSlices(u8, &.{ 0x00, 0x00 }, block);
    try roundTrip(.{ .items = &.{} });
}

test "a mixed request round-trips" {
    try roundTrip(.{ .items = &.{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "example.com" },
        .{ .name = ":path", .value = "/api/v1/things?q=1" },
        .{ .name = "content-type", .value = "application/json" },
        .{ .name = "content-length", .value = "42" },
        .{ .name = "accept", .value = "*/*" },
        .{ .name = "user-agent", .value = "baskingspot-http/0.8" },
        .{ .name = "x-request-id", .value = "01234567-89ab-cdef-0123-456789abcdef" },
    } });
}

test "a long static index uses the four-bit prefix continuation" {
    var encoder = Encoder.init();
    var buf: [64]u8 = undefined;
    const block = try encoder.encode(&buf, .{ .items = &.{
        .{ .name = "authorization", .value = "Bearer secret" },
    } });

    try testing.expectEqual(@as(u8, 0x5f), block[2]);
    try roundTrip(.{ .items = &.{.{ .name = "authorization", .value = "Bearer secret" }} });
}

test "a short buffer is NoSpace and writes nothing" {
    var encoder = Encoder.init();
    var buf: [4]u8 = undefined;
    buf = .{ 0xaa, 0xaa, 0xaa, 0xaa };
    try testing.expectError(error.NoSpace, encoder.encode(&buf, .{ .items = &.{
        .{ .name = "x-custom", .value = "value" },
    } }));
    try testing.expectEqualSlices(u8, &.{ 0xaa, 0xaa, 0xaa, 0xaa }, &buf);
}

test "the static-only path is byte-identical to the recorded block" {
    // Recorded from the static-only encoder before the dynamic table existed.
    const recorded = [_]u8{
        0x00, 0x00, 0xd1, 0x51, 0x88, 0x60, 0xd5, 0x48, 0x5f,
        0x2b, 0xce, 0x9a, 0x68, 0x2e, 0xf2, 0xb1, 0x2d, 0x42,
        0x4f, 0x4f, 0x84, 0xee, 0x3a, 0x2d, 0x2f,
    };
    const headers: Headers = .{ .items = &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":path", .value = "/index.html" },
        .{ .name = "x-custom", .value = "value" },
    } };

    var encoder = Encoder.init();
    var buf: [128]u8 = undefined;
    const block = try encoder.encode(&buf, headers);
    try testing.expectEqualSlices(u8, &recorded, block);
    try testing.expectEqual(recorded.len, encoder.encodedLen(headers));
}

test "an acknowledged entry is referenced and decodes back" {
    var memory: TableStorage.Buffer(220) = undefined;
    var pending: [256]u8 = undefined;
    var encoder = Encoder.initDynamic(
        try TableStorage.initBuffer(&memory, 220),
        &pending,
    );
    encoder.setMaxTableCapacity(220);
    try encoder.setCapacity(220);

    var decoder_memory: TableStorage.Buffer(220) = undefined;
    var decoder = decoder_mod.Decoder.init(
        try TableStorage.initBuffer(&decoder_memory, 220),
    );

    const headers: Headers = .{ .items = &.{
        .{ .name = "x-custom", .value = "value" },
    } };
    var block_buf: [256]u8 = undefined;
    var out: [8]Header = undefined;
    var bytes: [256]u8 = undefined;

    // The first section inserts the entry. The peer has not acknowledged it,
    // so the section is literal and its Required Insert Count is zero.
    const first = try encoder.encode(&block_buf, headers);
    try testing.expectEqual(@as(u8, 0), first[0]);
    try testing.expect(encoder.pendingInstructions().len != 0);
    try applyPending(&encoder, &decoder);

    const first_fields = (try decoder.decode(first, &out, &bytes)).fields.headers;
    try testing.expectEqual(@as(usize, 1), first_fields.items.len);
    try testing.expectEqualStrings("x-custom", first_fields.items[0].name);
    try testing.expectEqualStrings("value", first_fields.items[0].value);

    // The peer acknowledges the insert. The next section may reference it and
    // decodes with no encoder-stream instruction in between.
    try encoder.acknowledge(1);
    const second = try encoder.encode(&block_buf, headers);
    try testing.expectEqualSlices(u8, &.{ 0x02, 0x00, 0x80 }, second);
    try testing.expectEqual(@as(usize, 0), encoder.pendingInstructions().len);

    const second_fields = (try decoder.decode(second, &out, &bytes)).fields.headers;
    try testing.expectEqual(@as(usize, 1), second_fields.items.len);
    try testing.expectEqualStrings("x-custom", second_fields.items[0].name);
    try testing.expectEqualStrings("value", second_fields.items[0].value);
}

test "the Required Insert Count wraps and the decoder reconstructs it" {
    var memory: TableStorage.Buffer(220) = undefined;
    var pending: [256]u8 = undefined;
    var encoder = Encoder.initDynamic(
        try TableStorage.initBuffer(&memory, 220),
        &pending,
    );
    encoder.setMaxTableCapacity(220);
    try encoder.setCapacity(220);

    var decoder_memory: TableStorage.Buffer(220) = undefined;
    var decoder = decoder_mod.Decoder.init(
        try TableStorage.initBuffer(&decoder_memory, 220),
    );

    // MaxEntries is 6, so the count wraps at 12. Insert 13 entries, taking the
    // peer's increment after each one so the table can evict the oldest.
    const values = [_][]const u8{
        "0", "1", "2", "3",  "4",  "5",  "6",
        "7", "8", "9", "10", "11", "12",
    };
    var block_buf: [256]u8 = undefined;
    for (values) |value| {
        const headers: Headers = .{ .items = &.{.{ .name = "x-wrap", .value = value }} };
        _ = try encoder.encode(&block_buf, headers);
        try applyPending(&encoder, &decoder);
        try encoder.acknowledge(1);
    }
    try testing.expectEqual(@as(u64, 13), encoder.table.?.insert_count);

    const last: Headers = .{ .items = &.{
        .{ .name = "x-wrap", .value = "12" },
    } };
    const block = try encoder.encode(&block_buf, last);
    // 13 mod (2 * 6) + 1 = 2.
    try testing.expectEqual(@as(u8, 0x02), block[0]);
    try testing.expectEqual(@as(u8, 0x00), block[1]);

    var out: [8]Header = undefined;
    var bytes: [256]u8 = undefined;
    const fields = (try decoder.decode(block, &out, &bytes)).fields.headers;
    try testing.expectEqual(@as(usize, 1), fields.items.len);
    try testing.expectEqualStrings("x-wrap", fields.items[0].name);
    try testing.expectEqualStrings("12", fields.items[0].value);
}

test "an entry above the acknowledged count is not referenced" {
    var memory: TableStorage.Buffer(220) = undefined;
    var pending: [256]u8 = undefined;
    var encoder = Encoder.initDynamic(
        try TableStorage.initBuffer(&memory, 220),
        &pending,
    );
    encoder.setMaxTableCapacity(220);
    try encoder.setCapacity(220);
    encoder.clearPending();

    const headers: Headers = .{ .items = &.{
        .{ .name = "x-custom", .value = "value" },
    } };
    var block_buf: [256]u8 = undefined;
    const first = try encoder.encode(&block_buf, headers);
    try testing.expectEqual(@as(u8, 0), first[0]);
    encoder.clearPending();

    const second = try encoder.encode(&block_buf, headers);
    try testing.expectEqual(@as(u8, 0), second[0]); // Required Insert Count 0
    try testing.expectEqual(@as(u8, 0x20), second[2] & 0xe0); // literal name
    try testing.expectEqual(@as(usize, 0), encoder.pendingInstructions().len);
}

test "eviction stops at the acknowledged count" {
    // 34 bytes per one-byte name and value; 68 holds two entries.
    var memory: TableStorage.Buffer(68) = undefined;
    var pending: [256]u8 = undefined;
    var encoder = Encoder.initDynamic(
        try TableStorage.initBuffer(&memory, 68),
        &pending,
    );
    encoder.setMaxTableCapacity(68);
    try encoder.setCapacity(68);
    encoder.clearPending();

    const headers: Headers = .{ .items = &.{
        .{ .name = "n", .value = "a" },
        .{ .name = "n", .value = "b" },
    } };
    var block_buf: [256]u8 = undefined;
    _ = try encoder.encode(&block_buf, headers);
    try testing.expectEqual(@as(u64, 2), encoder.table.?.insert_count);
    try testing.expectEqual(@as(usize, 2), encoder.table.?.count);
    encoder.clearPending();

    // Nothing is acknowledged, so a third insert cannot evict either entry.
    const third: Headers = .{ .items = &.{.{ .name = "n", .value = "c" }} };
    _ = try encoder.encode(&block_buf, third);
    try testing.expectEqual(@as(u64, 2), encoder.table.?.insert_count);
    try testing.expectEqual(@as(usize, 2), encoder.table.?.count);
    try testing.expectEqual(@as(usize, 0), encoder.pendingInstructions().len);

    // Acknowledge both; eviction may drop acknowledged entries only.
    try encoder.acknowledge(2);
    _ = try encoder.encode(&block_buf, third);
    try testing.expectEqual(@as(u64, 3), encoder.table.?.insert_count);
    try testing.expectEqual(@as(u64, 1), encoder.table.?.dropped());
    encoder.clearPending();

    // A field with a new name does not reference the live entries, so its
    // insert may evict the acknowledged absolute 1.
    const fourth: Headers = .{ .items = &.{.{ .name = "m", .value = "d" }} };
    _ = try encoder.encode(&block_buf, fourth);
    try testing.expectEqual(@as(u64, 4), encoder.table.?.insert_count);
    try testing.expectEqual(@as(u64, 2), encoder.table.?.dropped());

    // Absolute 2 is at the acknowledged count, so the next insert stops.
    const fifth: Headers = .{ .items = &.{.{ .name = "o", .value = "e" }} };
    _ = try encoder.encode(&block_buf, fifth);
    try testing.expectEqual(@as(u64, 4), encoder.table.?.insert_count);
    try testing.expectEqual(@as(u64, 2), encoder.table.?.dropped());
}

test "a capacity reduction stops at the acknowledged count" {
    var memory: TableStorage.Buffer(68) = undefined;
    var pending: [256]u8 = undefined;
    var encoder = Encoder.initDynamic(
        try TableStorage.initBuffer(&memory, 68),
        &pending,
    );
    encoder.setMaxTableCapacity(68);
    try encoder.setCapacity(68);
    encoder.clearPending();

    const headers: Headers = .{ .items = &.{
        .{ .name = "n", .value = "a" },
        .{ .name = "n", .value = "b" },
    } };
    var block_buf: [256]u8 = undefined;
    _ = try encoder.encode(&block_buf, headers);
    encoder.clearPending();

    // Both entries are unacknowledged, so a reduction to one entry is blocked.
    try testing.expectError(error.EvictionBlocked, encoder.setCapacity(34));
    try testing.expectEqual(@as(usize, 68), encoder.table.?.capacity);

    // Absolute 0 is acknowledged and may be evicted; absolute 1 may not.
    try encoder.acknowledge(1);
    try encoder.setCapacity(34);
    try testing.expectEqual(@as(usize, 34), encoder.table.?.capacity);
    try testing.expectEqual(@as(u64, 1), encoder.table.?.dropped());
}

test "fuzz field values through the encoder and decoder" {
    try testing.fuzz({}, struct {
        fn run(_: void, smith: *testing.Smith) anyerror!void {
            var value_buf: [128]u8 = undefined;
            const value = value_buf[0..smith.slice(&value_buf)];
            const headers: Headers = .{ .items = &.{
                .{ .name = "x-fuzz", .value = value },
            } };

            var encoder = Encoder.init();
            var block_buf: [1024]u8 = undefined;
            const block = try encoder.encode(&block_buf, headers);

            var memory: TableStorage.Buffer(256) = undefined;
            var decoder = decoder_mod.Decoder.init(try TableStorage.initBuffer(&memory, 256));
            var out: [4]Header = undefined;
            var bytes: [1024]u8 = undefined;
            const fields = (try decoder.decode(block, &out, &bytes)).fields.headers;
            try testing.expectEqual(@as(usize, 1), fields.items.len);
            try testing.expectEqualStrings(value, fields.items[0].value);
        }
    }.run, .{ .corpus = &.{ "", "a", "application/json", "\xff\x00" } });
}
