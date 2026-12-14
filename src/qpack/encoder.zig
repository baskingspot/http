//! QPACK field-section encoding (RFC 9204 §4.5).
//!
//! `Encoder.init()` is the static-only encoder: the 99-entry static table and
//! nothing else. Every section it writes declares a Required Insert Count of
//! zero, so nothing blocks and nothing needs an encoder stream.
//! `Encoder.initDynamic()` adds a caller-supplied table and an instruction
//! buffer.
//!
//! `encodeSection` names the request stream and may use the whole dynamic
//! table. `encode` and `encodeFlags` take no stream id, so they never
//! reference it: a section the encoder cannot remember is a section whose
//! entries it cannot keep from being evicted.
//!
//! A dynamic reference is one of three kinds (§2.1.2). An entry the peer has
//! acknowledged is free to use. An entry above the Known Received Count makes
//! the section arrive blocked, which the encoder may do only while the peer's
//! SETTINGS_QPACK_BLOCKED_STREAMS has room for one more. A field the table
//! does not hold is inserted on the encoder stream and then referenced with a
//! post-base index (§3.2.6): the section carries one octet instead of the name
//! and the value, and blocks until the peer reads the insert.
//!
//! Every section with a dynamic reference is outstanding until the peer's
//! decoder stream acknowledges it (§4.4.1) or cancels the stream (§4.4.2).
//! Until then its entries are not evictable, so eviction stops at whichever is
//! older: the Known Received Count, or the oldest entry an unacknowledged
//! section still references (§2.1.1). An insert that would cross that line is
//! skipped and the field keeps its literal representation.
//!
//! Base is the Insert Count when the section started, so an entry that was
//! there already is referenced relative to Base and one the section inserted is
//! referenced post-Base. Required Insert Count is one past the newest
//! reference, and the two prefix integers encode as §4.5.1.1 and §4.5.1.2 say.
//!
//! The `N` bit is per field. A field with `N` set must use a literal
//! representation (§4.5.4), so an exact static match is not used for it and it
//! is never inserted. `encode` leaves `N` clear; `encodeFlags` takes one flag
//! per field.

const std = @import("std");
const assert = std.debug.assert;
const mem = std.mem;
const testing = std.testing;

const Cursor = @import("../Cursor.zig");
const Header = @import("../header.zig").Header;
const Headers = @import("../header.zig").Headers;
const prefix_int = @import("../prefix_int.zig");
const TableStorage = @import("../TableStorage.zig");
const decoder_mod = @import("decoder.zig");
const dynamic_table = @import("dynamic_table.zig");
const DynamicTable = dynamic_table.DynamicTable;
const encoder_stream = @import("encoder_stream.zig");
const static_table = @import("static_table.zig");
const string = @import("string.zig");

pub const Error = error{
    /// The destination buffer is smaller than the section needs.
    NoSpace,
    /// The encoder has no dynamic table.
    NoDynamicTable,
    /// The capacity is above the peer's limit or the storage.
    CapacityTooLarge,
    /// The change would evict an entry that is not evictable.
    EvictionBlocked,
    /// The peer acknowledged more inserts than the encoder sent, or sent an
    /// increment of zero.
    InvalidIncrement,
    /// A Section Acknowledgment named a stream with no outstanding section
    /// (RFC 9204 §4.4.1).
    UnknownSection,
};

/// The field sections the encoder remembers at once. A section with a dynamic
/// reference is outstanding until the peer acknowledges it, and off the record
/// its entries could be evicted while the peer still needs them. Past this
/// many, a section uses no dynamic references: larger, but nothing untracked.
pub const max_sections = 64;

/// The fields one section may insert. The encoder remembers them to keep the
/// plan and the write in step; past this many, the remaining fields stay
/// literals.
const max_section_inserts = 8;

/// One field section the peer has not acknowledged yet.
const Section = struct {
    stream_id: u62,
    /// The Required Insert Count the section declared.
    required_insert_count: u64,
    /// The oldest absolute index the section references.
    min_reference: u64,
    /// The section referenced an entry the peer had not acknowledged when it
    /// was written, so it could arrive blocked (§2.1.2).
    blocked: bool,
};

pub const Encoder = struct {
    /// The dynamic table, or null for the static-only encoder.
    table: ?DynamicTable,
    /// The peer's SETTINGS_QPACK_MAX_TABLE_CAPACITY. It fixes `MaxEntries`,
    /// the window the Required Insert Count wraps in (§4.5.1.1). Zero until
    /// the peer says otherwise, and zero keeps every section static.
    max_table_capacity: u64,
    /// The peer's SETTINGS_QPACK_BLOCKED_STREAMS: how many streams may have a
    /// section outstanding that could arrive blocked (§2.1.2).
    blocked_streams: u64,
    /// The total number of inserts the peer's decoder has acknowledged.
    known_received_count: u64,
    /// Encoder-stream instructions produced since the caller last drained them,
    /// and how much of `pending` they fill.
    pending: []u8,
    pending_len: usize,
    /// The sections the peer has not acknowledged, oldest first. An
    /// acknowledgment names the oldest section on its stream.
    sections: [max_sections]Section,
    section_count: usize,

    pub fn init() Encoder {
        return .{
            .table = null,
            .max_table_capacity = 0,
            .blocked_streams = 0,
            .known_received_count = 0,
            .pending = &.{},
            .pending_len = 0,
            .sections = undefined,
            .section_count = 0,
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
            .blocked_streams = 0,
            .known_received_count = 0,
            .pending = pending,
            .pending_len = 0,
            .sections = undefined,
            .section_count = 0,
        };
    }

    /// Set the maximum table capacity the peer advertised. This only fixes the
    /// arithmetic; `setCapacity` decides what the table actually uses.
    pub fn setMaxTableCapacity(self: *Encoder, capacity: u64) void {
        self.max_table_capacity = capacity;
    }

    /// Set the peer's SETTINGS_QPACK_BLOCKED_STREAMS (§5). Zero, the setting's
    /// default, means no section may reference an entry the peer has not
    /// acknowledged.
    pub fn setBlockedStreams(self: *Encoder, limit: u64) void {
        self.blocked_streams = limit;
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

    /// Release the oldest field section outstanding on `stream_id`: the peer
    /// decoded it (RFC 9204 §4.4.1). The acknowledgment also says the peer has
    /// every insert the section needed, so the Known Received Count rises to
    /// the section's Required Insert Count if that is higher (§2.1.4). A
    /// stream with no outstanding section is a QPACK_DECODER_STREAM_ERROR,
    /// because the peer acknowledged a section this encoder never sent.
    pub fn acknowledgeSection(self: *Encoder, stream_id: u62) Error!void {
        const index = self.oldestSection(stream_id) orelse return error.UnknownSection;
        const section = self.sections[index];
        self.known_received_count = @max(
            self.known_received_count,
            section.required_insert_count,
        );
        self.releaseSection(index);
    }

    /// Release every field section outstanding on `stream_id`: the peer reset
    /// the stream or stopped reading it (§4.4.2). A decoder sends a
    /// Stream Cancellation for any stream it abandons, so a stream with nothing
    /// outstanding is not an error.
    pub fn cancelSection(self: *Encoder, stream_id: u62) void {
        var index: usize = 0;
        while (index < self.section_count) {
            if (self.sections[index].stream_id == stream_id) {
                self.releaseSection(index);
                continue;
            }
            index += 1;
        }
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

    /// The field sections the peer has not acknowledged.
    pub fn outstandingSectionCount(self: *const Encoder) usize {
        return self.section_count;
    }

    /// The streams with at least one outstanding section that could arrive
    /// blocked. This is what SETTINGS_QPACK_BLOCKED_STREAMS limits.
    pub fn blockedStreamCount(self: *const Encoder) usize {
        var total: usize = 0;
        for (self.sections[0..self.section_count], 0..) |section, index| {
            if (!section.blocked) continue;
            if (!self.isFirstBlocked(index)) continue;
            total += 1;
        }
        return total;
    }

    /// Set the table capacity and queue a Set Dynamic Table Capacity
    /// instruction. Reducing the capacity never evicts an entry the peer has
    /// not acknowledged, or one an unacknowledged section still references; a
    /// reduction that would is `error.EvictionBlocked` and changes nothing.
    pub fn setCapacity(self: *Encoder, capacity: usize) Error!void {
        const table = if (self.table) |*t| t else return error.NoDynamicTable;
        if (capacity == table.capacity) return;
        if (capacity > table.max_capacity) return error.CapacityTooLarge;
        if (@as(u64, capacity) > self.max_table_capacity) return error.CapacityTooLarge;

        var protected_size: usize = 0;
        const floor = self.evictionFloor(null);
        var absolute = table.dropped();
        while (absolute < table.insert_count) : (absolute += 1) {
            if (absolute < floor) continue;
            const entry = table.get(absolute) orelse continue;
            protected_size += entrySize(entry);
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

    /// The bytes `encode` writes for this section.
    pub fn encodedLen(self: *const Encoder, headers: Headers) usize {
        return self.encodedLenFlags(headers, &.{});
    }

    /// The bytes `encodeFlags` writes for this section.
    pub fn encodedLenFlags(
        self: *const Encoder,
        headers: Headers,
        never_indexed: []const bool,
    ) usize {
        return self.planSection(headers, never_indexed, .none).len;
    }

    /// Encode one field section with no dynamic reference, whatever the table
    /// holds. `encodeSection` is the dynamic path.
    pub fn encode(self: *Encoder, buf: []u8, headers: Headers) Error![]u8 {
        return self.encodeFlags(buf, headers, &.{});
    }

    /// Encode one field section with no dynamic reference. A short buffer is
    /// `error.NoSpace` and writes nothing. `never_indexed` may be shorter than
    /// the field list; a missing entry means false.
    pub fn encodeFlags(
        self: *Encoder,
        buf: []u8,
        headers: Headers,
        never_indexed: []const bool,
    ) Error![]u8 {
        const plan = self.planSection(headers, never_indexed, .none);
        if (buf.len < plan.len) return error.NoSpace;
        return self.writeSection(buf, headers, never_indexed, .none, plan);
    }

    /// Encode one field section for `stream_id`, using the dynamic table as
    /// far as the peer's settings allow. The section is remembered until the
    /// peer's decoder stream acknowledges it, so call `acknowledgeSection` or
    /// `cancelSection` when it does.
    ///
    /// A short buffer is `error.NoSpace` and writes nothing. The section may
    /// reference entries the peer has not acknowledged, in which case it
    /// arrives blocked; `blockedStreamCount` counts the streams at risk.
    /// `max_sections` sections may be outstanding at once: past that, a
    /// section uses no dynamic reference rather than an unreleasable one.
    pub fn encodeSection(
        self: *Encoder,
        stream_id: u62,
        buf: []u8,
        headers: Headers,
    ) Error![]u8 {
        var mode = self.sectionMode(stream_id);
        var plan = self.planSection(headers, &.{}, mode);

        // A reference needs a record to release it. When the table is full,
        // the section goes out with none.
        if (plan.required_insert_count != 0 and self.section_count == self.sections.len) {
            mode = .none;
            plan = self.planSection(headers, &.{}, mode);
        }
        if (buf.len < plan.len) return error.NoSpace;

        const block = try self.writeSection(buf, headers, &.{}, mode, plan);
        self.record(stream_id, plan);
        return block;
    }

    /// How much of the table this section may use.
    const Mode = enum {
        /// No dynamic reference at all.
        none,
        /// Only entries the peer has acknowledged, so the section cannot block.
        acknowledged,
        /// Any live entry, and fields the table does not hold are inserted and
        /// referenced post-Base. The section can arrive blocked.
        blocking,
    };

    fn sectionMode(self: *const Encoder, stream_id: u62) Mode {
        const table = self.*.table orelse return .none;
        if (table.capacity == 0 or self.max_table_capacity == 0) return .none;
        return if (self.mayBlock(stream_id)) .blocking else .acknowledged;
    }

    /// Whether one more stream may reference an entry the peer has not
    /// acknowledged. A stream that already has a blocked section does not add
    /// to the count, so it may always add another.
    fn mayBlock(self: *const Encoder, stream_id: u62) bool {
        if (self.blocked_streams == 0) return false;

        var total: u64 = 0;
        for (self.sections[0..self.section_count], 0..) |section, index| {
            if (!section.blocked) continue;
            if (section.stream_id == stream_id) return true;
            if (!self.isFirstBlocked(index)) continue;
            total += 1;
        }
        return total < self.blocked_streams;
    }

    /// Whether this is the first blocked section for its stream.
    fn isFirstBlocked(self: *const Encoder, index: usize) bool {
        const section = self.sections[index];
        for (self.sections[0..index]) |earlier| {
            if (earlier.blocked and earlier.stream_id == section.stream_id) return false;
        }
        return true;
    }

    fn oldestSection(self: *const Encoder, stream_id: u62) ?usize {
        for (self.sections[0..self.section_count], 0..) |section, index| {
            if (section.stream_id == stream_id) return index;
        }
        return null;
    }

    /// Drop one record, keeping the rest in order: acknowledgments arrive in
    /// the order the sections were written.
    fn releaseSection(self: *Encoder, index: usize) void {
        const rest = self.sections[index + 1 .. self.section_count];
        @memmove(self.sections[index..][0..rest.len], rest);
        self.section_count -= 1;
    }

    /// Remember a section with a reference. A section with a Required Insert
    /// Count of zero holds nothing, and the peer never acknowledges it.
    fn record(self: *Encoder, stream_id: u62, plan: Plan) void {
        if (plan.required_insert_count == 0) return;
        assert(self.section_count < self.sections.len);
        self.sections[self.section_count] = .{
            .stream_id = stream_id,
            .required_insert_count = plan.required_insert_count,
            .min_reference = plan.min_reference orelse unreachable,
            .blocked = plan.required_insert_count > self.known_received_count,
        };
        self.section_count += 1;
    }

    /// The oldest entry an outstanding section still references, if any.
    fn oldestReference(self: *const Encoder) ?u64 {
        var oldest: ?u64 = null;
        for (self.sections[0..self.section_count]) |section| {
            oldest = if (oldest) |current|
                @min(current, section.min_reference)
            else
                section.min_reference;
        }
        return oldest;
    }

    /// The oldest entry that may not be evicted. An entry below this is
    /// acknowledged and referenced by no outstanding section (§2.1.1).
    fn evictionFloor(self: *const Encoder, draft: ?*const Draft) u64 {
        var floor = self.known_received_count;
        if (self.oldestReference()) |reference| floor = @min(floor, reference);
        if (draft) |current| if (current.min_reference) |reference| {
            floor = @min(floor, reference);
        };
        return floor;
    }

    /// The largest absolute index this section may reference: the Known
    /// Received Count, or with blocking allowed the edge of the window the peer
    /// reconstructs the Required Insert Count in (§4.5.1.1).
    fn referenceLimit(self: *const Encoder, mode: Mode) u64 {
        return switch (mode) {
            .none => 0,
            .acknowledged => self.known_received_count,
            .blocking => self.known_received_count +| self.maxEntries(),
        };
    }

    const Plan = struct {
        /// One past the newest absolute index the section references.
        required_insert_count: u64,
        /// The Insert Count when the section started.
        base: u64,
        /// The oldest absolute index the section references, or null when it
        /// has none.
        min_reference: ?u64,
        len: usize,
    };

    const Draft = struct {
        min_reference: ?u64 = null,
        max_reference: ?u64 = null,
        /// The fields this section inserted, oldest first.
        inserted: [max_section_inserts]Inserted = undefined,
        inserted_len: usize = 0,

        const Inserted = struct {
            header: Header,
            absolute: u64,
        };

        fn refer(self: *Draft, absolute: u64) void {
            self.min_reference = if (self.min_reference) |current|
                @min(current, absolute)
            else
                absolute;
            self.max_reference = if (self.max_reference) |current|
                @max(current, absolute)
            else
                absolute;
        }
    };

    /// The table as the write sees it. Both the plan and the write walk this
    /// in place of the table, so the bytes and the length come from the same
    /// decisions; the plan never touches the real table.
    const State = struct {
        /// The Insert Count when the section started.
        base: u64,
        /// The accounting size of the live entries, overhead included.
        size: usize,
        /// The live entries.
        count: usize,
        /// The next absolute index.
        insert_count: u64,
        /// Encoder-stream bytes queued, this section's inserts included.
        pending_len: usize,

        /// The oldest live absolute index.
        fn dropped(self: *const State) u64 {
            return self.insert_count - @as(u64, self.count);
        }
    };

    fn initialState(self: *const Encoder) State {
        const table = self.table orelse return .{
            .base = 0,
            .size = 0,
            .count = 0,
            .insert_count = 0,
            .pending_len = self.pending_len,
        };
        return .{
            .base = table.insert_count,
            .size = table.size,
            .count = table.count,
            .insert_count = table.insert_count,
            .pending_len = self.pending_len,
        };
    }

    fn planSection(
        self: *const Encoder,
        headers: Headers,
        never_indexed: []const bool,
        mode: Mode,
    ) Plan {
        var state = self.initialState();
        var draft: Draft = .{};
        var len: usize = 0;
        for (headers.items, 0..) |header, index| {
            const never = neverAt(never_indexed, index);
            const decision = self.decide(header, never, &state, &draft, mode);
            len += lineLen(decision.representation, header, state.base);
        }

        const required_insert_count: u64 = if (draft.max_reference) |absolute|
            absolute + 1
        else
            0;
        return .{
            .required_insert_count = required_insert_count,
            .base = state.base,
            .min_reference = draft.min_reference,
            .len = len + prefixLen(required_insert_count, state.base, self.maxEntries()),
        };
    }

    fn writeSection(
        self: *Encoder,
        buf: []u8,
        headers: Headers,
        never_indexed: []const bool,
        mode: Mode,
        plan: Plan,
    ) Error![]u8 {
        const prefix = try writePrefix(
            buf,
            plan.required_insert_count,
            plan.base,
            self.maxEntries(),
        );
        var pos = prefix.len;
        var state = self.initialState();
        var draft: Draft = .{};
        for (headers.items, 0..) |header, index| {
            const never = neverAt(never_indexed, index);
            const decision = self.decide(header, never, &state, &draft, mode);
            const written = try writeLine(
                buf[pos..],
                header,
                decision.representation,
                plan.base,
                never,
            );
            pos += written.len;
            // The plan already proved the table has room and the instruction
            // buffer holds the bytes, so this cannot fail.
            if (decision.insert) self.insertField(header);
        }
        assert(pos == plan.len);
        return buf[0..pos];
    }

    /// Pick the representation for one field and fold any insert into
    /// `state`. The plan and the write both call this, in the same order over
    /// the same table, so they always agree on what the section says.
    fn decide(
        self: *const Encoder,
        header: Header,
        never_indexed: bool,
        state: *State,
        draft: *Draft,
        mode: Mode,
    ) Decision {
        if (!never_indexed) {
            if (static_table.find(header.name, header.value)) |index| {
                return .{
                    .representation = .{ .indexed_static = @intCast(index) },
                    .insert = false,
                };
            }
            if (self.findEntry(header.name, header.value, state, draft, mode)) |absolute| {
                draft.refer(absolute);
                return .{
                    .representation = .{ .indexed_dynamic = absolute },
                    .insert = false,
                };
            }
        }

        // The literal fallback needs a name, and the insert below must not
        // evict the entry that name lives in.
        var name_static: ?u62 = null;
        var name_dynamic: ?u64 = null;
        if (static_table.findName(header.name)) |index| {
            name_static = @intCast(index);
        } else if (!never_indexed) {
            name_dynamic = self.findEntry(header.name, null, state, draft, mode);
        }

        const insert = if (never_indexed)
            null
        else
            self.insertPosition(header, state, draft, name_dynamic);

        if (insert) |next| {
            const absolute = state.insert_count;
            state.* = next;
            draft.inserted[draft.inserted_len] = .{ .header = header, .absolute = absolute };
            draft.inserted_len += 1;

            // Post-Base: the section references the entry it just inserted, so
            // the field costs one octet instead of a literal (§3.2.6).
            if (mode == .blocking and absolute < self.referenceLimit(.blocking)) {
                draft.refer(absolute);
                return .{
                    .representation = .{ .indexed_dynamic = absolute },
                    .insert = true,
                };
            }
        }

        const insert_field = insert != null;
        if (name_static) |index| {
            return .{
                .representation = .{ .literal_static = index },
                .insert = insert_field,
            };
        }
        if (name_dynamic) |absolute| {
            draft.refer(absolute);
            return .{
                .representation = .{ .literal_dynamic = absolute },
                .insert = insert_field,
            };
        }
        return .{ .representation = .literal_name, .insert = insert_field };
    }

    /// The newest entry the section may reference whose name, and value when
    /// given, match.
    fn findEntry(
        self: *const Encoder,
        name: []const u8,
        value: ?[]const u8,
        state: *const State,
        draft: *const Draft,
        mode: Mode,
    ) ?u64 {
        return self.findEntryBelow(
            name,
            value,
            state,
            draft,
            self.referenceLimit(mode),
        );
    }

    /// The newest visible entry below `limit`. The section sees the entries
    /// that were live when it started, minus the ones its own inserts evicted,
    /// plus the ones it inserted.
    fn findEntryBelow(
        self: *const Encoder,
        name: []const u8,
        value: ?[]const u8,
        state: *const State,
        draft: *const Draft,
        limit: u64,
    ) ?u64 {
        var index = draft.inserted_len;
        while (index > 0) {
            index -= 1;
            const inserted = draft.inserted[index];
            if (inserted.absolute >= limit) continue;
            if (!matches(inserted.header, name, value)) continue;
            return inserted.absolute;
        }

        const table = self.table orelse return null;
        var absolute = state.base;
        const floor = state.dropped();
        while (absolute > floor) {
            absolute -= 1;
            if (absolute >= limit) continue;
            const entry = table.get(absolute) orelse continue;
            if (!matches(entry, name, value)) continue;
            return absolute;
        }
        return null;
    }

    /// The table state after inserting this field, or null when the entry does
    /// not fit without evicting one that must stay. `protect` is a reference
    /// the section is about to make, so its entry has to survive.
    fn insertPosition(
        self: *const Encoder,
        header: Header,
        state: *const State,
        draft: *const Draft,
        protect: ?u64,
    ) ?State {
        const table = self.table orelse return null;
        if (table.capacity == 0 or self.max_table_capacity == 0) return null;
        // Fields this section inserted are already accounted for; the record
        // list keeps the plan and the write in step.
        if (draft.inserted_len == draft.inserted.len) return null;
        // An entry that is already there, acknowledged or not, will be
        // referenceable once the peer acknowledges it; a duplicate would only
        // consume the table.
        if (self.findEntryBelow(header.name, header.value, state, draft, state.insert_count)) |_| {
            return null;
        }

        const size = entrySize(header);
        if (size > table.capacity) return null;

        const instruction = insertInstruction(header);
        const instruction_len = encoder_stream.encodedLen(instruction);
        if (state.pending_len + instruction_len > self.pending.len) return null;

        var next = state.*;
        var floor = self.evictionFloor(draft);
        if (protect) |absolute| floor = @min(floor, absolute);
        while (next.size + size > table.capacity) {
            const absolute = next.dropped();
            // An unacknowledged entry is not evictable (§2.1.1), and neither
            // is one an unacknowledged section or this one still references.
            if (absolute >= floor) return null;
            const entry = table.get(absolute) orelse return null;
            next.size -= entrySize(entry);
            next.count -= 1;
        }

        next.size += size;
        next.count += 1;
        next.insert_count += 1;
        next.pending_len += instruction_len;
        return next;
    }

    /// Insert a field the plan already committed to, and queue its instruction.
    fn insertField(self: *Encoder, header: Header) void {
        const table = if (self.table) |*t| t else unreachable;
        const instruction = insertInstruction(header);
        // A dynamic name reference is deliberately not used here: the name may
        // live in the entry this insert evicts, and `DynamicTable.insert`
        // rejects a name that points into the table.
        switch (instruction) {
            .insert_name_ref => |ref| {
                const entry = static_table.get(ref.index) orelse unreachable;
                table.insert(entry.name, ref.value) catch unreachable;
            },
            .insert_literal => |literal| {
                table.insert(literal.name, literal.value) catch unreachable;
            },
            else => unreachable,
        }
        const written = encoder_stream.write(
            self.pending[self.pending_len..],
            instruction,
        ) catch unreachable;
        self.pending_len += written.len;
    }

    /// The number of entries the Required Insert Count wraps in (§4.5.1.1).
    fn maxEntries(self: *const Encoder) u64 {
        return self.max_table_capacity / @as(u64, dynamic_table.entry_overhead);
    }
};

const Decision = struct {
    representation: Representation,
    /// The field is inserted while the section is written.
    insert: bool,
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

fn entrySize(entry: Header) usize {
    return entry.name.len + entry.value.len + dynamic_table.entry_overhead;
}

fn matches(entry: Header, name: []const u8, value: ?[]const u8) bool {
    if (!mem.eql(u8, entry.name, name)) return false;
    if (value) |want| return mem.eql(u8, entry.value, want);
    return true;
}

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

/// The relative index from Base, or the post-Base index when the entry is at
/// or above it (RFC 9204 §3.2.5, §3.2.6).
fn indexOf(absolute: u64, base: u64) Index {
    if (absolute < base) return .{ .relative = @intCast(base - 1 - absolute) };
    return .{ .post = @intCast(absolute - base) };
}

const Index = union(enum) {
    relative: u62,
    post: u62,
};

fn lineLen(representation: Representation, header: Header, base: u64) usize {
    return switch (representation) {
        .indexed_static => |index| prefix_int.encodedLenWide(index, 6),
        .indexed_dynamic => |absolute| switch (indexOf(absolute, base)) {
            .relative => |index| prefix_int.encodedLenWide(index, 6),
            .post => |index| prefix_int.encodedLenWide(index, 4),
        },
        .literal_static => |index| prefix_int.encodedLenWide(index, 4) +
            string.encodedLen(header.value, 8),
        .literal_dynamic => |absolute| switch (indexOf(absolute, base)) {
            .relative => |index| prefix_int.encodedLenWide(index, 4) +
                string.encodedLen(header.value, 8),
            .post => |index| prefix_int.encodedLenWide(index, 3) +
                string.encodedLen(header.value, 8),
        },
        .literal_name => string.encodedLen(header.name, 4) +
            string.encodedLen(header.value, 8),
    };
}

fn writeLine(
    buf: []u8,
    header: Header,
    representation: Representation,
    base: u64,
    never_indexed: bool,
) Error![]u8 {
    switch (representation) {
        .indexed_static => |index| {
            const written = try prefix_int.encodeWide(buf, index, 6);
            written[0] |= 0xc0;
            return written;
        },
        .indexed_dynamic => |absolute| switch (indexOf(absolute, base)) {
            // 1 T=0 Index (6+)
            .relative => |index| {
                const written = try prefix_int.encodeWide(buf, index, 6);
                written[0] |= 0x80;
                return written;
            },
            // 0001 Index (4+)
            .post => |index| {
                const written = try prefix_int.encodeWide(buf, index, 4);
                written[0] |= 0x10;
                return written;
            },
        },
        .literal_static => |index| {
            const index_bytes = try prefix_int.encodeWide(buf, index, 4);
            index_bytes[0] |= 0x40 | 0x10;
            if (never_indexed) index_bytes[0] |= 0x20;
            const value = try string.write(buf[index_bytes.len..], header.value, 8);
            return buf[0 .. index_bytes.len + value.len];
        },
        .literal_dynamic => |absolute| switch (indexOf(absolute, base)) {
            // 01 N T=0 Index (4+) Value (8+)
            .relative => |index| {
                const index_bytes = try prefix_int.encodeWide(buf, index, 4);
                index_bytes[0] |= 0x40;
                if (never_indexed) index_bytes[0] |= 0x20;
                const value = try string.write(buf[index_bytes.len..], header.value, 8);
                return buf[0 .. index_bytes.len + value.len];
            },
            // 0000 N Index (3+) Value (8+)
            .post => |index| {
                const index_bytes = try prefix_int.encodeWide(buf, index, 3);
                if (never_indexed) index_bytes[0] |= 0x08;
                const value = try string.write(buf[index_bytes.len..], header.value, 8);
                return buf[0 .. index_bytes.len + value.len];
            },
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

fn prefixLen(required_insert_count: u64, base: u64, max_entries: u64) usize {
    if (required_insert_count == 0) return 2;
    return prefix_int.encodedLenWide(
        encodedInsertCount(required_insert_count, max_entries),
        8,
    ) + prefix_int.encodedLenWide(deltaBase(required_insert_count, base), 7);
}

fn writePrefix(
    buf: []u8,
    required_insert_count: u64,
    base: u64,
    max_entries: u64,
) Error![]u8 {
    if (required_insert_count == 0) {
        buf[0] = 0;
        buf[1] = 0;
        return buf[0..2];
    }
    const ric_bytes = try prefix_int.encodeWide(
        buf,
        encodedInsertCount(required_insert_count, max_entries),
        8,
    );
    const base_bytes = try prefix_int.encodeWide(
        buf[ric_bytes.len..],
        deltaBase(required_insert_count, base),
        7,
    );
    // A Base below the Required Insert Count sets the sign bit (§4.5.1.2).
    if (base < required_insert_count) base_bytes[0] |= 0x80;
    return buf[0 .. ric_bytes.len + base_bytes.len];
}

fn deltaBase(required_insert_count: u64, base: u64) u62 {
    if (base >= required_insert_count) return @intCast(base - required_insert_count);
    return @intCast(required_insert_count - base - 1);
}

fn encodedInsertCount(required_insert_count: u64, max_entries: u64) u62 {
    const full_range = 2 * max_entries;
    assert(full_range != 0);
    return @intCast((required_insert_count % full_range) + 1);
}

fn roundTrip(headers: Headers) !void {
    var encoder: Encoder = .init();
    var buf: [1024]u8 = undefined;
    const block = try encoder.encode(&buf, headers);
    try testing.expectEqual(encoder.encodedLen(headers), block.len);

    var memory: TableStorage.Buffer(256) = undefined;
    var decoder: decoder_mod.Decoder = .init(try TableStorage.initBuffer(&memory, 256));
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
    var encoder: Encoder = .init();
    var buf: [8]u8 = undefined;
    const block = try encoder.encode(&buf, .{ .items = &.{
        .{ .name = ":method", .value = "GET" },
    } });

    try testing.expectEqualSlices(u8, &.{ 0x00, 0x00, 0xd1 }, block);
    try roundTrip(.{ .items = &.{.{ .name = ":method", .value = "GET" }} });
}

test "a static name and a literal value use a name reference" {
    var encoder: Encoder = .init();
    var buf: [64]u8 = undefined;
    const block = try encoder.encode(&buf, .{ .items = &.{
        .{ .name = ":path", .value = "/index.html" },
    } });

    try testing.expectEqual(@as(u8, 0x51), block[2]);
    try roundTrip(.{ .items = &.{.{ .name = ":path", .value = "/index.html" }} });
}

test "a name outside the static table is a literal name" {
    var encoder: Encoder = .init();
    var buf: [64]u8 = undefined;
    const block = try encoder.encode(&buf, .{ .items = &.{
        .{ .name = "x-custom", .value = "value" },
    } });

    try testing.expectEqual(@as(u8, 0x20), block[2] & 0xe0); // the 001 tag
    try roundTrip(.{ .items = &.{.{ .name = "x-custom", .value = "value" }} });
}

test "the N bit forces a literal and reaches the decoder" {
    var encoder: Encoder = .init();
    var buf: [64]u8 = undefined;

    // An exact static pair cannot use the indexed form when N is set.
    const block = try encoder.encodeFlags(&buf, .{ .items = &.{
        .{ .name = ":method", .value = "GET" },
    } }, &.{true});
    try testing.expectEqual(@as(u8, 0x7f), block[2]); // 01 N=1 T=1, index 17 continues

    var memory: TableStorage.Buffer(256) = undefined;
    var decoder: decoder_mod.Decoder = .init(try TableStorage.initBuffer(&memory, 256));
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
    var encoder: Encoder = .init();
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
    var encoder: Encoder = .init();
    var buf: [64]u8 = undefined;
    const block = try encoder.encode(&buf, .{ .items = &.{
        .{ .name = "authorization", .value = "Bearer secret" },
    } });

    try testing.expectEqual(@as(u8, 0x5f), block[2]);
    try roundTrip(.{ .items = &.{.{ .name = "authorization", .value = "Bearer secret" }} });
}

test "a short buffer is NoSpace and writes nothing" {
    var encoder: Encoder = .init();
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

    var encoder: Encoder = .init();
    var buf: [128]u8 = undefined;
    const block = try encoder.encode(&buf, headers);
    try testing.expectEqualSlices(u8, &recorded, block);
    try testing.expectEqual(recorded.len, encoder.encodedLen(headers));
}

fn dynamicEncoder(
    memory: *TableStorage.Buffer(220),
    pending: *[256]u8,
) !Encoder {
    var encoder: Encoder = .initDynamic(
        try TableStorage.initBuffer(memory, 220),
        pending,
    );
    encoder.setMaxTableCapacity(220);
    encoder.setBlockedStreams(16);
    // The Set Dynamic Table Capacity instruction stays pending: the decoder
    // needs it before it can take an insert.
    try encoder.setCapacity(220);
    return encoder;
}

test "a section referencing an unacknowledged entry arrives blocked and decodes" {
    var memory: TableStorage.Buffer(220) = undefined;
    var pending: [256]u8 = undefined;
    var encoder = try dynamicEncoder(&memory, &pending);

    var decoder_memory: TableStorage.Buffer(220) = undefined;
    var decoder: decoder_mod.Decoder = .init(
        try TableStorage.initBuffer(&decoder_memory, 220),
    );

    const headers: Headers = .{ .items = &.{
        .{ .name = "x-block", .value = "value" },
    } };
    var block_buf: [256]u8 = undefined;
    var out: [8]Header = undefined;
    var bytes: [256]u8 = undefined;

    // Required Insert Count 1, Base 0, then post-base index 0: the section
    // references the entry it inserts and the peer has not acknowledged it.
    const block = try encoder.encodeSection(0, &block_buf, headers);
    try testing.expectEqualSlices(u8, &.{ 0x02, 0x80, 0x10 }, block);
    try testing.expectEqual(@as(usize, 1), encoder.outstandingSectionCount());

    // The decoder has not seen the insert, so it holds the section instead of
    // decoding it against a table the encoder stream has not filled.
    const blocked = (try decoder.decode(block, &out, &bytes)).blocked;
    try testing.expectEqual(@as(u64, 1), blocked.required_insert_count);
    try testing.expectEqual(@as(u64, 0), blocked.base);
    try testing.expectEqual(@as(u64, 0), decoder.table.insert_count);

    // The increment arrives at the decoder, which decodes the held section to
    // the fields the encoder started with.
    try applyPending(&encoder, &decoder);
    const fields = (try decoder.decode(block, &out, &bytes)).fields.headers;
    try testing.expectEqual(@as(usize, 1), fields.items.len);
    try testing.expectEqualStrings("x-block", fields.items[0].name);
    try testing.expectEqualStrings("value", fields.items[0].value);
}

test "a section acknowledgment raises the Known Received Count" {
    var memory: TableStorage.Buffer(220) = undefined;
    var pending: [256]u8 = undefined;
    var encoder = try dynamicEncoder(&memory, &pending);

    const headers: Headers = .{ .items = &.{
        .{ .name = "x-count", .value = "value" },
    } };
    var block_buf: [256]u8 = undefined;

    // The section references the entry it inserted, so its Required Insert
    // Count is one and the peer's acknowledgment says it has the insert
    // (RFC 9204 §2.1.4) — no increment needed.
    _ = try encoder.encodeSection(0, &block_buf, headers);
    try testing.expectEqual(@as(u64, 0), encoder.known_received_count);
    try testing.expectEqual(@as(usize, 1), encoder.blockedStreamCount());

    try encoder.acknowledgeSection(0);
    try testing.expectEqual(@as(u64, 1), encoder.known_received_count);

    // The entry is now acknowledged, so the next section does not block.
    const second = try encoder.encodeSection(4, &block_buf, headers);
    try testing.expectEqualSlices(u8, &.{ 0x02, 0x00, 0x80 }, second);
    try testing.expectEqual(@as(usize, 0), encoder.blockedStreamCount());
}

test "a peer that allows no blocked streams gets no unacknowledged reference" {
    // SETTINGS_QPACK_BLOCKED_STREAMS defaults to zero, so an encoder that has
    // not heard the setting must never reference an entry the peer has not
    // acknowledged (§2.1.2).
    var memory: TableStorage.Buffer(220) = undefined;
    var pending: [256]u8 = undefined;
    var encoder: Encoder = .initDynamic(
        try TableStorage.initBuffer(&memory, 220),
        &pending,
    );
    encoder.setMaxTableCapacity(220);
    try encoder.setCapacity(220);
    encoder.clearPending();

    const headers: Headers = .{ .items = &.{
        .{ .name = "x-later", .value = "value" },
    } };
    var block_buf: [256]u8 = undefined;
    const block = try encoder.encodeSection(0, &block_buf, headers);
    try testing.expectEqual(@as(u8, 0x00), block[0]); // Required Insert Count 0
    try testing.expectEqual(@as(u8, 0x20), block[2] & 0xe0); // literal name
    // The insert still goes out, so a later section can use the entry.
    try testing.expect(encoder.pendingInstructions().len != 0);
    try testing.expectEqual(@as(usize, 0), encoder.outstandingSectionCount());
}

test "an acknowledged entry is referenced and decodes back" {
    var memory: TableStorage.Buffer(220) = undefined;
    var pending: [256]u8 = undefined;
    var encoder = try dynamicEncoder(&memory, &pending);

    var decoder_memory: TableStorage.Buffer(220) = undefined;
    var decoder: decoder_mod.Decoder = .init(
        try TableStorage.initBuffer(&decoder_memory, 220),
    );

    const headers: Headers = .{ .items = &.{
        .{ .name = "x-custom", .value = "value" },
    } };
    var block_buf: [256]u8 = undefined;
    var out: [8]Header = undefined;
    var bytes: [256]u8 = undefined;

    // The first section inserts the entry and references it post-base.
    const first = try encoder.encodeSection(0, &block_buf, headers);
    try testing.expectEqualSlices(u8, &.{ 0x02, 0x80, 0x10 }, first);
    try applyPending(&encoder, &decoder);
    _ = (try decoder.decode(first, &out, &bytes)).fields;

    // The peer acknowledges the insert and the section. The next one may
    // reference the entry relative to Base, with nothing in between.
    try encoder.acknowledge(1);
    try encoder.acknowledgeSection(0);
    try testing.expectEqual(@as(usize, 0), encoder.outstandingSectionCount());

    const second = try encoder.encodeSection(4, &block_buf, headers);
    try testing.expectEqualSlices(u8, &.{ 0x02, 0x00, 0x80 }, second);
    try testing.expectEqual(@as(usize, 0), encoder.pendingInstructions().len);

    const fields = (try decoder.decode(second, &out, &bytes)).fields.headers;
    try testing.expectEqual(@as(usize, 1), fields.items.len);
    try testing.expectEqualStrings("x-custom", fields.items[0].name);
    try testing.expectEqualStrings("value", fields.items[0].value);
}

test "the Required Insert Count wraps and the decoder reconstructs it" {
    var memory: TableStorage.Buffer(220) = undefined;
    var pending: [256]u8 = undefined;
    var encoder = try dynamicEncoder(&memory, &pending);

    var decoder_memory: TableStorage.Buffer(220) = undefined;
    var decoder: decoder_mod.Decoder = .init(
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
        _ = try encoder.encodeSection(0, &block_buf, headers);
        try applyPending(&encoder, &decoder);
        try encoder.acknowledge(1);
        try encoder.acknowledgeSection(0);
    }
    try testing.expectEqual(@as(u64, 13), encoder.table.?.insert_count);

    const last: Headers = .{ .items = &.{
        .{ .name = "x-wrap", .value = "12" },
    } };
    const block = try encoder.encodeSection(4, &block_buf, last);
    // 13 mod (2 * 6) + 1 = 2, and Base equals the Required Insert Count.
    try testing.expectEqual(@as(u8, 0x02), block[0]);
    try testing.expectEqual(@as(u8, 0x00), block[1]);

    var out: [8]Header = undefined;
    var bytes: [256]u8 = undefined;
    const fields = (try decoder.decode(block, &out, &bytes)).fields.headers;
    try testing.expectEqual(@as(usize, 1), fields.items.len);
    try testing.expectEqualStrings("x-wrap", fields.items[0].name);
    try testing.expectEqualStrings("12", fields.items[0].value);
}

test "encode writes no dynamic reference" {
    var memory: TableStorage.Buffer(220) = undefined;
    var pending: [256]u8 = undefined;
    var encoder = try dynamicEncoder(&memory, &pending);

    const headers: Headers = .{ .items = &.{
        .{ .name = "x-custom", .value = "value" },
    } };
    var block_buf: [256]u8 = undefined;

    // The first section inserts the entry but references nothing, because
    // `encode` carries no stream id to release a reference with.
    const first = try encoder.encode(&block_buf, headers);
    try testing.expectEqual(@as(u8, 0), first[0]);
    try testing.expectEqual(@as(u8, 0x20), first[2] & 0xe0); // literal name
    try testing.expect(encoder.pendingInstructions().len != 0);
    try testing.expectEqual(@as(usize, 0), encoder.outstandingSectionCount());

    // Acknowledged or not, the entry is still not referenced.
    encoder.clearPending();
    try encoder.acknowledge(1);
    const second = try encoder.encode(&block_buf, headers);
    try testing.expectEqual(@as(u8, 0), second[0]);
    try testing.expectEqual(@as(u8, 0x20), second[2] & 0xe0);
    try testing.expectEqual(encoder.encodedLen(headers), second.len);
}

test "eviction stops at the acknowledged count" {
    // 34 bytes per one-byte name and value; 68 holds two entries.
    var memory: TableStorage.Buffer(68) = undefined;
    var pending: [256]u8 = undefined;
    var encoder: Encoder = .initDynamic(
        try TableStorage.initBuffer(&memory, 68),
        &pending,
    );
    encoder.setMaxTableCapacity(68);
    encoder.setBlockedStreams(16);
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
    var encoder: Encoder = .initDynamic(
        try TableStorage.initBuffer(&memory, 68),
        &pending,
    );
    encoder.setMaxTableCapacity(68);
    encoder.setBlockedStreams(16);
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

/// One entry in the table, acknowledged, and referenced by nothing.
fn seed(encoder: *Encoder, stream_id: u62, name: []const u8, value: []const u8) !void {
    var buf: [256]u8 = undefined;
    const headers: Headers = .{ .items = &.{.{ .name = name, .value = value }} };
    _ = try encoder.encodeSection(stream_id, &buf, headers);
    try encoder.acknowledge(1);
    try encoder.acknowledgeSection(stream_id);
}

test "an insert does not evict an entry the same section references" {
    var memory: TableStorage.Buffer(68) = undefined;
    var pending: [256]u8 = undefined;
    var encoder: Encoder = .initDynamic(
        try TableStorage.initBuffer(&memory, 68),
        &pending,
    );
    encoder.setMaxTableCapacity(68);
    encoder.setBlockedStreams(16);
    try encoder.setCapacity(68);
    encoder.clearPending();

    try seed(&encoder, 0, "n", "a"); // absolute 0
    try seed(&encoder, 4, "n", "b"); // absolute 1
    try testing.expectEqual(@as(usize, 68), encoder.table.?.size);
    encoder.clearPending();

    // The section references absolute 0 first. The insert after it needs that
    // entry's room, so the insert is skipped and the field stays a literal;
    // evicting it would leave the section pointing at a hole.
    const headers: Headers = .{ .items = &.{
        .{ .name = "n", .value = "a" },
        .{ .name = "m", .value = "c" },
    } };
    var block_buf: [256]u8 = undefined;
    const block = try encoder.encodeSection(8, &block_buf, headers);
    try testing.expectEqual(@as(u8, 0x02), block[0]); // Required Insert Count 1
    try testing.expectEqual(@as(u64, 2), encoder.table.?.insert_count);
    try testing.expectEqual(@as(u64, 0), encoder.table.?.dropped());
    try testing.expectEqual(@as(usize, 0), encoder.pendingInstructions().len);
}

test "a section acknowledgment releases its entries for eviction" {
    // 34 bytes per one-byte name and value; 68 holds two entries.
    var memory: TableStorage.Buffer(68) = undefined;
    var pending: [256]u8 = undefined;
    var encoder: Encoder = .initDynamic(
        try TableStorage.initBuffer(&memory, 68),
        &pending,
    );
    encoder.setMaxTableCapacity(68);
    encoder.setBlockedStreams(16);
    try encoder.setCapacity(68);
    encoder.clearPending();

    try seed(&encoder, 0, "n", "a");
    try seed(&encoder, 4, "n", "b");
    try testing.expectEqual(@as(u64, 2), encoder.table.?.insert_count);
    try testing.expectEqual(@as(usize, 68), encoder.table.?.size);
    encoder.clearPending();

    // A section references absolute 0, which is acknowledged. Until the peer
    // acknowledges the section, the entry stays.
    const headers: Headers = .{ .items = &.{.{ .name = "n", .value = "a" }} };
    var block_buf: [256]u8 = undefined;
    const section = try encoder.encodeSection(8, &block_buf, headers);
    try testing.expectEqual(@as(u8, 0x02), section[0]); // Required Insert Count 1
    try testing.expectEqual(@as(usize, 1), encoder.outstandingSectionCount());

    // A third entry needs the room. The eviction would drop absolute 0, which
    // the outstanding section still references, so the insert is skipped and
    // the field is a plain literal.
    const third: Headers = .{ .items = &.{.{ .name = "m", .value = "c" }} };
    const literal = try encoder.encodeSection(12, &block_buf, third);
    try testing.expectEqual(@as(u64, 2), encoder.table.?.insert_count);
    try testing.expectEqual(@as(u64, 0), encoder.table.?.dropped());
    try testing.expectEqual(@as(usize, 0), encoder.pendingInstructions().len);
    try testing.expectEqual(@as(u8, 0x20), literal[2] & 0xe0); // literal name
    try testing.expectEqual(@as(u8, 0x00), literal[0]);

    // The peer decodes the section, which releases absolute 0.
    try encoder.acknowledgeSection(8);
    _ = try encoder.encodeSection(16, &block_buf, third);
    try testing.expectEqual(@as(u64, 3), encoder.table.?.insert_count);
    try testing.expectEqual(@as(u64, 1), encoder.table.?.dropped());
    try testing.expectEqual(@as(usize, 1), encoder.outstandingSectionCount());
}

test "a cancelled section releases its entries for eviction" {
    var memory: TableStorage.Buffer(68) = undefined;
    var pending: [256]u8 = undefined;
    var encoder: Encoder = .initDynamic(
        try TableStorage.initBuffer(&memory, 68),
        &pending,
    );
    encoder.setMaxTableCapacity(68);
    encoder.setBlockedStreams(16);
    try encoder.setCapacity(68);
    encoder.clearPending();

    try seed(&encoder, 0, "n", "a");
    try seed(&encoder, 4, "n", "b");
    try testing.expectEqual(@as(usize, 68), encoder.table.?.size);
    encoder.clearPending();

    const headers: Headers = .{ .items = &.{.{ .name = "n", .value = "a" }} };
    var block_buf: [256]u8 = undefined;
    _ = try encoder.encodeSection(8, &block_buf, headers);

    const third: Headers = .{ .items = &.{.{ .name = "m", .value = "c" }} };
    _ = try encoder.encodeSection(12, &block_buf, third);
    try testing.expectEqual(@as(u64, 2), encoder.table.?.insert_count);
    try testing.expectEqual(@as(usize, 0), encoder.pendingInstructions().len);
    try testing.expectEqual(@as(usize, 1), encoder.outstandingSectionCount());

    // The peer reset the stream, so the references are gone with it.
    encoder.cancelSection(8);
    try testing.expectEqual(@as(usize, 0), encoder.outstandingSectionCount());
    _ = try encoder.encodeSection(16, &block_buf, third);
    try testing.expectEqual(@as(u64, 3), encoder.table.?.insert_count);
    try testing.expectEqual(@as(u64, 1), encoder.table.?.dropped());

    // The third section inserted the entry and references it, so it holds the
    // new record; a cancellation for a stream with nothing outstanding is
    // still not an error.
    try testing.expectEqual(@as(usize, 1), encoder.outstandingSectionCount());
    encoder.cancelSection(20);
    try testing.expectEqual(@as(usize, 1), encoder.outstandingSectionCount());
}

test "an acknowledgment for a stream with no outstanding section is an error" {
    var memory: TableStorage.Buffer(220) = undefined;
    var pending: [256]u8 = undefined;
    var encoder = try dynamicEncoder(&memory, &pending);

    try testing.expectError(error.UnknownSection, encoder.acknowledgeSection(0));

    const headers: Headers = .{ .items = &.{.{ .name = "x-one", .value = "1" }} };
    var block_buf: [256]u8 = undefined;
    _ = try encoder.encodeSection(0, &block_buf, headers);
    try encoder.acknowledgeSection(0);
    // The peer acknowledged the section twice.
    try testing.expectError(error.UnknownSection, encoder.acknowledgeSection(0));
}

test "the blocked stream budget falls back to a non-blocking section" {
    var memory: TableStorage.Buffer(220) = undefined;
    var pending: [256]u8 = undefined;
    var encoder: Encoder = .initDynamic(
        try TableStorage.initBuffer(&memory, 220),
        &pending,
    );
    encoder.setMaxTableCapacity(220);
    encoder.setBlockedStreams(1);
    try encoder.setCapacity(220);
    encoder.clearPending();

    var block_buf: [256]u8 = undefined;

    // The first section inserts a new field and references it: it could arrive
    // blocked, and the peer allows exactly one such stream.
    const first: Headers = .{ .items = &.{.{ .name = "x-a", .value = "1" }} };
    const blocking = try encoder.encodeSection(0, &block_buf, first);
    try testing.expectEqual(@as(u8, 0x02), blocking[0]); // Required Insert Count 1
    try testing.expectEqual(@as(usize, 1), encoder.blockedStreamCount());

    // A second stream would exceed the budget, so its section uses no dynamic
    // reference: the field stays a literal even though the table has room.
    const second: Headers = .{ .items = &.{.{ .name = "x-b", .value = "2" }} };
    const fallback = try encoder.encodeSection(4, &block_buf, second);
    try testing.expectEqual(@as(u8, 0x00), fallback[0]); // Required Insert Count 0
    try testing.expectEqual(@as(u8, 0x20), fallback[2] & 0xe0); // literal name
    try testing.expectEqual(@as(usize, 1), encoder.blockedStreamCount());
    // The fallback section declares no dynamic reference, so it holds no
    // record.
    try testing.expectEqual(@as(usize, 1), encoder.outstandingSectionCount());

    // The stream that already holds the only blocked slot may block again: it
    // does not add a stream to the count.
    const third: Headers = .{ .items = &.{.{ .name = "x-c", .value = "3" }} };
    const again = try encoder.encodeSection(0, &block_buf, third);
    // Two entries inserted now, so the Required Insert Count is 3: 3 mod 12 + 1.
    try testing.expectEqual(@as(u8, 0x04), again[0]);
    try testing.expectEqual(@as(usize, 1), encoder.blockedStreamCount());
    try testing.expectEqual(@as(usize, 2), encoder.outstandingSectionCount());
}

test "a section references entries before and after its Base" {
    var memory: TableStorage.Buffer(220) = undefined;
    var pending: [256]u8 = undefined;
    var encoder = try dynamicEncoder(&memory, &pending);

    var decoder_memory: TableStorage.Buffer(220) = undefined;
    var decoder: decoder_mod.Decoder = .init(
        try TableStorage.initBuffer(&decoder_memory, 220),
    );

    // Two acknowledged entries, absolute 0 and 1, so the next section starts
    // at Base 2.
    try seed(&encoder, 0, "x-one", "1");
    try seed(&encoder, 4, "x-two", "2");
    try applyPending(&encoder, &decoder);
    try testing.expectEqual(@as(u64, 2), encoder.table.?.insert_count);

    // x-one is below Base, referenced relative to it; x-new is inserted by
    // this section, referenced post-Base.
    const headers: Headers = .{ .items = &.{
        .{ .name = "x-one", .value = "1" },
        .{ .name = "x-new", .value = "2" },
    } };
    var block_buf: [256]u8 = undefined;
    const block = try encoder.encodeSection(8, &block_buf, headers);

    try testing.expectEqualSlices(u8, &.{
        0x04, // Required Insert Count 3, wrapped: 3 mod 12 + 1
        0x80, // S=1, Delta Base 0: Base 2, below the Required Insert Count
        0x81, // indexed dynamic, relative 2 - 1 - 0 = 1
        0x10, // indexed dynamic, post-base 2 - 2 = 0
    }, block);

    try applyPending(&encoder, &decoder);
    var out: [8]Header = undefined;
    var bytes: [256]u8 = undefined;
    const fields = (try decoder.decode(block, &out, &bytes)).fields.headers;
    try testing.expectEqual(@as(usize, 2), fields.items.len);
    try testing.expectEqualStrings("x-one", fields.items[0].name);
    try testing.expectEqualStrings("1", fields.items[0].value);
    try testing.expectEqualStrings("x-new", fields.items[1].name);
    try testing.expectEqualStrings("2", fields.items[1].value);
}

test "a section mixes a reference, an insert, and a field it repeats" {
    var memory: TableStorage.Buffer(220) = undefined;
    var pending: [256]u8 = undefined;
    var encoder = try dynamicEncoder(&memory, &pending);

    var decoder_memory: TableStorage.Buffer(220) = undefined;
    var decoder: decoder_mod.Decoder = .init(
        try TableStorage.initBuffer(&decoder_memory, 220),
    );

    // One acknowledged entry, so the next section starts at Base 1.
    var block_buf: [256]u8 = undefined;
    _ = try encoder.encodeSection(0, &block_buf, .{ .items = &.{
        .{ .name = "x-one", .value = "1" },
    } });
    try applyPending(&encoder, &decoder);
    try encoder.acknowledgeSection(0);
    try testing.expectEqual(@as(u64, 1), encoder.known_received_count);

    const headers: Headers = .{
        .items = &.{
            .{ .name = "x-one", .value = "1" }, // absolute 0, below Base
            .{ .name = "x-two", .value = "2" }, // inserted, absolute 1
            .{ .name = "x-two", .value = "2" }, // the insert this section made
            .{ .name = ":method", .value = "GET" },
            .{ .name = "x-three", .value = "3" }, // inserted, absolute 2
        },
    };
    const block = try encoder.encodeSection(4, &block_buf, headers);
    try testing.expectEqualSlices(u8, &.{
        0x04, // Required Insert Count 3
        0x81, // S=1, Delta Base 1: Base 1
        0x80, // indexed dynamic, relative 0
        0x10, // indexed dynamic, post-base 0
        0x10, // the same entry again, not a second insert
        0xd1, // :method GET
        0x11, // indexed dynamic, post-base 1
    }, block);
    try testing.expectEqual(@as(u64, 3), encoder.table.?.insert_count);

    try applyPending(&encoder, &decoder);
    var out: [8]Header = undefined;
    var bytes: [256]u8 = undefined;
    const fields = (try decoder.decode(block, &out, &bytes)).fields.headers;
    try testing.expectEqual(headers.items.len, fields.items.len);
    for (headers.items, fields.items) |want, got| {
        try testing.expectEqualStrings(want.name, got.name);
        try testing.expectEqualStrings(want.value, got.value);
    }
}

test "fuzz field values through the encoder and decoder" {
    try testing.fuzz({}, struct {
        fn run(_: void, smith: *testing.Smith) anyerror!void {
            var value_buf: [128]u8 = undefined;
            const value = value_buf[0..smith.slice(&value_buf)];
            const headers: Headers = .{ .items = &.{
                .{ .name = "x-fuzz", .value = value },
            } };

            var encoder: Encoder = .init();
            var block_buf: [1024]u8 = undefined;
            const block = try encoder.encode(&block_buf, headers);

            var memory: TableStorage.Buffer(256) = undefined;
            var decoder: decoder_mod.Decoder = .init(try TableStorage.initBuffer(&memory, 256));
            var out: [4]Header = undefined;
            var bytes: [1024]u8 = undefined;
            const fields = (try decoder.decode(block, &out, &bytes)).fields.headers;
            try testing.expectEqual(@as(usize, 1), fields.items.len);
            try testing.expectEqualStrings(value, fields.items[0].value);
        }
    }.run, .{ .corpus = &.{ "", "a", "application/json", "\xff\x00" } });
}
