//! An HTTP/3 connection over a numbered-stream transport (RFC 9114).
//!
//! Sans-I/O. The caller opens the QUIC streams and feeds their bytes; the
//! session owns the HTTP state: the control stream, the QPACK decoder table,
//! field-section decoding, request and response sequencing, and the outbound
//! queue. It never opens a socket or a stream, and it never touches QUIC.
//!
//! The local unidirectional streams are opened by the caller and named in
//! `Options`; the session writes their type byte and SETTINGS. The peer's
//! unidirectional streams are classified by the type varint the peer sends.
//!
//! Inbound event bytes borrow the session's buffers and are valid until the
//! next `receive` or `nextEvent`. The caller consumes an event before either.
//! Outbound writes are tagged with the stream id and drained with `nextAction`
//! and `release`.

const std = @import("std");
const assert = std.debug.assert;
const Allocator = std.mem.Allocator;
const testing = std.testing;

const Cursor = @import("../Cursor.zig");
const Header = @import("../header.zig").Header;
const Headers = @import("../header.zig").Headers;
const Method = @import("../method.zig").Method;
const decoder_stream = @import("../qpack/decoder_stream.zig");
const encoder_stream = @import("../qpack/encoder_stream.zig");
const qpack = @import("../qpack/root.zig");
const varint = @import("../varint.zig");
const control = @import("control.zig");
const error_code = @import("error_code.zig");
const frame = @import("frame.zig");
const head = @import("head.zig");
const settings = @import("settings.zig");

pub const Role = control.Role;

pub const Origin = enum { local, remote };

// ast-grep-ignore: public-struct-field-default -- an options bag with protocol defaults.
pub const Options = struct {
    role: Role,
    /// The caller opened this unidirectional stream and gives it to the session.
    control_stream: u62,
    /// A local unidirectional stream for QPACK encoder instructions. When set,
    /// the session uses the dynamic table once the peer's SETTINGS allow it.
    encoder_stream: ?u62 = null,
    /// Required when `qpack_max_table_capacity` is not zero.
    decoder_stream: ?u62 = null,
    qpack_max_table_capacity: u32 = 4096,
    qpack_blocked_streams: u32 = 16,
    max_field_section_size: ?u32 = 16 * 1024,
    max_streams: u16 = 128,
    max_fields: u16 = 128,
    max_in_header_block: u32 = 32 * 1024,
    max_control_frame: u32 = 16 * 1024,
    max_data_event: u32 = 16 * 1024,
    max_blocked_bytes: u32 = 64 * 1024,
};

pub const Error = error{
    InvalidOptions,
    MissingDecoderStream,
    ConnectionClosed,
    WrongRole,
    UnknownStream,
    WrongStream,
    StreamClosed,
    StreamBusy,
    HeadAlreadySent,
    InvalidHead,
    BlockedStreamLimit,
    HeaderBlockTooLarge,
    TooManyStreams,
    MessageTooLarge,
} || Allocator.Error;

pub const RequestEvent = struct {
    stream_id: u62,
    head: head.RequestHead,
    end_stream: bool,
};

pub const ResponseEvent = struct {
    stream_id: u62,
    head: head.ResponseHead,
    end_stream: bool,
};

pub const DataEvent = struct {
    stream_id: u62,
    /// Borrowed from the session until the next event.
    bytes: []const u8,
    end_stream: bool,
};

pub const TrailersEvent = struct {
    stream_id: u62,
    headers: Headers,
    end_stream: bool,
};

pub const ResetEvent = struct {
    stream_id: u62,
    code: u64,
    origin: Origin,
};

pub const GoAwayEvent = struct {
    id: u62,
};

pub const ConnectionErrorEvent = struct {
    code: error_code.Code,
};

pub const StreamErrorEvent = struct {
    stream_id: u62,
    code: error_code.Code,
};

pub const Event = union(enum) {
    request: RequestEvent,
    response: ResponseEvent,
    data: DataEvent,
    trailers: TrailersEvent,
    reset: ResetEvent,
    goaway: GoAwayEvent,
    settings: settings.Values,
    connection_error: ConnectionErrorEvent,
    stream_error: StreamErrorEvent,
    discard_stream: u62,
};

pub const Write = struct {
    stream_id: u62,
    /// Borrowed until `release`.
    bytes: []const u8,
    fin: bool,
};

pub const Action = union(enum) {
    write: Write,
    reset: struct { stream_id: u62, code: u64 },
    stop_sending: struct { stream_id: u62, code: u64 },
    close: u64,
};

const Queued = union(enum) {
    write: struct {
        stream_id: u62,
        /// Owned until `release` or `discardWrites`.
        bytes: []u8,
        /// Bytes already accepted by the transport after a defer.
        sent: usize,
        fin: bool,
    },
    reset: struct { stream_id: u62, code: u64 },
    stop_sending: struct { stream_id: u62, code: u64 },
    close: u64,
};

fn queuedStreamId(action: Queued) ?u62 {
    return switch (action) {
        .write => |write| write.stream_id,
        .reset => |reset| reset.stream_id,
        .stop_sending => |stop| stop.stream_id,
        .close => null,
    };
}

const Kind = enum {
    request,
    control,
    encoder,
    decoder,
    push,
    unknown,
};

const Stream = struct {
    id: u62,
    kind: Kind,
    local: bool,
    /// The peer's unidirectional stream type has been parsed.
    typed: bool,
    /// An unknown unidirectional stream type: every later byte is dropped
    /// until the caller forgets the stream. A tombstone, not a live stream.
    discarded: bool,
    reader: frame.Reader,
    assembly: []u8,
    assembly_len: usize,
    head_seen: bool,
    trailers_seen: bool,
    local_head: bool,
    remote_closed: bool,
    local_closed: bool,
    /// A field section held until its Required Insert Count arrives.
    held: ?[]u8,
    held_ric: u64,
    held_trailers: bool,
    dynamic: bool,
    /// The bytes that arrived behind a held field section. Nothing after the
    /// section can be read before it, so they wait here and `nextEvent` parses
    /// them once it decodes.
    deferred: []u8,
    deferred_len: usize,
    /// The peer closed its half while bytes or a section were still waiting.
    deferred_fin: bool,
};

const State = enum { open, closed };

pub const Session = struct {
    options: Options,
    state: State,
    streams: std.AutoHashMapUnmanaged(u62, Stream),
    local_settings: settings.Values,
    peer_settings: settings.Values,
    qpack_storage: qpack.TableStorage,
    decoder: qpack.Decoder,
    encoder: qpack.Encoder,
    encoder_storage: ?qpack.TableStorage,
    encoder_pending: ?[]u8,
    control_state: control.Control,
    peer_control: ?u62,
    peer_encoder: ?u62,
    peer_decoder: ?u62,
    goaway_received: ?u62,
    goaway_sent: bool,

    field_headers: []Header,
    field_bytes: []u8,
    data_buf: []u8,
    send_block: []u8,
    send_frame: []u8,
    qpack_scratch: []u8,

    event: ?Event,
    out_queued: std.ArrayList(Queued),
    out_pos: usize,
    blocked_streams: u32,

    pub fn init(allocator: Allocator, options: Options) Error!Session {
        try validate(options);

        const field_bytes = try allocator.alloc(
            u8,
            options.max_field_section_size orelse options.max_in_header_block,
        );
        errdefer allocator.free(field_bytes);
        const field_headers = try allocator.alloc(Header, options.max_fields);
        errdefer allocator.free(field_headers);
        const data_buf = try allocator.alloc(u8, options.max_data_event);
        errdefer allocator.free(data_buf);
        const send_block = try allocator.alloc(u8, options.max_in_header_block);
        errdefer allocator.free(send_block);
        const send_frame = try allocator.alloc(u8, options.max_in_header_block + 16);
        errdefer allocator.free(send_frame);
        const qpack_scratch = try allocator.alloc(u8, options.max_in_header_block);
        errdefer allocator.free(qpack_scratch);

        const storage = qpack.TableStorage.init(
            allocator,
            options.qpack_max_table_capacity,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidOptions,
        };

        var self: Session = .{
            .options = options,
            .state = .open,
            .streams = .empty,
            .local_settings = .{
                .qpack_max_table_capacity = options.qpack_max_table_capacity,
                .max_field_section_size = if (options.max_field_section_size) |max|
                    @as(u62, max)
                else
                    null,
                .qpack_blocked_streams = options.qpack_blocked_streams,
            },
            .peer_settings = .zero(),
            .qpack_storage = storage,
            .decoder = .init(storage),
            .encoder = .init(),
            .encoder_storage = null,
            .encoder_pending = null,
            .control_state = .init(options.role),
            .peer_control = null,
            .peer_encoder = null,
            .peer_decoder = null,
            .goaway_received = null,
            .goaway_sent = false,
            .field_headers = field_headers,
            .field_bytes = field_bytes,
            .data_buf = data_buf,
            .send_block = send_block,
            .send_frame = send_frame,
            .qpack_scratch = qpack_scratch,
            .event = null,
            .out_queued = .empty,
            .out_pos = 0,
            .blocked_streams = 0,
        };
        // The array errdefers above own their allocations until `self`
        // returns. This block owns the map, the queue, and the QPACK blob
        // only if a later step fails.
        errdefer {
            var streams = self.streams.valueIterator();
            while (streams.next()) |stream| {
                if (stream.assembly.len != 0) allocator.free(stream.assembly);
                if (stream.held) |held| allocator.free(held);
                if (stream.deferred.len != 0) allocator.free(stream.deferred);
            }
            self.streams.deinit(allocator);
            self.qpack_storage.deinit(allocator);
            if (self.encoder_storage) |*encoder_blob| encoder_blob.deinit(allocator);
            if (self.encoder_pending) |pending| allocator.free(pending);
            for (self.out_queued.items[self.out_pos..]) |action| {
                if (action == .write) allocator.free(action.write.bytes);
            }
            self.out_queued.deinit(allocator);
        }

        if (options.encoder_stream != null) {
            const encoder_storage = qpack.TableStorage.init(
                allocator,
                options.qpack_max_table_capacity,
            ) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidOptions,
            };
            self.encoder_storage = encoder_storage;
            self.encoder_pending = try allocator.alloc(u8, options.max_in_header_block);
            self.encoder = .initDynamic(encoder_storage, self.encoder_pending.?);
        }

        try self.addLocal(allocator, options.control_stream, .control);
        try self.queueType(allocator, options.control_stream, 0x00);
        try self.queueSettings(allocator);
        if (options.encoder_stream) |id| {
            try self.addLocal(allocator, id, .encoder);
            try self.queueType(allocator, id, 0x02);
        }
        if (options.decoder_stream) |id| {
            try self.addLocal(allocator, id, .decoder);
            try self.queueType(allocator, id, 0x03);
        }
        return self;
    }

    pub fn deinit(self: *Session, allocator: Allocator) void {
        var it = self.streams.valueIterator();
        while (it.next()) |stream| {
            if (stream.assembly.len != 0) allocator.free(stream.assembly);
            if (stream.held) |held| allocator.free(held);
            if (stream.deferred.len != 0) allocator.free(stream.deferred);
        }
        self.streams.deinit(allocator);
        self.qpack_storage.deinit(allocator);
        if (self.encoder_storage) |*encoder_blob| encoder_blob.deinit(allocator);
        if (self.encoder_pending) |pending| allocator.free(pending);
        for (self.out_queued.items[self.out_pos..]) |action| {
            if (action == .write) allocator.free(action.write.bytes);
        }
        self.out_queued.deinit(allocator);
        allocator.free(self.field_headers);
        allocator.free(self.field_bytes);
        allocator.free(self.data_buf);
        allocator.free(self.send_block);
        allocator.free(self.send_frame);
        allocator.free(self.qpack_scratch);
        self.* = undefined;
    }

    pub fn isClosed(self: *const Session) bool {
        return self.state == .closed;
    }

    pub fn hasPendingOutput(self: *const Session) bool {
        return self.out_pos < self.out_queued.items.len;
    }

    pub fn hasPendingWrite(self: *const Session, stream_id: u62) bool {
        for (self.out_queued.items[self.out_pos..]) |action| {
            switch (action) {
                .write => |write| if (write.stream_id == stream_id) return true,
                else => {},
            }
        }
        return false;
    }

    pub fn pendingActionCount(self: *const Session) usize {
        return self.out_queued.items.len - self.out_pos;
    }

    /// The next outbound action. The bytes of a write are valid until
    /// `release`. The caller must process actions in order.
    pub fn nextAction(self: *Session) ?Action {
        if (self.out_pos == self.out_queued.items.len) return null;
        return switch (self.out_queued.items[self.out_pos]) {
            .write => |w| .{ .write = .{
                .stream_id = w.stream_id,
                .bytes = w.bytes[w.sent..],
                .fin = w.fin,
            } },
            .reset => |r| .{ .reset = .{ .stream_id = r.stream_id, .code = r.code } },
            .stop_sending => |s| .{ .stop_sending = .{
                .stream_id = s.stream_id,
                .code = s.code,
            } },
            .close => |code| .{ .close = code },
        };
    }

    /// Move this stream's pending actions behind the other streams after the
    /// transport accepted `offset` more bytes. Their relative order stays
    /// intact, so DATA cannot move behind its own FIN.
    pub fn deferWrite(self: *Session, offset: usize) void {
        assert(self.out_pos < self.out_queued.items.len);
        const stream_id = self.out_queued.items[self.out_pos].write.stream_id;
        self.out_queued.items[self.out_pos].write.sent += offset;
        assert(self.out_queued.items[self.out_pos].write.sent <=
            self.out_queued.items[self.out_pos].write.bytes.len);

        // Stable partition: other streams first, this stream's suffix last.
        var destination = self.out_pos;
        while (destination < self.out_queued.items.len) : (destination += 1) {
            var source = destination;
            while (source < self.out_queued.items.len) : (source += 1) {
                if (queuedStreamId(self.out_queued.items[source]) != stream_id) break;
            }
            if (source == self.out_queued.items.len) break;
            const action = self.out_queued.items[source];
            var index = source;
            while (index > destination) : (index -= 1) {
                self.out_queued.items[index] = self.out_queued.items[index - 1];
            }
            self.out_queued.items[destination] = action;
        }
    }

    pub fn release(self: *Session, allocator: Allocator) void {
        if (self.out_pos == self.out_queued.items.len) return;
        const action = self.out_queued.items[self.out_pos];
        if (action == .write) allocator.free(action.write.bytes);
        self.out_pos += 1;
        const remaining = self.out_queued.items.len - self.out_pos;
        @memmove(
            self.out_queued.items[0..remaining],
            self.out_queued.items[self.out_pos..],
        );
        self.out_queued.shrinkRetainingCapacity(remaining);
        self.out_pos = 0;
    }

    /// Feed bytes from one QUIC stream. Returns the prefix consumed. Zero
    /// means the session needs the caller to consume the pending event first,
    /// or that a stream type varint is still partial.
    pub fn receive(
        self: *Session,
        allocator: Allocator,
        stream_id: u62,
        bytes: []const u8,
        fin: bool,
    ) usize {
        if (self.state == .closed or self.event != null) return 0;
        return self.process(allocator, stream_id, bytes, fin) catch |err| {
            switch (err) {
                error.ConnectionClosed => return 0,
                error.OutOfMemory => @panic("h3 session allocation failed"),
                else => {
                    _ = self.connectionError(allocator, .internal_error);
                    return 0;
                },
            }
        };
    }

    pub fn nextEvent(self: *Session, allocator: Allocator) Error!?Event {
        if (self.event) |event| {
            self.event = null;
            return event;
        }
        if (self.state == .closed) return null;

        // A held field section may have become decodable.
        var it = self.streams.valueIterator();
        while (it.next()) |stream| {
            const held = stream.held orelse continue;
            if (self.decoder.table.insert_count < stream.held_ric) continue;

            const held_trailers = stream.held_trailers;
            const block = held;
            stream.held = null;
            self.blocked_streams -= 1;
            defer allocator.free(block);

            // The FIN that arrived with the section belongs to the event.
            const at_end = stream.deferred_fin and stream.deferred_len == 0;
            if (try self.decodeSection(allocator, stream, block, held_trailers)) |event| {
                var decoded = event;
                if (at_end) {
                    stream.deferred_fin = false;
                    stream.remote_closed = true;
                    self.setEndStream(&decoded);
                }
                // Returned, not queued: this call is the caller's hand-off.
                return decoded;
            }
            // The section failed head validation and queued its stream error;
            // nothing else on that stream can be consumed now.
            if (self.event != null) break;
        }

        // A section that failed to validate queued its stream error.
        if (self.event) |event| {
            self.event = null;
            return event;
        }

        // A stream whose section decoded can read the bytes that waited.
        var waiting = self.streams.valueIterator();
        while (waiting.next()) |stream| {
            if (stream.held != null) continue;
            if (stream.deferred_len == 0 and !stream.deferred_fin) continue;
            if (stream.remote_closed) continue;

            self.replayDeferred(allocator, stream) catch |err| switch (err) {
                error.OutOfMemory => @panic("h3 session allocation failed"),
                error.ConnectionClosed => {},
                else => _ = self.connectionError(allocator, .internal_error),
            };
            if (self.event) |event| {
                self.event = null;
                return event;
            }
            if (self.state == .closed) return null;
        }
        return null;
    }

    fn process(
        self: *Session,
        allocator: Allocator,
        stream_id: u62,
        bytes: []const u8,
        fin: bool,
    ) Error!usize {
        const entry = try self.streams.getOrPut(allocator, stream_id);
        if (!entry.found_existing) {
            entry.value_ptr.* = .{
                .id = stream_id,
                .kind = if (stream_id & 0x2 == 0) .request else .unknown,
                .local = false,
                .typed = stream_id & 0x2 == 0,
                .discarded = false,
                .reader = frame.Reader.init(),
                .assembly = &.{},
                .assembly_len = 0,
                .head_seen = false,
                .trailers_seen = false,
                .local_head = false,
                .remote_closed = false,
                .local_closed = false,
                .held = null,
                .held_ric = 0,
                .held_trailers = false,
                .dynamic = false,
                .deferred = &.{},
                .deferred_len = 0,
                .deferred_fin = false,
            };
        }
        const stream = entry.value_ptr;

        // The type byte of an unknown unidirectional stream is the only
        // payload the session interprets. The rest of that stream, including
        // a byte that would look like another stream type, is dropped.
        if (stream.discarded) return bytes.len;

        if (stream.local and stream.kind != .request) return error.WrongStream;
        if (stream.remote_closed and bytes.len != 0) return error.StreamClosed;

        // A server-initiated bidirectional stream is not an HTTP/3 stream.
        if (stream_id & 0x2 == 0 and stream_id & 0x1 == 1) {
            return self.fail(allocator, .stream_creation_error);
        }

        var cursor: Cursor = .init(bytes);

        if (stream_id & 0x2 != 0 and !stream.typed) {
            const value = varint.decode(&cursor) catch return 0;
            stream.typed = true;
            try self.classify(allocator, stream, value);
            if (stream.kind == .unknown) {
                // The tombstone drops every later byte; the caller forgets it
                // when it closes the QUIC stream, so it does not live for the
                // session. Deleting it here would make the next byte of this
                // same stream a new type.
                stream.discarded = true;
                self.event = .{ .discard_stream = stream_id };
                return cursor.pos;
            }
        }

        switch (stream.kind) {
            .request => try self.processRequest(allocator, stream, &cursor, fin),
            .control => try self.processFrames(allocator, stream, &cursor, fin),
            .encoder => try self.processEncoder(allocator, stream, &cursor),
            .decoder => try self.processDecoder(allocator, stream, &cursor),
            .push, .unknown => return cursor.pos,
        }

        if (fin) try self.onFin(allocator, stream, &cursor);
        return cursor.pos;
    }

    fn classify(self: *Session, allocator: Allocator, stream: *Stream, value: u62) Error!void {
        const known = control.streamType(value) orelse {
            stream.kind = .unknown;
            return;
        };
        switch (known) {
            .control => {
                if (self.peer_control != null) return self.fail(allocator, .stream_creation_error);
                self.peer_control = stream.id;
                stream.kind = .control;
            },
            .encoder => {
                if (self.peer_encoder != null) return self.fail(allocator, .stream_creation_error);
                self.peer_encoder = stream.id;
                stream.kind = .encoder;
            },
            .decoder => {
                if (self.peer_decoder != null) return self.fail(allocator, .stream_creation_error);
                self.peer_decoder = stream.id;
                stream.kind = .decoder;
            },
            .push => {
                if (self.options.role == .client) return self.fail(allocator, .id_error);
                return self.fail(allocator, .stream_creation_error);
            },
        }
    }

    /// Parse a request stream's frames. A held field section owns the stream
    /// until it decodes, so the bytes behind it wait in `stream.deferred`
    /// rather than being read out of order.
    fn processRequest(
        self: *Session,
        allocator: Allocator,
        stream: *Stream,
        cursor: *Cursor,
        fin: bool,
    ) Error!void {
        if (stream.held != null or stream.deferred_len != 0 or stream.deferred_fin) {
            try self.deferBytes(allocator, stream, cursor.rest(), fin);
            _ = cursor.skip(cursor.remaining());
            return;
        }

        try self.processFrames(allocator, stream, cursor, fin);
        if (stream.held != null and cursor.remaining() != 0) {
            try self.deferBytes(allocator, stream, cursor.rest(), fin);
            _ = cursor.skip(cursor.remaining());
        }
    }

    /// Keep bytes for a stream that cannot read them yet. The total is bounded
    /// by `Options.max_blocked_bytes`, the same ceiling a held section has.
    fn deferBytes(
        self: *Session,
        allocator: Allocator,
        stream: *Stream,
        bytes: []const u8,
        fin: bool,
    ) Error!void {
        const total = stream.deferred_len + bytes.len;
        if (total > self.options.max_blocked_bytes) return self.fail(allocator, .excessive_load);

        if (bytes.len != 0) {
            if (stream.deferred.len < total) {
                stream.deferred = try allocator.realloc(stream.deferred, total);
            }
            @memcpy(stream.deferred[stream.deferred_len..][0..bytes.len], bytes);
            stream.deferred_len = total;
        }
        if (fin) stream.deferred_fin = true;
    }

    /// Parse what waited behind a held section. Whatever still cannot be read
    /// stays deferred.
    fn replayDeferred(self: *Session, allocator: Allocator, stream: *Stream) Error!void {
        var cursor: Cursor = .init(stream.deferred[0..stream.deferred_len]);
        try self.processFrames(allocator, stream, &cursor, stream.deferred_fin);
        const rest = cursor.rest();
        if (rest.len != 0) {
            @memmove(stream.deferred[0..rest.len], rest);
            stream.deferred_len = rest.len;
        } else {
            stream.deferred_len = 0;
        }

        // The frame that ended at the FIN closed the stream with it.
        if (stream.remote_closed) {
            stream.deferred_fin = false;
            return;
        }

        // A held section again: the FIN waits behind it, as trailers do. And
        // an event owns the stream's bytes until the caller consumes it.
        if (stream.held != null or self.event != null) return;

        // The peer's FIN means no more bytes. A frame that ends short is a
        // frame error, not something to wait for.
        if (stream.deferred_fin and (stream.deferred_len != 0 or stream.reader.header != null)) {
            return self.fail(allocator, .frame_error);
        }

        // The FIN follows every byte it came behind.
        if (stream.deferred_fin) {
            stream.deferred_fin = false;
            try self.finish(allocator, stream);
        }
    }

    fn processFrames(
        self: *Session,
        allocator: Allocator,
        stream: *Stream,
        cursor: *Cursor,
        fin: bool,
    ) Error!void {
        while (true) {
            const chunk = stream.reader.next(cursor) catch |err| switch (err) {
                error.Incomplete => {
                    // §7.1: the declared length is part of the frame, so a
                    // length this endpoint will not buffer is refused when the
                    // header is read. Waiting for payload that never comes lets
                    // a peer hold the connection open for free.
                    if (stream.reader.header) |header| {
                        // Only the frames whose payload this session buffers
                        // have a length worth refusing here: DATA is streamed,
                        // and an unknown type is ignored however long it
                        // declares (§7.2.8).
                        const assembles = switch (header.frame_type) {
                            .headers => stream.kind != .control,
                            .settings,
                            .goaway,
                            .cancel_push,
                            .max_push_id,
                            .push_promise,
                            => stream.kind == .control,
                            else => false,
                        };
                        const limit: u62 = if (stream.kind == .control)
                            self.options.max_control_frame
                        else
                            self.options.max_in_header_block;
                        if (assembles and header.length > limit) {
                            return self.fail(allocator, .excessive_load);
                        }
                    }
                    return;
                },
                error.Reserved => return self.fail(allocator, .frame_unexpected),
                else => return self.fail(allocator, .frame_error),
            };
            try self.onChunk(allocator, stream, chunk, cursor, fin);
            if (self.event != null or stream.held != null) return;
        }
    }

    fn onChunk(
        self: *Session,
        allocator: Allocator,
        stream: *Stream,
        chunk: frame.Chunk,
        cursor: *Cursor,
        fin: bool,
    ) Error!void {
        switch (chunk.header.frame_type) {
            .data => {
                if (stream.kind != .request) return self.fail(allocator, .frame_unexpected);
                if (!stream.head_seen or stream.trailers_seen) {
                    return self.fail(allocator, .frame_unexpected);
                }
                if (chunk.payload.len > self.data_buf.len) {
                    return self.fail(allocator, .excessive_load);
                }
                @memcpy(self.data_buf[0..chunk.payload.len], chunk.payload);
                const end_stream = chunk.end and cursor.atEnd() and fin;
                self.event = .{ .data = .{
                    .stream_id = stream.id,
                    .bytes = self.data_buf[0..chunk.payload.len],
                    .end_stream = end_stream,
                } };
                if (end_stream) stream.remote_closed = true;
            },

            .headers => {
                if (stream.kind != .request) return self.fail(allocator, .frame_unexpected);
                try self.appendAssembly(allocator, stream, chunk.payload);
                if (!chunk.end) return;

                const block = stream.assembly[0..stream.assembly_len];
                const trailers = stream.head_seen;
                stream.assembly_len = 0;
                const at_end = cursor.atEnd() and fin;
                try self.handleHeaders(allocator, stream, block, trailers, at_end);
            },

            .settings, .goaway, .cancel_push, .max_push_id, .push_promise => {
                if (stream.kind != .control) {
                    if (chunk.header.frame_type == .push_promise and
                        self.options.role == .client)
                    {
                        return self.fail(allocator, .id_error);
                    }
                    return self.fail(allocator, .frame_unexpected);
                }
                try self.appendAssembly(allocator, stream, chunk.payload);
                if (!chunk.end) return;

                const payload = stream.assembly[0..stream.assembly_len];
                stream.assembly_len = 0;
                const value = frame.body(chunk.header, payload) catch {
                    return self.fail(allocator, .frame_error);
                };
                try self.onControl(allocator, value);
            },

            else => {
                // An unknown frame type is ignored, whatever its length and
                // whichever stream it is on (RFC 9114 §7.2.8). Nothing reads
                // the payload, so nothing buffers it: `chunk.payload` was
                // already taken from the cursor by the frame reader.
                //
                // The control stream still sees the frame once, at its end,
                // because SETTINGS must be the first frame there (§6.2.1) and
                // only the control state can tell.
                if (stream.kind != .control) return;
                if (!chunk.end) return;
                try self.onControl(allocator, .{ .unknown = .{
                    .frame_type = @backingInt(chunk.header.frame_type),
                    .payload = "",
                } });
            },
        }
    }

    fn onControl(self: *Session, allocator: Allocator, value: frame.Body) Error!void {
        const event = self.control_state.receive(value) catch |err| switch (err) {
            error.MissingSettings => return self.fail(allocator, .missing_settings),
            error.UnexpectedFrame => return self.fail(allocator, .frame_unexpected),
            error.IdError => return self.fail(allocator, .id_error),
            error.SettingsError => return self.fail(allocator, .settings_error),
        };
        if (event) |e| switch (e) {
            .settings => |values| {
                self.peer_settings = values;
                self.configureEncoder(allocator) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return self.fail(allocator, .internal_error),
                };
                self.event = .{ .settings = values };
            },
            .goaway => |id| {
                self.goaway_received = id;
                self.event = .{ .goaway = .{ .id = id } };
            },
            .max_push_id => {},
        };
    }

    fn handleHeaders(
        self: *Session,
        allocator: Allocator,
        stream: *Stream,
        block: []const u8,
        trailers: bool,
        at_end: bool,
    ) Error!void {
        const maybe_event = try self.decodeSection(allocator, stream, block, trailers);
        var event = maybe_event orelse return;
        if (at_end) {
            stream.remote_closed = true;
            self.setEndStream(&event);
        }
        self.event = event;
    }

    fn decodeSection(
        self: *Session,
        allocator: Allocator,
        stream: *Stream,
        block: []const u8,
        trailers: bool,
    ) Error!?Event {
        const result = self.decoder.decode(block, self.field_headers, self.field_bytes) catch {
            return self.fail(allocator, .qpack_decompression_failed);
        };

        switch (result) {
            .blocked => |blocked| {
                if (stream.held != null) return error.InvalidHead;
                if (self.blocked_streams >= self.options.qpack_blocked_streams) {
                    return self.fail(allocator, .qpack_decompression_failed);
                }
                if (block.len > self.options.max_blocked_bytes) {
                    return self.fail(allocator, .qpack_decompression_failed);
                }
                const copy = try allocator.dupe(u8, block);
                stream.held = copy;
                stream.held_ric = blocked.required_insert_count;
                stream.held_trailers = trailers;
                // The peer's encoder is holding these entries for this
                // section. If the stream dies before it decodes, the decoder
                // owes it a Stream Cancellation.
                stream.dynamic = true;
                self.blocked_streams += 1;
                return null;
            },
            .fields => |fields| {
                if (fields.required_insert_count != 0) {
                    stream.dynamic = true;
                    try self.queueAck(allocator, stream.id);
                }

                if (trailers) {
                    const validated = head.trailers(fields.headers) catch {
                        _ = self.streamError(allocator, stream.id, .message_error);
                        return null;
                    };
                    stream.trailers_seen = true;
                    return .{ .trailers = .{
                        .stream_id = stream.id,
                        .headers = validated,
                        .end_stream = false,
                    } };
                }

                if (stream.head_seen) {
                    _ = self.streamError(allocator, stream.id, .message_error);
                    return null;
                }

                stream.head_seen = true;
                if (self.options.role == .server) {
                    const request = head.request(fields.headers) catch {
                        _ = self.streamError(allocator, stream.id, .message_error);
                        return null;
                    };
                    return .{ .request = .{
                        .stream_id = stream.id,
                        .head = request,
                        .end_stream = false,
                    } };
                }
                const response = head.response(fields.headers) catch {
                    _ = self.streamError(allocator, stream.id, .message_error);
                    return null;
                };
                return .{ .response = .{
                    .stream_id = stream.id,
                    .head = response,
                    .end_stream = false,
                } };
            },
        }
    }

    fn setEndStream(self: *Session, event: *Event) void {
        _ = self;
        switch (event.*) {
            .request => |*e| e.end_stream = true,
            .response => |*e| e.end_stream = true,
            .data => |*e| e.end_stream = true,
            .trailers => |*e| e.end_stream = true,
            else => {},
        }
    }

    fn onFin(self: *Session, allocator: Allocator, stream: *Stream, cursor: *Cursor) Error!void {
        if (!cursor.atEnd()) return;
        if (stream.remote_closed) return;
        // The FIN lands after the held section and the bytes behind it.
        if (stream.held != null or stream.deferred_len != 0) {
            stream.deferred_fin = true;
            return;
        }
        try self.finish(allocator, stream);
    }

    /// Close the remote half of a stream whose bytes are all read.
    fn finish(self: *Session, allocator: Allocator, stream: *Stream) Error!void {
        if (stream.remote_closed) return;
        if (stream.kind == .control) return self.fail(allocator, .closed_critical_stream);
        if (stream.kind == .encoder) return self.fail(allocator, .closed_critical_stream);
        if (stream.kind == .decoder) return self.fail(allocator, .closed_critical_stream);
        stream.remote_closed = true;
        if (stream.kind == .request and self.event == null) {
            self.event = .{ .data = .{
                .stream_id = stream.id,
                .bytes = "",
                .end_stream = true,
            } };
        }
    }

    fn appendAssembly(
        self: *Session,
        allocator: Allocator,
        stream: *Stream,
        bytes: []const u8,
    ) Error!void {
        const total = stream.assembly_len + bytes.len;
        const limit = if (stream.kind == .control)
            self.options.max_control_frame
        else
            self.options.max_in_header_block;
        if (total > limit) return self.fail(allocator, .excessive_load);

        if (stream.assembly.len < total) {
            // `realloc` keeps the bytes already assembled: a payload that
            // arrives in more than one run is assembled across calls, and the
            // earlier runs stay in the front of the buffer.
            stream.assembly = try allocator.realloc(stream.assembly, total);
        }
        @memcpy(stream.assembly[stream.assembly_len..][0..bytes.len], bytes);
        stream.assembly_len = total;
    }

    fn processEncoder(
        self: *Session,
        allocator: Allocator,
        stream: *Stream,
        cursor: *Cursor,
    ) Error!void {
        // Buffer the bytes so an instruction split across reads parses once.
        if (cursor.remaining() != 0) {
            try self.appendAssembly(allocator, stream, cursor.rest());
            _ = cursor.skip(cursor.remaining());
        }

        var at: Cursor = .init(stream.assembly[0..stream.assembly_len]);
        while (!at.atEnd()) {
            const before = at;
            const instruction = encoder_stream.parse(
                &at,
                self.field_bytes,
            ) catch |err| switch (err) {
                error.Truncated => {
                    at = before;
                    break;
                },
                else => return self.fail(allocator, .qpack_encoder_stream_error),
            };
            encoder_stream.apply(
                instruction,
                &self.decoder.table,
                self.qpack_scratch,
            ) catch {
                return self.fail(allocator, .qpack_encoder_stream_error);
            };
            switch (instruction) {
                .set_capacity => {},
                // The peer's encoder may reference an entry only after this
                // increment reaches it (RFC 9204 §4.4.3).
                .insert_name_ref, .insert_literal, .duplicate => {
                    try self.queueDecoderIncrement(allocator, 1);
                },
            }
        }
        const rest = at.rest();
        if (rest.len != 0) {
            @memmove(stream.assembly[0..rest.len], rest);
        }
        stream.assembly_len = rest.len;
    }

    /// Configure the encoder from the peer's SETTINGS: the advertised maximum
    /// is the peer's limit on our table, and our local setting is the memory
    /// budget. The Set Dynamic Table Capacity instruction goes out at once so
    /// the table can grow before the first response.
    fn configureEncoder(self: *Session, allocator: Allocator) Error!void {
        const storage = if (self.encoder_storage) |*s| s else return;
        if (self.options.encoder_stream == null) return;

        const peer_max = self.peer_settings.qpack_max_table_capacity;
        self.encoder.setMaxTableCapacity(peer_max);
        // The peer's limit on sections that arrive blocked (RFC 9204 §2.1.2).
        self.encoder.setBlockedStreams(self.peer_settings.qpack_blocked_streams);

        const capacity: usize = @intCast(@min(
            peer_max,
            @as(u62, @intCast(storage.max_size)),
        ));
        if (capacity == 0) return;
        self.encoder.setCapacity(capacity) catch return error.InvalidOptions;
        try self.flushEncoder(allocator);
    }

    /// Move the encoder's pending instructions onto the encoder stream.
    fn flushEncoder(self: *Session, allocator: Allocator) Error!void {
        const instructions = self.encoder.pendingInstructions();
        if (instructions.len == 0) return;
        const id = self.options.encoder_stream orelse return error.InvalidOptions;
        try self.queueWrite(allocator, id, instructions, false);
        self.encoder.clearPending();
    }

    fn processDecoder(
        self: *Session,
        allocator: Allocator,
        stream: *Stream,
        cursor: *Cursor,
    ) Error!void {
        // Buffer the bytes so an instruction split across reads parses once.
        if (cursor.remaining() != 0) {
            try self.appendAssembly(allocator, stream, cursor.rest());
            _ = cursor.skip(cursor.remaining());
        }

        var at: Cursor = .init(stream.assembly[0..stream.assembly_len]);
        while (!at.atEnd()) {
            const before = at;
            const instruction = decoder_stream.parse(&at) catch |err| switch (err) {
                error.Truncated => {
                    at = before;
                    break;
                },
                else => return self.fail(allocator, .qpack_decoder_stream_error),
            };
            switch (instruction) {
                .insert_count_increment => |increment| {
                    self.encoder.acknowledge(increment) catch {
                        return self.fail(allocator, .qpack_decoder_stream_error);
                    };
                },
                .section_ack => |stream_id| {
                    self.encoder.acknowledgeSection(stream_id) catch {
                        return self.fail(allocator, .qpack_decoder_stream_error);
                    };
                },
                .stream_cancel => |stream_id| self.encoder.cancelSection(stream_id),
            }
        }
        const rest = at.rest();
        if (rest.len != 0) {
            @memmove(stream.assembly[0..rest.len], rest);
        }
        stream.assembly_len = rest.len;
    }

    /// Abandon what a dead stream still waits on: the held field section, the
    /// frames behind it, and its FIN. When the stream referenced the dynamic
    /// table, the peer's encoder holds those entries until a Stream
    /// Cancellation (RFC 9204 §4.4.2), so queue one. `dynamic` is cleared, so
    /// the second death of a stream sends nothing.
    fn abandon(self: *Session, allocator: Allocator, stream: *Stream) void {
        if (stream.held) |held| {
            allocator.free(held);
            stream.held = null;
            if (self.blocked_streams > 0) self.blocked_streams -= 1;
        }
        if (stream.deferred.len != 0) {
            allocator.free(stream.deferred);
            stream.deferred = &.{};
        }
        stream.deferred_len = 0;
        stream.deferred_fin = false;

        if (!stream.dynamic) return;
        stream.dynamic = false;
        const id = self.options.decoder_stream orelse return;
        var buf: [8]u8 = undefined;
        const instruction = decoder_stream.write(
            &buf,
            .{ .stream_cancel = stream.id },
        ) catch return;
        self.queueWrite(allocator, id, instruction, false) catch
            @panic("h3 session allocation failed");
    }

    /// Tell the session the peer reset a stream (QUIC RESET_STREAM).
    pub fn reset(self: *Session, allocator: Allocator, stream_id: u62, code: u64) void {
        const stream = self.streams.getPtr(stream_id) orelse return;
        self.abandon(allocator, stream);
        stream.remote_closed = true;
        stream.local_closed = true;
        self.event = .{ .reset = .{
            .stream_id = stream_id,
            .code = code,
            .origin = .remote,
        } };
    }

    /// Remove a request stream that is finished, or an unknown unidirectional
    /// stream that `discard_stream` reported. For a request, both halves are
    /// closed and no field section is held. The control, encoder, and decoder
    /// streams live until the session ends; this refuses them. The caller must
    /// have released every queued action for the stream.
    pub fn forgetStream(self: *Session, allocator: Allocator, stream_id: u62) Error!void {
        const stream = self.streams.get(stream_id) orelse return error.UnknownStream;
        switch (stream.kind) {
            .unknown => if (!stream.discarded) return error.StreamBusy,
            .request => {
                // A held section, or the bytes behind it, still become events.
                if (self.awaitingSection(stream_id)) return error.StreamBusy;
                if (!stream.remote_closed or !stream.local_closed) return error.StreamBusy;
            },
            else => return error.StreamBusy,
        }
        self.removeStream(allocator, stream_id);
    }

    /// Whether the session still holds state for `stream_id`. The driver uses
    /// this to stop feeding a stream that `discard_stream` retired.
    pub fn containsStream(self: *Session, stream_id: u62) bool {
        return self.streams.contains(stream_id);
    }

    /// Whether more request bytes may be fed. A reset closes that side at
    /// once, even while the reset action remains queued.
    pub fn acceptsReceive(self: *Session, stream_id: u62) bool {
        const stream = self.streams.get(stream_id) orelse return false;
        return !stream.remote_closed;
    }

    pub fn isLocalClosed(self: *Session, stream_id: u62) bool {
        const stream = self.streams.get(stream_id) orelse return true;
        return stream.local_closed;
    }

    /// Whether a held field section still owes `stream_id` work: the frames
    /// that arrived behind the section, and its FIN. A driver keeps the stream
    /// open until this is false, because the section can still decode into an
    /// event the caller has not seen.
    pub fn forgetStreamPeek(self: *Session, stream_id: u62) bool {
        const stream = self.streams.get(stream_id) orelse return true;
        return stream.remote_closed and stream.local_closed and !self.awaitingSection(stream_id);
    }

    pub fn awaitingSection(self: *Session, stream_id: u62) bool {
        const stream = self.streams.get(stream_id) orelse return false;
        return stream.held != null or stream.deferred_len != 0 or stream.deferred_fin;
    }

    fn removeStream(self: *Session, allocator: Allocator, stream_id: u62) void {
        const removed = self.streams.fetchRemove(stream_id) orelse return;
        const stream = removed.value;
        if (stream.held) |held| {
            allocator.free(held);
            if (self.blocked_streams > 0) self.blocked_streams -= 1;
        }
        if (stream.assembly.len != 0) allocator.free(stream.assembly);
        if (stream.deferred.len != 0) allocator.free(stream.deferred);
    }

    pub fn submitRequest(
        self: *Session,
        allocator: Allocator,
        stream_id: u62,
        fields: []const Header,
        end_stream: bool,
    ) Error!void {
        if (self.options.role != .client) return error.WrongRole;
        if (self.state == .closed) return error.ConnectionClosed;
        if (stream_id & 0x3 != 0) return error.WrongStream;
        if (self.goaway_received) |id| if (stream_id >= id) return error.ConnectionClosed;

        _ = head.request(.{ .items = fields }) catch return error.InvalidHead;
        try self.queueHeaders(allocator, stream_id, fields, end_stream, false);
    }

    pub fn submitResponse(
        self: *Session,
        allocator: Allocator,
        stream_id: u62,
        fields: []const Header,
        end_stream: bool,
    ) Error!void {
        if (self.options.role != .server) return error.WrongRole;
        if (self.state == .closed) return error.ConnectionClosed;

        const stream = self.streams.getPtr(stream_id) orelse return error.UnknownStream;
        if (!stream.head_seen) return error.InvalidHead;
        if (stream.local_head) return error.HeadAlreadySent;

        _ = head.response(.{ .items = fields }) catch return error.InvalidHead;
        try self.queueHeaders(allocator, stream_id, fields, end_stream, false);
    }

    pub fn submitTrailers(
        self: *Session,
        allocator: Allocator,
        stream_id: u62,
        fields: []const Header,
    ) Error!void {
        if (self.state == .closed) return error.ConnectionClosed;
        const stream = self.streams.getPtr(stream_id) orelse return error.UnknownStream;
        if (!stream.local_head or stream.local_closed) return error.InvalidHead;

        _ = head.trailers(.{ .items = fields }) catch return error.InvalidHead;
        try self.queueHeaders(allocator, stream_id, fields, true, true);
    }

    pub fn submitData(
        self: *Session,
        allocator: Allocator,
        stream_id: u62,
        bytes: []const u8,
        end_stream: bool,
    ) Error!void {
        if (self.state == .closed) return error.ConnectionClosed;
        const stream = self.streams.getPtr(stream_id) orelse return error.UnknownStream;
        if (!stream.local_head or stream.local_closed) return error.InvalidHead;

        const framed = frame.write(self.send_frame, .data, bytes) catch
            return error.MessageTooLarge;
        try self.queueWrite(allocator, stream_id, framed, end_stream);
        if (end_stream) stream.local_closed = true;
    }

    /// End the local response after its last DATA frame. The FIN belongs to
    /// QUIC, so this queues no empty DATA frame.
    pub fn submitEnd(self: *Session, allocator: Allocator, stream_id: u62) Error!void {
        if (self.state == .closed) return error.ConnectionClosed;
        const stream = self.streams.getPtr(stream_id) orelse return error.UnknownStream;
        if (!stream.local_head or stream.local_closed) return error.InvalidHead;
        try self.queueWrite(allocator, stream_id, "", true);
        stream.local_closed = true;
    }

    /// Drop every pending write for a stream before it is reset. Other
    /// actions keep their order. A transport that kept a partial-write offset
    /// must reset that offset too.
    pub fn discardWrites(self: *Session, allocator: Allocator, stream_id: u62) void {
        var queue_len: usize = 0;
        for (self.out_queued.items[self.out_pos..]) |action| {
            if (action == .write and action.write.stream_id == stream_id) {
                allocator.free(action.write.bytes);
                continue;
            }
            self.out_queued.items[queue_len] = action;
            queue_len += 1;
        }
        self.out_queued.shrinkRetainingCapacity(queue_len);
        self.out_pos = 0;
    }

    pub fn submitReset(
        self: *Session,
        allocator: Allocator,
        stream_id: u62,
        code: u64,
    ) Error!void {
        if (self.state == .closed) return error.ConnectionClosed;
        const stream = self.streams.getPtr(stream_id) orelse return error.UnknownStream;
        try self.queueAction(allocator, .{
            .reset = .{ .stream_id = stream_id, .code = code },
        });
        try self.queueAction(allocator, .{
            .stop_sending = .{ .stream_id = stream_id, .code = code },
        });
        // The cancel goes out after the reset it belongs to, and the stream
        // stops waiting on a section that will never be read.
        self.abandon(allocator, stream);
        stream.local_closed = true;
        stream.remote_closed = true;
    }

    pub fn submitGoaway(self: *Session, allocator: Allocator, id: u62) Error!void {
        if (self.state == .closed) return error.ConnectionClosed;
        var payload: [8]u8 = undefined;
        const encoded = varint.encode(&payload, id) catch return error.MessageTooLarge;
        const framed = frame.write(self.send_frame, .goaway, encoded) catch
            return error.MessageTooLarge;
        try self.queueWrite(allocator, self.options.control_stream, framed, false);
        self.goaway_sent = true;
    }

    fn queueHeaders(
        self: *Session,
        allocator: Allocator,
        stream_id: u62,
        fields: []const Header,
        end_stream: bool,
        trailers: bool,
    ) Error!void {
        const block = self.encoder.encodeSection(
            stream_id,
            self.send_block,
            .{ .items = fields },
        ) catch return error.HeaderBlockTooLarge;
        const framed = frame.write(self.send_frame, .headers, block) catch
            return error.HeaderBlockTooLarge;
        try self.queueWrite(allocator, stream_id, framed, end_stream);
        try self.flushEncoder(allocator);

        const entry = try self.streams.getOrPut(allocator, stream_id);
        if (!entry.found_existing) {
            entry.value_ptr.* = .{
                .id = stream_id,
                .kind = .request,
                .local = false,
                .typed = true,
                .discarded = false,
                .reader = frame.Reader.init(),
                .assembly = &.{},
                .assembly_len = 0,
                .head_seen = false,
                .trailers_seen = false,
                .local_head = false,
                .remote_closed = false,
                .local_closed = false,
                .held = null,
                .held_ric = 0,
                .held_trailers = false,
                .dynamic = false,
                .deferred = &.{},
                .deferred_len = 0,
                .deferred_fin = false,
            };
        }
        const stream = entry.value_ptr;
        if (stream.local_head and !trailers) return error.HeadAlreadySent;
        stream.local_head = true;
        if (end_stream) stream.local_closed = true;
    }

    fn queueType(self: *Session, allocator: Allocator, stream_id: u62, value: u8) Error!void {
        try self.queueWrite(allocator, stream_id, &.{value}, false);
    }

    fn queueSettings(self: *Session, allocator: Allocator) Error!void {
        var payload: [32]u8 = undefined;
        const settings_payload = settings.write(&payload, self.local_settings) catch
            return error.InvalidOptions;
        const framed = frame.write(self.send_frame, .settings, settings_payload) catch
            return error.InvalidOptions;
        try self.queueWrite(allocator, self.options.control_stream, framed, false);
    }

    fn queueDecoderIncrement(
        self: *Session,
        allocator: Allocator,
        count: u62,
    ) Error!void {
        const id = self.options.decoder_stream orelse return error.MissingDecoderStream;
        var buf: [8]u8 = undefined;
        const instruction = decoder_stream.write(
            &buf,
            .{ .insert_count_increment = count },
        ) catch return error.MessageTooLarge;
        try self.queueWrite(allocator, id, instruction, false);
    }

    fn queueAck(self: *Session, allocator: Allocator, stream_id: u62) Error!void {
        const id = self.options.decoder_stream orelse return error.MissingDecoderStream;
        var buf: [8]u8 = undefined;
        const instruction = decoder_stream.write(
            &buf,
            .{ .section_ack = stream_id },
        ) catch return error.MessageTooLarge;
        try self.queueWrite(allocator, id, instruction, false);
    }

    fn queueWrite(
        self: *Session,
        allocator: Allocator,
        stream_id: u62,
        bytes: []const u8,
        fin: bool,
    ) Error!void {
        const owned = try allocator.dupe(u8, bytes);
        errdefer allocator.free(owned);
        try self.out_queued.append(allocator, .{ .write = .{
            .stream_id = stream_id,
            .bytes = owned,
            .sent = 0,
            .fin = fin,
        } });
    }

    fn queueAction(self: *Session, allocator: Allocator, action: Queued) Error!void {
        try self.out_queued.append(allocator, action);
    }

    fn addLocal(self: *Session, allocator: Allocator, id: u62, kind: Kind) Error!void {
        if (self.streams.count() >= self.options.max_streams) return error.TooManyStreams;
        try self.streams.put(allocator, id, .{
            .id = id,
            .kind = kind,
            .local = true,
            .typed = true,
            .discarded = false,
            .reader = frame.Reader.init(),
            .assembly = &.{},
            .assembly_len = 0,
            .head_seen = false,
            .trailers_seen = false,
            .local_head = false,
            .remote_closed = false,
            .local_closed = false,
            .held = null,
            .held_ric = 0,
            .held_trailers = false,
            .dynamic = false,
            .deferred = &.{},
            .deferred_len = 0,
            .deferred_fin = false,
        });
    }

    fn fail(self: *Session, allocator: Allocator, code: error_code.Code) Error {
        _ = self.connectionError(allocator, code);
        return error.ConnectionClosed;
    }

    fn connectionError(self: *Session, allocator: Allocator, code: error_code.Code) usize {
        if (self.state == .closed) return 0;
        self.state = .closed;
        self.queueAction(allocator, .{ .close = @backingInt(code) }) catch
            @panic("h3 session allocation failed");
        self.event = .{ .connection_error = .{ .code = code } };
        return 0;
    }

    fn streamError(
        self: *Session,
        allocator: Allocator,
        stream_id: u62,
        code: error_code.Code,
    ) usize {
        const value = @backingInt(code);
        self.queueAction(allocator, .{
            .reset = .{ .stream_id = stream_id, .code = value },
        }) catch @panic("h3 session allocation failed");
        self.queueAction(allocator, .{
            .stop_sending = .{ .stream_id = stream_id, .code = value },
        }) catch @panic("h3 session allocation failed");
        // Both directions end here. What waited behind the section must not
        // surface as a data event or as a connection-wide frame error.
        if (self.streams.getPtr(stream_id)) |stream| {
            self.abandon(allocator, stream);
            stream.local_closed = true;
            stream.remote_closed = true;
        }
        self.event = .{ .stream_error = .{ .stream_id = stream_id, .code = code } };
        return 0;
    }
};

fn validate(options: Options) Error!void {
    if (options.qpack_max_table_capacity != 0 and options.decoder_stream == null) {
        return error.MissingDecoderStream;
    }
    if (options.max_field_section_size) |max| {
        if (max == 0) return error.InvalidOptions;
    }
    if (options.max_in_header_block == 0 or options.max_fields == 0) {
        return error.InvalidOptions;
    }
}

test "a client and server exchange a request and a response" {
    var client: Session = try .init(testing.allocator, .{
        .role = .client,
        .control_stream = 2,
        .decoder_stream = 6,
    });
    defer client.deinit(testing.allocator);
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);

    try initSettings(testing.allocator, &client, &server);
    try initSettings(testing.allocator, &server, &client);

    try client.submitRequest(testing.allocator, 0, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "example.com" },
        .{ .name = ":path", .value = "/" },
        .{ .name = "accept", .value = "*/*" },
    }, true);
    try pumpOne(testing.allocator, &client, &server);

    const request = (try server.nextEvent(testing.allocator)).?.request;
    try testing.expectEqual(@as(u62, 0), request.stream_id);
    try testing.expectEqualStrings("/", request.head.path.?);
    try testing.expect(request.end_stream);

    try server.submitResponse(testing.allocator, 0, &.{
        .{ .name = ":status", .value = "200" },
        .{ .name = "content-type", .value = "text/plain" },
    }, true);
    try pumpOne(testing.allocator, &server, &client);

    const response = (try client.nextEvent(testing.allocator)).?.response;
    try testing.expectEqual(@as(u16, 200), response.head.status.code());
    try testing.expect(response.end_stream);
}

test "a payload split across two receives keeps its prefix" {
    var client: Session = try .init(testing.allocator, .{
        .role = .client,
        .control_stream = 2,
        .decoder_stream = 6,
    });
    defer client.deinit(testing.allocator);
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);

    try initSettings(testing.allocator, &client, &server);
    try initSettings(testing.allocator, &server, &client);

    try client.submitRequest(testing.allocator, 0, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "example.com" },
        .{ .name = ":path", .value = "/split-across-reads" },
    }, true);

    // Cut inside the HEADERS payload, past the frame header, so the block is
    // assembled from two runs of bytes.
    const write = client.nextAction().?.write;
    const cut = write.bytes.len / 2;
    try testing.expect(cut > 4);
    try testing.expect(cut < write.bytes.len);
    try testing.expectEqual(
        cut,
        server.receive(testing.allocator, write.stream_id, write.bytes[0..cut], false),
    );
    try testing.expectEqual(
        write.bytes.len - cut,
        server.receive(testing.allocator, write.stream_id, write.bytes[cut..], write.fin),
    );
    client.release(testing.allocator);

    const request = (try server.nextEvent(testing.allocator)).?.request;
    try testing.expectEqual(@as(u62, 0), request.stream_id);
    try testing.expectEqualStrings("/split-across-reads", request.head.path.?);
    try testing.expect(request.end_stream);
}

test "an increment past what the encoder sent closes the connection" {
    var client: Session = try .init(testing.allocator, .{
        .role = .client,
        .control_stream = 2,
        .decoder_stream = 6,
    });
    defer client.deinit(testing.allocator);
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .encoder_stream = 11,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);

    try initSettings(testing.allocator, &client, &server);

    // The server has inserted nothing, so an increment of one is past what it
    // sent (RFC 9204 §4.4.3).
    _ = server.receive(testing.allocator, 6, &.{0x01}, false);

    try testing.expect(server.isClosed());
    const event = (try server.nextEvent(testing.allocator)).?;
    try testing.expectEqual(
        error_code.Code.qpack_decoder_stream_error,
        event.connection_error.code,
    );
}

test "a zero insert count increment on the peer decoder stream closes the connection" {
    var client: Session = try .init(testing.allocator, .{
        .role = .client,
        .control_stream = 2,
        .decoder_stream = 6,
    });
    defer client.deinit(testing.allocator);
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .encoder_stream = 11,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);

    // Settings first: the session holds other streams until it has them.
    try initSettings(testing.allocator, &client, &server);

    // The client's decoder stream already carried its type byte. An Insert
    // Count Increment of zero is a decoder stream error (RFC 9204 §4.4.3).
    _ = server.receive(testing.allocator, 6, &.{0x00}, false);

    try testing.expect(server.isClosed());
    const event = (try server.nextEvent(testing.allocator)).?;
    try testing.expectEqual(
        error_code.Code.qpack_decoder_stream_error,
        event.connection_error.code,
    );
}

test "an unknown control-stream frame before SETTINGS is still an error" {
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);

    // The peer's control stream announces itself, then sends an unknown frame
    // before SETTINGS. RFC 9114 §6.2.1: SETTINGS must be the first frame, so
    // this is a missing-settings error, not a frame to ignore.
    _ = server.receive(testing.allocator, 2, &.{0x00}, false);
    _ = server.receive(testing.allocator, 2, &.{ 0x21, 0x01, 0x00 }, false);

    try testing.expect(server.isClosed());
    const event = (try server.nextEvent(testing.allocator)).?;
    try testing.expectEqual(
        error_code.Code.missing_settings,
        event.connection_error.code,
    );
}

test "a control frame that declares more than the limit is refused at the header" {
    var client: Session = try .init(testing.allocator, .{
        .role = .client,
        .control_stream = 2,
        .decoder_stream = 6,
    });
    defer client.deinit(testing.allocator);
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);

    try initSettings(testing.allocator, &client, &server);

    // A GOAWAY header declaring a 2^30-byte payload, and none of the payload.
    // RFC 9114 §7.1: the length is refused when it is read, not after the
    // peer fails to send it.
    const header = [_]u8{ 0x07, 0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00 };
    _ = server.receive(testing.allocator, 2, &header, false);

    try testing.expect(server.isClosed());
    const event = (try server.nextEvent(testing.allocator)).?;
    try testing.expectEqual(
        error_code.Code.excessive_load,
        event.connection_error.code,
    );
}

test "an unknown control-stream frame is ignored, not buffered" {
    var client: Session = try .init(testing.allocator, .{
        .role = .client,
        .control_stream = 2,
        .decoder_stream = 6,
    });
    defer client.deinit(testing.allocator);
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);

    // The client's control stream is 2; SETTINGS are on it and processed.
    try initSettings(testing.allocator, &client, &server);

    // An unknown frame type (0x21) whose payload is longer than
    // `max_control_frame`. RFC 9114 §7.2.8: ignore it, whatever its length.
    // The header travels with the first payload bytes, so the frame reader
    // consumes it in a single call (see #54 for what happens otherwise).
    var wire: [5 + 1024]u8 = undefined;
    const header = [_]u8{ 0x21, 0x80, 0x00, 0x40, 0x01 };
    @memcpy(wire[0..5], &header);
    @memset(wire[5..], 0);

    // The first call carries the header and 1024 payload bytes; the rest of
    // the 16385-byte payload follows in 1024-byte pieces.
    _ = server.receive(testing.allocator, 2, &wire, false);
    var zeros: [1024]u8 = @splat(0);
    var remaining: usize = 16385 - 1024;
    while (remaining != 0) {
        const take = @min(zeros.len, remaining);
        _ = server.receive(testing.allocator, 2, zeros[0..take], false);
        remaining -= take;
    }

    try testing.expect(!server.isClosed());
    try testing.expect(try server.nextEvent(testing.allocator) == null);
}

test "a frame header at a read boundary keeps its payload" {
    var client: Session = try .init(testing.allocator, .{
        .role = .client,
        .control_stream = 2,
        .decoder_stream = 6,
    });
    defer client.deinit(testing.allocator);

    // The server's control stream: its type byte, then SETTINGS.
    _ = client.receive(testing.allocator, 3, &.{0x00}, false);
    _ = client.receive(testing.allocator, 3, &.{ 0x04, 0x00 }, false);
    _ = try client.nextEvent(testing.allocator);

    // A GOAWAY whose two-byte header is one read and whose payload is the next.
    // If the payload were skipped as part of the header, this frame would not
    // parse and no connection is refused.
    _ = client.receive(testing.allocator, 3, &.{ 0x07, 0x01 }, false);
    _ = client.receive(testing.allocator, 3, &.{0x00}, false);

    const fields = [_]Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "example.com" },
        .{ .name = ":path", .value = "/" },
    };
    try testing.expectError(
        error.ConnectionClosed,
        client.submitRequest(testing.allocator, 0, &fields, true),
    );
}

/// Drain one write from `from` into `to`, requiring full consumption.
fn pumpOne(allocator: Allocator, from: *Session, to: *Session) !void {
    const action = from.nextAction().?;
    const write = action.write;
    const consumed = to.receive(allocator, write.stream_id, write.bytes, write.fin);
    try testing.expectEqual(write.bytes.len, consumed);
    from.release(allocator);
}

/// Send the type byte, SETTINGS, and the decoder stream type byte, draining
/// the settings event before the last write.
fn initSettings(allocator: Allocator, from: *Session, to: *Session) !void {
    try pumpOne(allocator, from, to); // control stream type
    try pumpOne(allocator, from, to); // SETTINGS

    const event = (try to.nextEvent(allocator)).?;
    try testing.expectEqual(@as(u62, 4096), event.settings.qpack_max_table_capacity);

    try pumpOne(allocator, from, to); // decoder stream type
}

test "DATA frames become data events with the FIN on the last one" {
    var client: Session = try .init(testing.allocator, .{
        .role = .client,
        .control_stream = 2,
        .decoder_stream = 6,
    });
    defer client.deinit(testing.allocator);
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);
    try initSettings(testing.allocator, &client, &server);
    try initSettings(testing.allocator, &server, &client);

    try client.submitRequest(testing.allocator, 0, &.{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "example.com" },
        .{ .name = ":path", .value = "/upload" },
    }, false);
    try pumpOne(testing.allocator, &client, &server);
    const request = (try server.nextEvent(testing.allocator)).?.request;
    try testing.expect(!request.end_stream);

    try client.submitData(testing.allocator, 0, "hello", false);
    try pumpOne(testing.allocator, &client, &server);
    const first = (try server.nextEvent(testing.allocator)).?.data;
    try testing.expectEqualStrings("hello", first.bytes);
    try testing.expect(!first.end_stream);

    try client.submitData(testing.allocator, 0, " world", true);
    try pumpOne(testing.allocator, &client, &server);
    const second = (try server.nextEvent(testing.allocator)).?.data;
    try testing.expectEqualStrings(" world", second.bytes);
    try testing.expect(second.end_stream);
}

test "a trailer section ends the stream" {
    var client: Session = try .init(testing.allocator, .{
        .role = .client,
        .control_stream = 2,
        .decoder_stream = 6,
    });
    defer client.deinit(testing.allocator);
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);
    try initSettings(testing.allocator, &client, &server);
    try initSettings(testing.allocator, &server, &client);

    try client.submitRequest(testing.allocator, 0, &.{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "example.com" },
        .{ .name = ":path", .value = "/upload" },
    }, false);
    try pumpOne(testing.allocator, &client, &server);
    _ = try server.nextEvent(testing.allocator);

    try client.submitData(testing.allocator, 0, "body", false);
    try pumpOne(testing.allocator, &client, &server);
    _ = try server.nextEvent(testing.allocator);

    try client.submitTrailers(testing.allocator, 0, &.{
        .{ .name = "x-check", .value = "done" },
    });
    try pumpOne(testing.allocator, &client, &server);
    const trailers = (try server.nextEvent(testing.allocator)).?.trailers;
    try testing.expectEqual(@as(usize, 1), trailers.headers.items.len);
    try testing.expectEqualStrings("x-check", trailers.headers.items[0].name);
    try testing.expect(trailers.end_stream);
}

test "a blocked field section waits for the encoder stream" {
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);

    // RIC 1, Base 1. :method GET, :scheme https, :authority example.com,
    // then dynamic relative 0, which is :path=/blocked from the insert below.
    const block = [_]u8{
        0x02, 0x00,
        0xd1, 0xd7,
        0x50, 0x0b,
        'e',  'x',
        'a',  'm',
        'p',  'l',
        'e',  '.',
        'c',  'o',
        'm',  0x80,
    };
    var frame_buf: [64]u8 = undefined;
    const framed = try frame.write(&frame_buf, .headers, &block);

    try testing.expectEqual(
        framed.len,
        server.receive(testing.allocator, 0, framed, false),
    );
    try testing.expect((try server.nextEvent(testing.allocator)) == null);

    // Client encoder stream: Set Capacity 220, Insert :path=/blocked.
    const encoder_bytes = [_]u8{
        0x02,
        0x3f,
        0xbd,
        0x01,
        0xc1,
        0x08,
        '/',
        'b',
        'l',
        'o',
        'c',
        'k',
        'e',
        'd',
    };
    try testing.expectEqual(
        encoder_bytes.len,
        server.receive(testing.allocator, 10, &encoder_bytes, false),
    );

    const request = (try server.nextEvent(testing.allocator)).?.request;
    try testing.expectEqual(Method.GET, request.head.method);
    try testing.expectEqualStrings("/blocked", request.head.path.?);
    try testing.expectEqualStrings("example.com", request.head.authority.?);
}

/// A field section that references the insert in `blocked_encoder`, and the
/// encoder stream bytes that fill the table it needs.
const blocked_block = [_]u8{
    0x02, 0x00, 0xd1, 0xd7,
    0x50, 0x0b, 'e',  'x',
    'a',  'm',  'p',  'l',
    'e',  '.',  'c',  'o',
    'm',  0x80,
};
const blocked_encoder = [_]u8{
    0x02, 0x3f, 0xbd, 0x01, 0xc1, 0x08, '/', 'b', 'l', 'o', 'c', 'k', 'e', 'd',
};

test "a frame split behind a held section is not a truncation" {
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);

    // A blocked head, then the first byte of a DATA frame's header: the read
    // ends inside the header, and no FIN follows.
    var bytes: [128]u8 = undefined;
    const framed = try frame.write(&bytes, .headers, &blocked_block);
    const data = try frame.write(bytes[framed.len..], .data, "body");
    const total = framed.len + data.len;
    const cut = framed.len + 1;
    try testing.expectEqual(cut, server.receive(testing.allocator, 0, bytes[0..cut], false));
    try testing.expect(server.awaitingSection(0));

    // The insert arrives and the head decodes. The DATA frame is still
    // incomplete, and no FIN has come: that is a frame to wait for, not a
    // truncation.
    try testing.expectEqual(
        blocked_encoder.len,
        server.receive(testing.allocator, 10, &blocked_encoder, false),
    );
    const request = (try server.nextEvent(testing.allocator)).?.request;
    try testing.expectEqualStrings("/blocked", request.head.path.?);

    // The next event drains the deferred bytes: a partial header with no FIN
    // has to wait, not fail the connection.
    try testing.expect((try server.nextEvent(testing.allocator)) == null);
    try testing.expect(!server.isClosed());

    // The rest of the frame arrives and the body comes out.
    try testing.expectEqual(
        total - cut,
        server.receive(testing.allocator, 0, bytes[cut..total], false),
    );
    const body = (try server.nextEvent(testing.allocator)).?.data;
    try testing.expectEqualStrings("body", body.bytes);
}

test "frames behind a held field section wait for it" {
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);

    // The head, a DATA frame, and the FIN in one receive. The frames behind
    // the head cannot be read before it decodes.
    var bytes: [128]u8 = undefined;
    const framed = try frame.write(&bytes, .headers, &blocked_block);
    const data = try frame.write(bytes[framed.len..], .data, "body");
    const total = framed.len + data.len;
    try testing.expectEqual(
        total,
        server.receive(testing.allocator, 0, bytes[0..total], true),
    );
    try testing.expect((try server.nextEvent(testing.allocator)) == null);
    // The session owes the stream the body and the FIN, so a driver must not
    // close it yet.
    try testing.expect(server.awaitingSection(0));
    try testing.expectError(error.StreamBusy, server.forgetStream(testing.allocator, 0));

    // The insert arrives: the head decodes, then the body it held back.
    try testing.expectEqual(
        blocked_encoder.len,
        server.receive(testing.allocator, 10, &blocked_encoder, false),
    );
    const request = (try server.nextEvent(testing.allocator)).?.request;
    try testing.expectEqualStrings("/blocked", request.head.path.?);
    try testing.expect(!request.end_stream);
    try testing.expect(server.awaitingSection(0));

    const body = (try server.nextEvent(testing.allocator)).?.data;
    try testing.expectEqualStrings("body", body.bytes);
    try testing.expect(body.end_stream);
    try testing.expect(!server.awaitingSection(0));
}

test "a held request head keeps the end of its stream" {
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);

    var frame_buf: [64]u8 = undefined;
    const framed = try frame.write(&frame_buf, .headers, &blocked_block);
    try testing.expectEqual(
        framed.len,
        server.receive(testing.allocator, 0, framed, true),
    );

    try testing.expectEqual(
        blocked_encoder.len,
        server.receive(testing.allocator, 10, &blocked_encoder, false),
    );
    const request = (try server.nextEvent(testing.allocator)).?.request;
    try testing.expectEqualStrings("/blocked", request.head.path.?);
    try testing.expect(request.end_stream);
    try testing.expect(!server.awaitingSection(0));
}

/// Drain the queued actions, appending what was written on `stream_id` to
/// `out`. Returns the byte count.
fn drainWrites(session: *Session, stream_id: u62, out: []u8) usize {
    var len: usize = 0;
    while (session.nextAction()) |action| {
        if (action == .write and action.write.stream_id == stream_id) {
            @memcpy(out[len..][0..action.write.bytes.len], action.write.bytes);
            len += action.write.bytes.len;
        }
        session.release(testing.allocator);
    }
    return len;
}

test "a local reset frees a stream that waits on a held section" {
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);

    // The head is held and a DATA frame waits behind it, with no FIN yet.
    var bytes: [128]u8 = undefined;
    const framed = try frame.write(&bytes, .headers, &blocked_block);
    const data = try frame.write(bytes[framed.len..], .data, "body");
    const total = framed.len + data.len;
    try testing.expectEqual(
        total,
        server.receive(testing.allocator, 0, bytes[0..total], false),
    );
    try testing.expect(server.awaitingSection(0));
    try testing.expectEqual(@as(u32, 1), server.blocked_streams);

    // The caller cancels the request. Nothing is left to decode, and the
    // stream can be released at once.
    try server.submitReset(testing.allocator, 0, 0);
    try testing.expect(!server.awaitingSection(0));
    try testing.expectEqual(@as(u32, 0), server.blocked_streams);
    try server.forgetStream(testing.allocator, 0);
    try testing.expect(!server.containsStream(0));
}

test "a reset of a held dynamic section sends one Stream Cancellation" {
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);

    var frame_buf: [64]u8 = undefined;
    const framed = try frame.write(&frame_buf, .headers, &blocked_block);
    try testing.expectEqual(
        framed.len,
        server.receive(testing.allocator, 0, framed, false),
    );

    // The peer reset the stream. Its section never decoded, so the peer's
    // encoder still holds the entries: the decoder owes it a cancellation
    // (RFC 9204 §4.4.2).
    server.reset(testing.allocator, 0, 0);
    _ = try server.nextEvent(testing.allocator); // the reset event
    var out: [16]u8 = undefined;
    var len = drainWrites(&server, 7, &out);
    // The decoder stream's type byte, then `01` with Stream ID 0.
    try testing.expectEqualSlices(u8, &.{ 0x03, 0x40 }, out[0..len]);

    // A second death of the same stream sends nothing: the cancellation
    // already went out, and the flags that remember it are cleared.
    try server.submitReset(testing.allocator, 0, 0);
    len = drainWrites(&server, 7, &out);
    try testing.expectEqual(@as(usize, 0), len);
}

test "a held section that fails validation ends the stream, not the connection" {
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);

    // Required Insert Count 1, Base 1, :scheme https, then the inserted
    // :path /blocked. A request head with no :method.
    const block = [_]u8{ 0x02, 0x00, 0xd7, 0x80 };
    var bytes: [128]u8 = undefined;
    const framed = try frame.write(&bytes, .headers, &block);
    const data = try frame.write(bytes[framed.len..], .data, "body");
    const total = framed.len + data.len;
    try testing.expectEqual(
        total,
        server.receive(testing.allocator, 0, bytes[0..total], true),
    );

    // The insert arrives, the section decodes, and the head is invalid.
    try testing.expectEqual(
        blocked_encoder.len,
        server.receive(testing.allocator, 10, &blocked_encoder, false),
    );
    const error_event = (try server.nextEvent(testing.allocator)).?.stream_error;
    try testing.expectEqual(@as(u62, 0), error_event.stream_id);
    try testing.expectEqual(error_code.Code.message_error, error_event.code);

    // The frames that waited behind it are gone, so nothing else surfaces:
    // no spurious data event from the FIN, and no connection-wide error.
    try testing.expect((try server.nextEvent(testing.allocator)) == null);
    try testing.expect(!server.isClosed());
    try testing.expect(!server.awaitingSection(0));
    try server.forgetStream(testing.allocator, 0);
}

test "a payload split behind a held section parses when the rest arrives" {
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);

    // A blocked head, then a complete DATA frame header with none of its
    // payload. The reader holds a header, which is a wait until the FIN says
    // otherwise, not a truncation.
    var bytes: [128]u8 = undefined;
    const framed = try frame.write(&bytes, .headers, &blocked_block);
    const data = try frame.write(bytes[framed.len..], .data, "body");
    const total = framed.len + data.len;
    const cut = framed.len + 2; // the whole frame header, no payload
    try testing.expectEqual(
        cut,
        server.receive(testing.allocator, 0, bytes[0..cut], false),
    );

    try testing.expectEqual(
        blocked_encoder.len,
        server.receive(testing.allocator, 10, &blocked_encoder, false),
    );
    const request = (try server.nextEvent(testing.allocator)).?.request;
    try testing.expectEqualStrings("/blocked", request.head.path.?);

    // Nothing to report yet, and the connection stays up.
    try testing.expect((try server.nextEvent(testing.allocator)) == null);
    try testing.expect(!server.isClosed());

    // The payload arrives.
    try testing.expectEqual(
        total - cut,
        server.receive(testing.allocator, 0, bytes[cut..total], false),
    );
    const body = (try server.nextEvent(testing.allocator)).?.data;
    try testing.expectEqualStrings("body", body.bytes);
    try testing.expect(!server.isClosed());
}

test "a frame that ends at the FIN behind a held section is a frame error" {
    // A header cut in the middle, and a payload that promises more than the
    // FIN delivered. Both are H3_FRAME_ERROR, not a wait.
    var short_header: [8]u8 = .{ 0x00, 0, 0, 0, 0, 0, 0, 0 };
    const short_header_len: usize = 1;

    var full: [16]u8 = undefined;
    _ = try frame.write(&full, .data, "body");
    const short_payload_len: usize = 3; // the two-octet header plus one byte

    const cases = [_]struct { bytes: []const u8, data_first: bool }{
        .{ .bytes = short_header[0..short_header_len], .data_first = false },
        .{ .bytes = full[0..short_payload_len], .data_first = true },
    };

    for (cases) |case| {
        var server: Session = try .init(testing.allocator, .{
            .role = .server,
            .control_stream = 3,
            .decoder_stream = 7,
        });
        defer server.deinit(testing.allocator);

        var bytes: [128]u8 = undefined;
        const framed = try frame.write(&bytes, .headers, &blocked_block);
        @memcpy(bytes[framed.len..][0..case.bytes.len], case.bytes);
        const total = framed.len + case.bytes.len;
        try testing.expectEqual(
            total,
            server.receive(testing.allocator, 0, bytes[0..total], true),
        );

        try testing.expectEqual(
            blocked_encoder.len,
            server.receive(testing.allocator, 10, &blocked_encoder, false),
        );
        const request = (try server.nextEvent(testing.allocator)).?.request;
        try testing.expectEqualStrings("/blocked", request.head.path.?);

        if (case.data_first) {
            // The chunk the frame did deliver is a data event first.
            const body = (try server.nextEvent(testing.allocator)).?.data;
            try testing.expectEqualStrings("b", body.bytes);
        }

        const event = (try server.nextEvent(testing.allocator)).?;
        try testing.expectEqual(
            error_code.Code.frame_error,
            event.connection_error.code,
        );
    }
}

test "a peer reset becomes an event and frees a held block" {
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);

    const block = [_]u8{
        0x02, 0x00, 0xd1, 0xd7, 0x50, 0x0b, 'e', 'x',
        'a',  'm',  'p',  'l',  'e',  '.',  'c', 'o',
        'm',  0x80,
    };
    var frame_buf: [64]u8 = undefined;
    const framed = try frame.write(&frame_buf, .headers, &block);
    _ = server.receive(testing.allocator, 0, framed, false);

    server.reset(testing.allocator, 0, 0x10c);
    const event = (try server.nextEvent(testing.allocator)).?.reset;
    try testing.expectEqual(Origin.remote, event.origin);
    try testing.expectEqual(@as(u64, 0x10c), event.code);
    try testing.expectEqual(@as(u32, 0), server.blocked_streams);
}

test "GOAWAY crosses the control stream" {
    var client: Session = try .init(testing.allocator, .{
        .role = .client,
        .control_stream = 2,
        .decoder_stream = 6,
    });
    defer client.deinit(testing.allocator);
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);
    try initSettings(testing.allocator, &client, &server);
    try initSettings(testing.allocator, &server, &client);

    try client.submitGoaway(testing.allocator, 0);
    try pumpOne(testing.allocator, &client, &server);

    const goaway = (try server.nextEvent(testing.allocator)).?.goaway;
    try testing.expectEqual(@as(u62, 0), goaway.id);
}

test "a response body and trailers reach the client" {
    var client: Session = try .init(testing.allocator, .{
        .role = .client,
        .control_stream = 2,
        .decoder_stream = 6,
    });
    defer client.deinit(testing.allocator);
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);
    try initSettings(testing.allocator, &client, &server);
    try initSettings(testing.allocator, &server, &client);

    try client.submitRequest(testing.allocator, 0, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "example.com" },
        .{ .name = ":path", .value = "/" },
    }, true);
    try pumpOne(testing.allocator, &client, &server);
    _ = try server.nextEvent(testing.allocator);

    try server.submitResponse(testing.allocator, 0, &.{
        .{ .name = ":status", .value = "200" },
    }, false);
    try pumpOne(testing.allocator, &server, &client);
    const response = (try client.nextEvent(testing.allocator)).?.response;
    try testing.expect(!response.end_stream);

    try server.submitData(testing.allocator, 0, "response body", false);
    try pumpOne(testing.allocator, &server, &client);
    const data = (try client.nextEvent(testing.allocator)).?.data;
    try testing.expectEqualStrings("response body", data.bytes);
    try testing.expect(!data.end_stream);

    try server.submitTrailers(testing.allocator, 0, &.{
        .{ .name = "x-done", .value = "yes" },
    });
    try pumpOne(testing.allocator, &server, &client);
    const trailers = (try client.nextEvent(testing.allocator)).?.trailers;
    try testing.expectEqualStrings("x-done", trailers.headers.items[0].name);
    try testing.expect(trailers.end_stream);
}

test "submitEnd sends a FIN without an empty DATA frame" {
    var client: Session = try .init(testing.allocator, .{
        .role = .client,
        .control_stream = 2,
        .decoder_stream = 6,
    });
    defer client.deinit(testing.allocator);
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);
    try initSettings(testing.allocator, &client, &server);
    try initSettings(testing.allocator, &server, &client);

    try client.submitRequest(testing.allocator, 0, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "example.com" },
        .{ .name = ":path", .value = "/" },
    }, true);
    try pumpOne(testing.allocator, &client, &server);
    _ = try server.nextEvent(testing.allocator);
    try server.submitResponse(testing.allocator, 0, &.{
        .{ .name = ":status", .value = "200" },
    }, false);
    try pumpOne(testing.allocator, &server, &client);
    _ = try client.nextEvent(testing.allocator);

    try server.submitEnd(testing.allocator, 0);
    const action = server.nextAction().?;
    try testing.expectEqual(@as(usize, 0), action.write.bytes.len);
    try testing.expect(action.write.fin);
    server.release(testing.allocator);
    try testing.expect(server.nextAction() == null);
}

test "a deferred write resumes at its offset and discard is selective" {
    var client: Session = try .init(testing.allocator, .{
        .role = .client,
        .control_stream = 2,
        .decoder_stream = 6,
    });
    defer client.deinit(testing.allocator);
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);
    try initSettings(testing.allocator, &client, &server);
    try initSettings(testing.allocator, &server, &client);

    const fields = [_]Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "example.com" },
        .{ .name = ":path", .value = "/" },
    };
    try client.submitRequest(testing.allocator, 0, &fields, false);
    try client.submitData(testing.allocator, 0, "abc", false);
    try client.submitRequest(testing.allocator, 4, &fields, false);
    const first = client.nextAction().?.write;

    client.deferWrite(2);
    try testing.expectEqual(@as(u62, 4), client.nextAction().?.write.stream_id);
    client.release(testing.allocator);
    try testing.expectEqualSlices(u8, first.bytes[2..], client.nextAction().?.write.bytes);
    client.release(testing.allocator);
    const data_action = client.nextAction().?.write;
    try testing.expectEqualStrings("abc", data_action.bytes[data_action.bytes.len - 3 ..]);
    client.release(testing.allocator);
    try testing.expect(client.nextAction() == null);

    try client.submitRequest(testing.allocator, 8, &fields, false);
    try client.submitData(testing.allocator, 8, "drop", false);
    try client.submitRequest(testing.allocator, 12, &fields, false);
    client.discardWrites(testing.allocator, 8);
    try testing.expectEqual(@as(u62, 12), client.nextAction().?.write.stream_id);
    client.release(testing.allocator);
    try testing.expect(client.nextAction() == null);

    try client.submitRequest(testing.allocator, 16, &fields, false);
    try client.submitData(testing.allocator, 16, "AAAA", false);
    try client.submitRequest(testing.allocator, 20, &fields, false);
    try client.submitData(testing.allocator, 20, "BBBB", false);
    try client.submitRequest(testing.allocator, 24, &fields, false);
    try client.submitData(testing.allocator, 24, "CCCC", false);
    client.deferWrite(0);
    client.discardWrites(testing.allocator, 24);
    for (0..2) |_| {
        try testing.expectEqual(@as(u62, 20), client.nextAction().?.write.stream_id);
        client.release(testing.allocator);
    }
    try testing.expectEqual(@as(usize, 2), client.pendingActionCount());
    for (0..10) |index| {
        const id: u62 = @intCast(28 + 4 * index);
        try client.submitRequest(testing.allocator, id, &fields, false);
        client.deferWrite(0);
        try testing.expectEqual(id, client.nextAction().?.write.stream_id);
        client.release(testing.allocator);
        try testing.expectEqual(@as(usize, 2), client.pendingActionCount());
    }
    try testing.expectEqual(@as(u62, 16), client.nextAction().?.write.stream_id);
    client.release(testing.allocator);
    const preserved = client.nextAction().?.write;
    try testing.expectEqual(@as(u62, 16), preserved.stream_id);
    try testing.expectEqualStrings("AAAA", preserved.bytes[preserved.bytes.len - 4 ..]);
    client.release(testing.allocator);
    try testing.expect(client.nextAction() == null);
}

test "an unknown unidirectional stream is discarded" {
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);

    const bytes = [_]u8{ 0x40, 0x40 }; // varint 64, an unknown stream type
    try testing.expectEqual(
        bytes.len,
        server.receive(testing.allocator, 10, &bytes, false),
    );
    try testing.expectEqual(
        @as(u62, 10),
        (try server.nextEvent(testing.allocator)).?.discard_stream,
    );

    // Bytes after the type belong to the discarded stream, not to a new one.
    // A zero would otherwise look like a second control stream.
    try testing.expectEqual(
        @as(usize, 2),
        server.receive(testing.allocator, 10, &.{ 0x00, 0x00 }, false),
    );
    try testing.expect((try server.nextEvent(testing.allocator)) == null);
    try testing.expect(!server.isClosed());
    try testing.expect(server.containsStream(10));
    try server.forgetStream(testing.allocator, 10);
    try testing.expect(!server.containsStream(10));
}

test "a second control stream is a connection error" {
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);

    try testing.expectEqual(
        @as(usize, 1),
        server.receive(testing.allocator, 10, &.{0x00}, false),
    );
    try testing.expect((try server.nextEvent(testing.allocator)) == null);
    // The first control stream has no SETTINGS yet, but a second stream type
    // is a creation error before any frame is parsed.
    _ = server.receive(testing.allocator, 14, &.{0x00}, false);
    const event = (try server.nextEvent(testing.allocator)).?;
    try testing.expectEqual(
        error_code.Code.stream_creation_error,
        event.connection_error.code,
    );
}

test "closing the control stream is a connection error" {
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);

    _ = server.receive(testing.allocator, 10, &.{0x00}, true);
    const event = (try server.nextEvent(testing.allocator)).?;
    try testing.expectEqual(
        error_code.Code.closed_critical_stream,
        event.connection_error.code,
    );
}

test "a server GOAWAY must name a client bidirectional stream" {
    var client: Session = try .init(testing.allocator, .{
        .role = .client,
        .control_stream = 2,
        .decoder_stream = 6,
    });
    defer client.deinit(testing.allocator);
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);
    try initSettings(testing.allocator, &client, &server);
    try initSettings(testing.allocator, &server, &client);

    try server.submitGoaway(testing.allocator, 4);
    try pumpOne(testing.allocator, &server, &client);
    try testing.expectEqual(@as(u62, 4), (try client.nextEvent(testing.allocator)).?.goaway.id);

    // A server-initiated bidirectional id is not a GOAWAY value. The client
    // closes the connection, so it does not consume the frame.
    try server.submitGoaway(testing.allocator, 5);
    const action = server.nextAction().?;
    const write = action.write;
    _ = client.receive(testing.allocator, write.stream_id, write.bytes, write.fin);
    server.release(testing.allocator);

    const event = (try client.nextEvent(testing.allocator)).?;
    try testing.expectEqual(error_code.Code.id_error, event.connection_error.code);
}

/// Drain every queued write from `from` into `to`, consuming each event so the
/// receiver accepts the next write. Returns the last event, if any.
fn pumpAll(allocator: Allocator, from: *Session, to: *Session) !?Event {
    var last: ?Event = null;
    while (from.nextAction()) |action| {
        const write = action.write;
        const consumed = to.receive(allocator, write.stream_id, write.bytes, write.fin);
        try testing.expectEqual(write.bytes.len, consumed);
        from.release(allocator);
        while (try to.nextEvent(allocator)) |event| last = event;
    }
    return last;
}

test "the encoder stream carries inserts and the decoder stream acknowledges them" {
    var client: Session = try .init(testing.allocator, .{
        .role = .client,
        .control_stream = 2,
        .encoder_stream = 6,
        .decoder_stream = 10,
        .qpack_max_table_capacity = 220,
    });
    defer client.deinit(testing.allocator);
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .encoder_stream = 7,
        .decoder_stream = 11,
        .qpack_max_table_capacity = 220,
    });
    defer server.deinit(testing.allocator);

    _ = try pumpAll(testing.allocator, &client, &server);
    _ = try pumpAll(testing.allocator, &server, &client);

    // Both encoders took the peer's 220-byte capacity.
    try testing.expectEqual(@as(usize, 220), client.encoder.table.?.capacity);
    try testing.expectEqual(@as(usize, 220), server.encoder.table.?.capacity);

    const request_fields: []const Header = &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "example.com" },
        .{ .name = ":path", .value = "/" },
        .{ .name = "x-custom", .value = "value" },
    };
    try client.submitRequest(testing.allocator, 0, request_fields, true);
    const first = (try pumpAll(testing.allocator, &client, &server)).?.request;
    try testing.expectEqualStrings("value", first.head.headers.get("x-custom").?);

    // The server applied the insert and sent the increment, so the entry is
    // now in the client's Known Received Count.
    _ = try pumpAll(testing.allocator, &server, &client);
    try testing.expectEqual(@as(u64, 2), client.encoder.known_received_count);

    try client.submitRequest(testing.allocator, 4, request_fields, true);
    const second = (try pumpAll(testing.allocator, &client, &server)).?.request;
    try testing.expectEqualStrings("value", second.head.headers.get("x-custom").?);
    try testing.expect(!client.isClosed());
    try testing.expect(!server.isClosed());
}

/// Deliver writes until one lands on `stream_id`, which is delivered too, and
/// drain the receiver's events for the writes before it.
fn pumpUntil(
    allocator: Allocator,
    from: *Session,
    to: *Session,
    stream_id: u62,
) !void {
    while (from.nextAction()) |action| {
        const write = action.write;
        const consumed = to.receive(allocator, write.stream_id, write.bytes, write.fin);
        try testing.expectEqual(write.bytes.len, consumed);
        from.release(allocator);
        if (write.stream_id == stream_id) return;
        while (try to.nextEvent(allocator)) |_| {}
    }
    return error.StreamNotWritten;
}

test "a field section that references an unacknowledged entry arrives blocked" {
    var client: Session = try .init(testing.allocator, .{
        .role = .client,
        .control_stream = 2,
        .encoder_stream = 10,
        .decoder_stream = 6,
    });
    defer client.deinit(testing.allocator);
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);

    _ = try pumpAll(testing.allocator, &client, &server);
    _ = try pumpAll(testing.allocator, &server, &client);

    try client.submitRequest(testing.allocator, 0, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "example.com" },
        .{ .name = ":path", .value = "/blocked" },
        .{ .name = "x-dynamic", .value = "value" },
    }, true);

    // The HEADERS block references an entry the client just inserted, and the
    // encoder stream write is behind it in the queue. The server holds the
    // section and reports nothing.
    try pumpUntil(testing.allocator, &client, &server, 0);
    try testing.expect((try server.nextEvent(testing.allocator)) == null);
    try testing.expectEqual(@as(u32, 1), server.blocked_streams);

    // The insert arrives on the encoder stream, and the held section decodes.
    const request = (try pumpAll(testing.allocator, &client, &server)).?.request;
    try testing.expectEqual(@as(u62, 0), request.stream_id);
    try testing.expectEqualStrings("/blocked", request.head.path.?);
    try testing.expectEqualStrings("value", request.head.headers.get("x-dynamic").?);
    try testing.expectEqual(@as(u32, 0), server.blocked_streams);

    // The server's decoder stream acknowledged the section, so the client
    // released the entries it was holding.
    _ = try pumpAll(testing.allocator, &server, &client);
    try testing.expectEqual(@as(usize, 0), client.encoder.outstandingSectionCount());
    try testing.expect(client.encoder.known_received_count != 0);
    try testing.expect(!client.isClosed());
    try testing.expect(!server.isClosed());
}

test "a section acknowledgment for a stream with no outstanding section fails the connection" {
    var server: Session = try .init(testing.allocator, .{
        .role = .server,
        .control_stream = 3,
        .encoder_stream = 11,
        .decoder_stream = 7,
    });
    defer server.deinit(testing.allocator);

    // The peer's decoder stream, then a Section Acknowledgment for request
    // stream 0, on which this server never sent a field section.
    try testing.expectEqual(
        @as(usize, 1),
        server.receive(testing.allocator, 14, &.{0x03}, false),
    );
    // A receive that fails reports zero consumed and closes the connection.
    try testing.expectEqual(
        @as(usize, 0),
        server.receive(testing.allocator, 14, &.{0x80}, false),
    );

    const event = (try server.nextEvent(testing.allocator)).?;
    try testing.expectEqual(
        error_code.Code.qpack_decoder_stream_error,
        event.connection_error.code,
    );
    try testing.expect(server.isClosed());
}
