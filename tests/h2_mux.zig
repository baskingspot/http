//! Two outstanding requests on one connection. The peer checks the wire, not
//! the mux's stream table. Neither response can finish before the cancellation.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;

const http = @import("http");
const Scheme = http.client.Scheme;
const Mux = http.h2.client.mux.Mux;
const frame = http.h2.frame;
const time = @import("stdx").time;

const authority = "ztls.server.test";
const prefix: [4096]u8 = @splat('K');

pub fn exchange(mux: *Mux, scheme: Scheme, deadline: time.OptionalTimestamp) !void {
    const io = testing.io;
    const first = try mux.submit(.{
        .method = .GET,
        .scheme = scheme,
        .authority = authority,
        .target = "/cancel",
    }, deadline);
    var prefix_read: Io.Event = .unset;
    var second = try io.concurrent(keep, .{ mux, scheme, deadline, &prefix_read });
    defer second.cancel(io) catch |err| {
        _ = @errorName(err);
    };

    // Both owners must receive their own bytes before one gives up its body.
    {
        const response = try first.response();
        defer response.body.abort();
        try testing.expectEqual(.not_found, response.head.status);
        var part: [4]u8 = undefined;
        try response.body.reader.readSliceAll(&part);
        try testing.expectEqualStrings("drop", &part);
        const end = deadline.get().?.toStd().withClock(.awake);
        try prefix_read.waitTimeout(io, .{ .deadline = end });
    }
    try second.await(io);
}

fn keep(mux: *Mux, scheme: Scheme, deadline: time.OptionalTimestamp, ready: *Io.Event) !void {
    const response = try mux.request(.{
        .method = .GET,
        .scheme = scheme,
        .authority = authority,
        .target = "/keep",
    }, deadline);
    defer response.body.close();
    try testing.expectEqual(.ok, response.head.status);
    var bytes: [prefix.len]u8 = undefined;
    try response.body.reader.readSliceAll(&bytes);
    try testing.expectEqualSlices(u8, &prefix, &bytes);
    ready.set(testing.io);

    var writer = Io.Writer.fixed(&bytes);
    const n = try response.body.reader.streamRemaining(&writer);
    try testing.expectEqualStrings("-done", bytes[0..n]);
    try testing.expect(response.body.outcome() == null);
}

/// Hold both heads until the second request arrives. Return them in reverse
/// order, then withhold the end of stream 3 until stream 1 alone is reset.
pub fn serve(r: *Io.Reader, w: *Io.Writer, scheme: Scheme) !void {
    try testing.expectEqualStrings(frame.preface, try r.take(frame.preface.len));
    _ = try expectFrame(r, .settings, 0, 0);
    var storage: http.hpack.TableStorage.Buffer(4096) = undefined;
    var decoder: http.hpack.Decoder = .init(try .initBuffer(&storage, 4096));
    const flags = frame.flags.end_headers | frame.flags.end_stream;
    for ([_]u31{ 1, 3 }, [_][]const u8{ "/cancel", "/keep" }) |id, path| {
        const block = try expectFrame(r, .headers, flags, id);
        var fields: [8]http.Header = undefined;
        var bytes: [256]u8 = undefined;
        const head = try http.h2.head.request(try decoder.decode(block, &fields, &bytes));
        try testing.expectEqualStrings(scheme.token(), head.scheme.?);
        try testing.expectEqualStrings(authority, head.authority.?);
        try testing.expectEqualStrings(path, head.path.?);
    }

    // One flush exceeds the pump's 4096-byte read. A transport with more
    // plaintext in hand must deliver it without another write from the peer.
    try send(w, .settings, 0, 0, "");
    try send(w, .settings, frame.flags.ack, 0, "");
    try send(w, .headers, frame.flags.end_headers, 3, "\x88"); // :status 200
    try send(w, .data, 0, 3, &prefix);
    try send(w, .headers, frame.flags.end_headers, 1, "\x8d"); // :status 404
    try send(w, .data, 0, 1, "drop-unread");
    try testing.expect(w.buffered().len > prefix.len);
    try w.flush();

    _ = try expectFrame(r, .settings, frame.flags.ack, 0);
    const reset = try expectFrame(r, .rst_stream, 0, 1);
    try testing.expectEqualStrings("\x00\x00\x00\x08", reset); // CANCEL (RFC 9113 §7)
    // A second reset or GOAWAY would precede this PING ACK (§6.7).
    try send(w, .ping, 0, 0, "still-up");
    try w.flush();
    try testing.expectEqualStrings("still-up", try expectFrame(r, .ping, frame.flags.ack, 0));
    try send(w, .data, frame.flags.end_stream, 3, "-done");
    try w.flush();
}

fn expectFrame(r: *Io.Reader, kind: frame.FrameType, flags: u8, id: u31) ![]const u8 {
    // Both DATA frames earn connection credit. Each body read can also
    // return stream credit, as can the abort with bytes still unread.
    for (0..8) |_| {
        const header = try frame.parseHeader(try r.take(9));
        try testing.expect(header.length <= r.buffer.len);
        const payload = try r.take(header.length);
        if (header.type == .window_update) continue;
        try testing.expectEqual(kind, header.type);
        try testing.expectEqual(flags, header.flags);
        try testing.expectEqual(id, header.stream_id);
        return payload;
    }
    return error.TooManyWindowUpdates;
}

fn send(w: *Io.Writer, kind: frame.FrameType, flags: u8, id: u31, payload: []const u8) !void {
    var header: [9]u8 = undefined;
    frame.encodeHeader(&header, .{
        .length = @intCast(payload.len),
        .type = kind,
        .flags = flags,
        .stream_id = id,
    });
    try w.writeAll(&header);
    try w.writeAll(payload);
}
