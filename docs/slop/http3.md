# HTTP/3 and QPACK: scope

Status: 2026-11-19. This note fixes the layers and the order of work. It does
not freeze an API. `docs/slop/http-end-state.md` already fixed the namespace,
the shared field model, and the QPACK boundary.

## What exists

`baskingspot/quic` is RFC 9000 and RFC 9001: packet and frame codecs, transport
parameters, streams, loss recovery, and a TLS driver. It has no HTTP.

`http` is h1 and h2, with HPACK, `huffman`, `prefix_int`, the h2 session, and
the engines. `http.varint` is the QUIC integer (RFC 9000 §16), and
`http.h3.frame` is the frame codec and per-stream reader, `http.h3.head`
validates request and response heads, `http.h3.control` plus `http.h3.settings`
and `http.h3.error_code` cover the control stream, `http.h3.Session` runs one
connection over the stream seam, and `http.qpack` is the static and dynamic
tables, both instruction streams, the field-section decoder, and a static-only
encoder. The QUIC driver is next.

## Where h3 lives

`http.h3`, next to `h1` and `h2`.

The core h3 layer has no `quic` dependency. Frames, QPACK, the control stream,
and the session take bytes on a numbered stream and give back bytes for a
numbered stream. The driver that pumps `quic.io` into the session is
`http.h3.engine.quic`, part of the `http` module, not a sub-module.

The driver waits for `baskingspot/tls` to stop using libcrypto. Matt is removing
that dependency. When it lands, `http_tls` folds into `http` as well, and no
sub-module remains. Do not add `http_quic`.

The one duplication is `http.varint` and `quic.varint` implementing RFC 9000
§16. It is about forty lines with no state. A dependency on an incubating
package for one integer codec is worse. If a third package needs the codec, it
moves to `stdx`.

## Layers

The order is bottom up. Each row owns its tests.

| Layer | Module | Contract | RFC |
| --- | --- | --- | --- |
| 1 | `http.varint` | QUIC integer over `Cursor` and a caller buffer | 9000 §16 |
| 2 | `http.h3.frame` | frame header and typed payload, stream reader, writer | 9114 §7 |
| 3 | `http.qpack` | static table, dynamic table, field-section decoder, encoder, both instruction streams | 9204 |
| 4 | `http.h3.settings` | setting ids, values, reserved HTTP/2 ids | 9114 §7.2.4, 9204 §5 |
| 5 | `http.h3.error_code` | `H3_*` and `QPACK_*` codes | 9114 §8.1, 9204 §6 |
| 6 | `http.h3.head` | request, response, and trailer validation | 9114 §4.2–4.4 |
| 7 | `http.h3.control` | unidirectional stream type, control stream state, QPACK stream ownership | 9114 §6.2 |
| 8 | `http.h3.Session` | one connection: streams, heads, data, GOAWAY, resets | 9114 §4–7 |
| 9 | `http.h3.engine.quic` | driver over `quic.io`: ALPN `h3`, byte pumps, stream lifecycle | 9114 §3 |

## Framing

An HTTP/3 frame is a type varint, a length varint, and the payload. There is no
flags octet, no padding bit, and no reserved bit (RFC 9114 §7.1). Neither varint
must use the shortest encoding. The length must match the payload bytes exactly
(RFC 9114 §10.8).

Payload lengths are not trusted. `frame.readHeader` returns the type and the
length without waiting for the payload, and the caller decides what to do with
the length:

- DATA payload is passed through in chunks. It has no size bound and never goes
  into an assembly buffer.
- HEADERS payload is assembled up to a caller byte cap on the compressed
  block. Beyond it the caller's error policy applies; `H3_EXCESSIVE_LOAD` is
  the usual choice. The decoded field section is checked separately against
  `SETTINGS_MAX_FIELD_SECTION_SIZE` (RFC 9114 §4.2.2).
- Control frames are small and bounded by their own syntax.

The writer is simpler than h2's. The payload length is known before the frame
is written, because a HEADERS block is encoded first and a DATA frame is a
caller-sized chunk. `frame.write(buf, frame_type, payload)` emits the type, the
length, and the payload in one call. No length patch, no start/end pair. A
caller that already holds the payload uses `frame.writeHeader` and appends the
bytes itself.

The reserved HTTP/2 frame types (0x02, 0x06, 0x08, 0x09) are never valid in
HTTP/3. Receipt is `H3_FRAME_UNEXPECTED` on every stream. A known frame type on
a stream that does not permit it is also `H3_FRAME_UNEXPECTED` (RFC 9114 §7,
Table 1). Unknown extension frame types are ignored on every stream, including
the control stream. The one exception is position: an unknown frame does not
satisfy the SETTINGS-first rule (RFC 9114 §9).

There is no END_STREAM flag. The QUIC FIN ends the message, and a FIN in the
middle of a frame is `H3_FRAME_ERROR` (RFC 9114 §7.1).

SETTINGS go on the control stream and are never acknowledged. A peer's SETTINGS
can arrive after the first request, so the session starts from the defaults
(RFC 9114 §7.2.4.2). The control stream is critical: closing it is
`H3_CLOSED_CRITICAL_STREAM`.

## QPACK

The decoder is complete. A peer may use the dynamic table, so the decoder parses
encoder instructions, resolves absolute, relative, and post-base indices, and
holds a field section until its required insertions arrive.

The encoder has two modes. The static-only mode emits indexed and literal
representations from the 99-entry static table and never sends an encoder
instruction. RFC 9204 §4.2 lets an endpoint skip the encoder stream when the
encoder does not use the dynamic table, so that mode opens no encoder stream
and cannot block.

The dynamic mode tracks field sections by request stream id. `encodeSection`
may reference three kinds of entry: one the peer has acknowledged, one the peer
has not, which makes the section arrive blocked, and one the section itself
inserts, which it then references with a post-base index. The last two need
room in the peer's `SETTINGS_QPACK_BLOCKED_STREAMS`; when there is none, the
section falls back to the entries the peer has acknowledged. `encode` takes no
stream id, so it writes no dynamic reference at all: with no record of the
section, nothing stops those entries from being evicted under the peer.

A section holds its entries until the peer's decoder stream acknowledges it,
or cancels the whole stream. Eviction stops at whichever is older, the Known
Received Count or the oldest entry an unacknowledged section still references,
and an insert that would cross that line is skipped so the field stays a
literal. A Section Acknowledgment also raises the Known Received Count to the
section's Required Insert Count (§2.1.4).

Base is the Insert Count when the section started, so an entry that was
already there is a pre-Base reference and one the section inserted is
post-Base. Required Insert Count is one past the newest reference, which keeps
the declared count inside the `MaxEntries` window the decoder reconstructs it
in (§4.5.1.1).

Shared primitives:

- `huffman` is reused unchanged (RFC 9204 §4.1.2).
- `prefix_int` decodes to `u32` for HPACK. QPACK must decode to 62 bits
  (RFC 9204 §4.1.1), so `prefix_int` gets a wide entry point. The `u32` path
  stays, because HPACK's contract does not change.
- The static table is QPACK's own 99 entries. The comptime name-run lookup
  carries over; the data does not.
- The dynamic table carries the storage, the `name + value + 32` accounting,
  and FIFO eviction. The index space is new: absolute index, insert count,
  dropped count, Base, relative index, and post-base index.

### Blocked sections

A field section that references an insertion the decoder has not received is
blocked. The decoder parses the section prefix first, which carries the
Required Insert Count and the Delta Base. If the insert count is behind, the
decoder returns `blocked` with the required count and changes no table state.
It holds the compressed block and retries when the encoder stream advances the
count.

The block is bounded twice: by the caller's `SETTINGS_QPACK_BLOCKED_STREAMS`
and by a byte ceiling on the held sections. A section that exceeds either is
`QPACK_DECOMPRESSION_FAILED`. A retry is FIFO over the held sections.

The decoder emits a Section Acknowledgment on the decoder stream for every
section it decodes with a non-zero Required Insert Count, and a Stream
Cancellation when the request stream is reset. Both are instructions, not
frames, and the session queues them on the decoder stream.

The encoder holds the same limit from its side. It counts the streams with an
outstanding section that referenced an entry above its Known Received Count,
and at `SETTINGS_QPACK_BLOCKED_STREAMS` the next section on a new stream uses
no reference that could block. A Section Acknowledgment on a stream with no
outstanding section is `QPACK_DECODER_STREAM_ERROR`; a Stream Cancellation is
not, because a decoder sends one whenever it abandons a stream.

Nothing behind a held section can be read before it, so the session keeps the
frames that arrive after the section, and its FIN, and parses them once the
section decodes. `awaitingSection` reports that state. The QUIC drivers keep a
finished stream open while it holds, because the request has not been handed to
the handler and the response has not been written; they finish it after
`nextEvent` produces the delayed events.

### Instruction streams

Encoder instructions are `Set Dynamic Table Capacity`, `Insert With Name
Reference`, `Insert With Literal Name`, and `Duplicate` (RFC 9204 §4.3).
Decoder instructions are `Section Acknowledgment`, `Stream Cancellation`, and
`Insert Count Increment` (§4.4). They are not framed. A parser takes a `Cursor`
by value, parses one instruction, and commits the position only when the whole
instruction is present. A truncated instruction consumes nothing.

The instruction stream parser is not the frame parser with a different header.
The bytes have no length prefix, so the only way to find the end of an
instruction is to parse it.

## Field sections

The h3 rules differ from h2 in three places:

- A request whose scheme requires an authority must carry `:authority` or
  `Host`, and both must match when both are present (RFC 9114 §4.3.1). h2 does
  not check `Host`.
- CONNECT omits `:scheme` and `:path` and requires `:authority` (§4.4), as in
  h2. Extended CONNECT adds `:protocol` and the three fields, as RFC 9220
  defines for both versions.
- Connection-specific fields are forbidden and `TE` may only be `trailers`
  (§4.2), as in h2.

The field-name and field-value syntax, the pseudo-header ordering, and the
forbidden-field list are the same code. They live in `field_section.zig`, and
each version owns its request rules. The h2 tests are the regression check.

## The QUIC seam

`h3.Session` never opens a stream and never owns a socket. The binding opens
the streams and pumps bytes.

The binding opens the unidirectional streams at startup and hands each one to
the session with its kind:

```zig
session.attach(control_id, .control);   // session queues 0x00 and SETTINGS
session.attach(encoder_id, .encoder);   // session queues 0x02
session.attach(decoder_id, .decoder);   // session queues 0x03
```

A static-only encoder skips the encoder stream. The decoder stream is needed
when the advertised QPACK capacity is above zero.

Inbound:

```zig
const consumed = session.receive(stream_id, bytes, fin);
session.reset(stream_id, error_code);
```

`receive` consumes a prefix of the bytes and returns the count, as h2's
`receive` does. The binding compacts its QUIC receive ring by that count. No
stream data is copied unless a frame must be assembled. DATA is borrowed and
passed to `nextEvent`; the slice is valid until the next `receive`, because the
caller owns the bytes that carried it. A decoded head borrows the session's
decode buffer until the event is released, as in `h2.Session`.

Outbound:

```zig
while (session.nextWrite()) |write| {
    // write.stream_id, write.bytes, write.fin
    send(write.stream_id, write.bytes, write.fin);
    session.release(write);
}
```

A write is a borrowed slice tagged with the QUIC stream id. The binding copies
it into the stream's send buffer. Control, QPACK, and request writes all use the
same queue, so one loop drains everything.

Events:

```zig
while (try session.nextEvent(allocator)) |event| { ... }
```

`request`, `response`, `data`, `trailers`, `reset`, `goaway`, `settings`, and
`connection_error`, mirroring `h2.Session`. An interim 1xx response is a
`response` event and the final response follows it. Two h3 additions:

- `stream_error` carries a per-stream code the binding applies with RESET_STREAM
  and STOP_SENDING.
- `discard_stream` tells the binding to stop reading an unknown unidirectional
  stream type (RFC 9114 §6.2).

Its own errors map to RFC 9114 §8.1 codes. QUIC closes the connection with one
code and resets a stream with another. The binding passes each through
unchanged.

Stream ids are u62. The low two bits tell client-initiated from
server-initiated and bidirectional from unidirectional (RFC 9000 §2.1). That is
three lines and it keeps the binding from passing redundant data.

## Scope cuts

- Server push: no. A client never sends MAX_PUSH_ID, so the push ID space stays
  unset and the client rejects a push stream or a PUSH_PROMISE with
  `H3_ID_ERROR`. A server ignores a MAX_PUSH_ID from the client because it never
  pushes, rejects PUSH_PROMISE with `H3_FRAME_UNEXPECTED`, and rejects a
  client-initiated push stream with `H3_STREAM_CREATION_ERROR`. A MAX_PUSH_ID
  from a server is `H3_FRAME_UNEXPECTED`. CANCEL_PUSH is `H3_ID_ERROR` because
  no promise exists.
- Priorities (RFC 9218): no. PRIORITY_UPDATE is an extension frame. An
  implementation that does not know the extension ignores it, as RFC 9114 §9
  requires. No priority state is kept.
- Datagrams (RFC 9221): no.
- 0-RTT: no. QUIC owns replay, and the h3 settings a client must remember are a
  later concern.
- CONNECT tunnels: validation only. The session carries the data frames; proxy
  behavior is the application's.

QUIC owns flow control, retransmission, timers, and congestion. h3 has none of
them.

## Order and gates

| Step | Work | Done when |
| --- | --- | --- |
| 1 | `varint` | RFC 9000 Table 4 and Appendix A.1 pass; fuzz target |
| 2 | `h3.frame` reader and writer | split headers and payloads round-trip; reserved types reject; fuzz target |
| 3 | QPACK tables and instruction streams | RFC 9204 Appendix B encoder and decoder streams parse; truncation consumes nothing |
| 4 | QPACK decoder | Appendix B field sections decode; a blocked section reports its count and holds no state |
| 5 | QPACK static-only encoder | our decoder and the Go fixture read every block |
| 6 | `h3.head` and shared field syntax | h2 tests stay green; h3 `Host`/`:authority` cases pass |
| 7 | settings, error codes, control stream | second control stream, closed critical stream, and missing SETTINGS all fail with the right code |
| 8 | `h3.Session` | in-memory client and server sessions exchange a request, a response, trailers, a reset, and GOAWAY |
| 9 | `h3.engine.quic` driver and example | `curl --http3` gets 200 on loopback; the driver imports no tls type and makes no crypto call |
| 10 | dynamic QPACK encoder | blocked encoder tests and interop pass |
| 11 | QPACK interop fixture | `tests/qpack-interop.txtar` reads back through our decoder and regenerates offline |
| 12 | h3spec | every case runs against `examples/http3_server.zig`, and the failures are our bug or a cut feature, named |
| 13 | `h3.head` fuzz target | the target runs under `just fuzz` and fails when the bounds check is removed |
| 14 | streaming responses | a body larger than `stream_ring` arrives byte for byte, and a slow reader applies backpressure |
| 15 | client engine `h3.engine.quic.Client`, and connection reuse above `quic-io` | the loopback test fetches from the server engine, including a body at `max_body_bytes`; a pool accepts N connections, which needs an endpoint per connection or a multi-connection endpoint in `quic` |

Steps 1 through 10 are done as of 2026-11-28; step 10's interop check waits
for the step 11 fixture, which is still open. Steps 2 and 3 were independent
after step 1. Step 8 needs 2, 4, 5, 6, and 7. Step 9 needs 8 and quic#5's
`Stream.id`, and makes `quic` a dependency of `http` itself. Steps 10 through 15
are tracked in `baskingspot/http#32`; step 14 needs a `quic` change first, because
the per-stream send buffer does not reclaim acknowledged space.

## Testing

- RFC 9204 Appendix B is the conformance set: encoder stream, decoder stream,
  request examples, duplicate, and dynamic table.
- The interop fixture is `tests/qpack-interop.txtar`, generated by
  `tools/qpack-interop` with `just fixture-qpack`. `github.com/quic-go/qpack`
  has no dynamic table and no encoder stream: its encoder writes field sections
  only, so there are no encoder-stream bytes to expose, and its decoder rejects
  every dynamic reference. Its half is therefore static-table and literal
  encodings, plus this package's blocks that it reads back. The dynamic half
  comes from ls-qpack through pylsqpack, with RFC 9204 Appendix B.2-B.4
  supplying the Duplicate instruction, which ls-qpack did not emit. The fixture
  found a real bug: `encoder_stream.apply` copied the referenced name over the
  parsed value when a caller used one buffer for both.
- `tests/h3_quic.zig` runs the driver against a real loopback connection:
  24 requests over a 16-stream table, a 65,793-byte response through repeated
  writes, and a slow reader that makes the sink return 0. A second request
  completes while that response is blocked. Responses at the ring boundary and
  one byte past it end without reset. An aborted POST stops request-byte
  delivery, and a handler that returns without `end` resets its partial
  response. The test also compares `respond` with the streaming primitive byte
  for byte, cancels one request, and sends a reserved stream type followed by a
  control-stream-looking payload. A 10 s watchdog bounds
  the test. Removing `stream.close` blocks the client's ninth `openStream` on
  stream credit. Removing only the table entry release fails before request 16.
- The dev shell has `curl` 8.23 with ngtcp2 and nghttp3. On 2026-11-23
  `curl --http3` against `examples/http3_server.zig` returned `HTTP/3 200`, an
  18-byte body, and two requests reused one connection (`num_connects` 1 then
  0). `quic-io`'s endpoint holds one connection's storage and owns its socket,
  so the example builds an endpoint per connection in a loop. The socket is
  closed between connections: a datagram that arrives in the gap is dropped and
  the peer retransmits. Keeping one socket and demultiplexing several
  connections belongs in `quic`, not above it.
- `h3spec` 0.1.15 is not in the dev shell. nixpkgs carries it (as
  `haskellPackages.h3spec`) but cannot build it: its `quic` dependency's
  version bounds do not match any GHC package set, so the attribute is marked
  broken and the build fails on missing `crypton`/`tls` versions. `just
  h3spec-build` compiles it from Hackage with GHC 9.8 into
  `.zig-cache/h3spec`; `just h3spec` runs it against a started
  `just example-h3`. It is not in CI, because both steps need the network.
- On 2026-11-28 the suite ran 86 cases one at a time, each against a fresh
  server: 56 pass, 29 fail, 1 pending. The pending case is h3spec's own skip,
  "0-RTT is not possible", for CRYPTO in 0-RTT. A single run against one
  server is not a usable tally: a case that fails by timeout leaves its
  connection open, the example serves one connection at a time, and the next
  cases wait for the idle timeout, so the failure set changes with h3spec's
  seed. In that mode the two cases that need a fourth unidirectional stream
  are marked pending instead ("no unidirectional stream beyond the three a
  client needs"). The 29 failures: 16 in `quic` and its TLS path, 10 where
  a malformed-request reset carries application code 0 instead of
  H3_MESSAGE_ERROR (the engine drops `reset.code`; `quic-io` has no reset
  with a code), two where an unknown frame on the control stream is buffered
  instead of ignored, and one where the peer's decoder stream is ignored.
  Issues carry the case names.
- Every parser with a loop gets a fuzz target, seeded from the RFC vectors and
  the interop fixture.

## Open decisions

1. QPACK encoder: static-only first, dynamic after the session works. The
   decoder is complete from the start. This is the split above.
2. Push, priorities, datagrams, and 0-RTT: out of scope, as listed.

Defaults are in this note. Change them before step 3 if any is wrong.
