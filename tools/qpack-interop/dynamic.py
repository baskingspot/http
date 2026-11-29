#!/usr/bin/env python3
"""Generate the dynamic-table half of tests/qpack-interop.txtar.

The encoder is ls-qpack, through pylsqpack. It is the dynamic table quic-go's
qpack does not have: pylsqpack.Encoder.encode returns the encoder-stream
instructions and the field section separately, which is the split the fixture
needs. aioquic carries the same binding; pylsqpack is the package that owns it.

This program is called by tools/qpack-interop/main.go with three paths: the
cases to encode as JSON, the `ours` blocks to check, and its JSON output. The
version that produced a fixture is named in its comment.

Run it only through `just qpack-fixture`. It is a maintenance tool: the fixture
is committed, so CI needs no Python, no pylsqpack, and no network.
"""

import json
import sys

import pylsqpack

# The largest dynamic table the fixture's decoder advertises. Also the capacity
# the first `connection-2.max_capacity` section names.
MAX_CAPACITY = 4096
# How many streams the encoder may let block. Zero makes ls-qpack stop
# referencing the dynamic table, which is the one thing these cases test.
MAX_BLOCKED = 100


def parse_hex(text):
    return bytes.fromhex("".join(text.split()))


def read_sections(path):
    """`-- name --` sections as a name-to-hex dictionary."""
    out = {}
    name, body = None, []
    with open(path, encoding="utf-8") as f:
        for line in f:
            stripped = line.rstrip("\n")
            if stripped.startswith("-- ") and stripped.endswith(" --"):
                if name is not None:
                    out[name] = "".join(body)
                name, body = stripped[3:-3], []
            elif name is not None:
                body.append(stripped)
    if name is not None:
        out[name] = "".join(body)
    return out


def read_prefix_int(data, pos, bits):
    mask = (1 << bits) - 1
    value = data[pos] & mask
    pos += 1
    if value == mask:
        shift = 0
        while True:
            byte = data[pos]
            pos += 1
            value += (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                break
    return value, pos


def skip_string(data, pos, bits):
    """Skip a string whose length prefix is `bits` wide.

    The Huffman flag sits in the bit above the length prefix, so the caller
    passes the length width, not the octet's full width: 7 for a value after
    an instruction tag, 4 for the name of an insert with a literal name.
    """
    length, pos = read_prefix_int(data, pos, bits)
    return pos + length


def instructions(data):
    """The encoder-stream instruction kinds, in order."""
    ops = []
    pos = 0
    while pos < len(data):
        first = data[pos]
        if first & 0x80:
            index, pos = read_prefix_int(data, pos, 6)
            kind = "insert_name_reference_static" if first & 0x40 else "insert_name_reference_dynamic"
            pos = skip_string(data, pos, 7)
            ops.append((kind, index))
        elif first & 0x40:
            pos = skip_string(data, pos, 4)
            pos = skip_string(data, pos, 7)
            ops.append(("insert_literal", None))
        elif first & 0x20:
            capacity, pos = read_prefix_int(data, pos, 5)
            ops.append(("set_capacity", capacity))
        else:
            index, pos = read_prefix_int(data, pos, 5)
            ops.append(("duplicate", index))
    return ops


def blocks_reference_dynamic(block):
    """True when the field section's Required Insert Count is not zero."""
    # The first byte is an 8-bit prefix integer; a non-zero prefix means the
    # section names at least one dynamic entry. A wrapped encoding starts with
    # 0xFF, which is also non-zero.
    return block[0] != 0


def main():
    request_path, ours_path, out_path = sys.argv[1:4]

    with open(request_path, encoding="utf-8") as f:
        cases = json.load(f)

    ours = read_sections(ours_path)

    encoder = pylsqpack.Encoder()
    pending = encoder.apply_settings(MAX_CAPACITY, MAX_BLOCKED)

    out = {}
    all_streams = b""
    stream_id = 0
    for case in cases:
        name = case["name"]

        # A fresh decoder with no encoder stream decodes our block: the block
        # is static-only and names no dynamic entry. Every case is checked,
        # including the ones quic-go encodes.
        verify_ours(name, parse_hex(ours[name + ".ours"]), case["fields"])

        if not case["encode"]:
            continue

        stream_id += 4
        headers = [(field[0].encode(), field[1].encode()) for field in case["fields"]]
        stream, block = encoder.encode(stream_id, headers)
        all_streams += pending + stream
        out[name] = {
            "encoder_stream": (pending + stream).hex(),
            "wire": block.hex(),
        }
        pending = b""

        # The next case starts after a capacity change the encoder initiates,
        # so the fixture carries a Set Dynamic Table Capacity in the middle of
        # the connection, not just at the front.
        if name == "name-reference":
            pending = encoder.apply_settings(256, MAX_BLOCKED)

    ops = instructions(all_streams)
    kinds = {op for op, _ in ops}
    capacity_changes = sum(1 for op, _ in ops if op == "set_capacity")

    # What ls-qpack must contribute: a dynamic reference in a block, inserts,
    # and a capacity change. The rest of the instruction vocabulary comes from
    # the RFC 9204 Appendix B case: ls-qpack's encoder decides for itself when
    # an insert is worth it, and it does not emit Duplicate for these fields.
    problems = []
    if "insert_name_reference_static" not in kinds:
        problems.append("no insert with a name reference")
    if capacity_changes < 2:
        problems.append("no capacity change after the first Set Dynamic Table Capacity")
    encoded = [case for case in cases if case["encode"]]
    if not any(blocks_reference_dynamic(parse_hex(out[case["name"]]["wire"])) for case in encoded):
        problems.append("no block references a dynamic entry")
    if problems:
        sys.exit("dynamic cases lost coverage: " + "; ".join(problems))

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
        f.write("\n")

    print(
        f"dynamic: {len(encoded)} cases encoded, {len(cases)} checked, "
        f"{len(all_streams)} encoder-stream bytes, {len(ops)} instructions {sorted(kinds)}",
        file=sys.stderr,
    )


def verify_ours(name, block, fields):
    decoder = pylsqpack.Decoder(MAX_CAPACITY, MAX_BLOCKED)
    _, headers = decoder.feed_header(4, block)
    got = [[header[0].decode(), header[1].decode()] for header in headers]
    if got != fields:
        sys.exit(f"{name}: ours decodes to {got}, want {fields}")


if __name__ == "__main__":
    main()
