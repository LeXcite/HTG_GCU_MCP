"""Minimal protobuf layer - hand-rolled walk/build, no codegen.

Rationale: the wire-confirmed payloads are few (ping, ids, faults, logger,
config plane) and the config-body schema has no .proto definition
(data/schema_proto.txt keeps `type17` placeholders). The hand-rolled layer is
already verified byte-exact against the 06.12 wire log; the .proto assembly
(PLAN_AND_SECURITY.md step 2) stays a later enhancement for full config
decoding.

All builders/walk vectors live in tests/test_pb.py and match the selftest of
tools/cobs_probe.py.
"""


def pb_varint(value: int) -> bytes:
    if value < 0:
        # a negative value would shift forever (Python ints are arbitrary
        # precision, -1 >> 7 == -1) and hang the caller - reject it instead
        raise ValueError("varint cannot be negative: %d" % value)
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def read_varint(buf: bytes, i: int):
    """Read a varint at buf[i]; returns (value, next_index). Raises IndexError."""
    v = 0
    shift = 0
    while True:
        b = buf[i]
        i += 1
        v |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            return v, i


def pb_key(field: int, wire_type: int) -> bytes:
    return pb_varint((field << 3) | wire_type)


def pb_varint_field(field: int, value: int) -> bytes:
    return pb_key(field, 0) + pb_varint(value)


def pb_bytes_field(field: int, value: bytes) -> bytes:
    return pb_key(field, 2) + pb_varint(len(value)) + value


def pb_packed_u32(field: int, values) -> bytes:
    values = list(values)
    if not values:
        return b""  # real protobuf omits empty packed fields
    inner = b"".join(pb_varint(v) for v in values)
    return pb_bytes_field(field, inner)


def pb_unpacked_u32(field: int, values) -> bytes:
    return b"".join(pb_varint_field(field, v) for v in values)


def unpack_packed_u32(blob: bytes):
    """Decode a packed repeated-varint field into a list of ints.

    Tolerant: stops at the first malformed byte and returns what was read.
    """
    vals = []
    i = 0
    try:
        while i < len(blob):
            v, i = read_varint(blob, i)
            vals.append(v)
    except IndexError:
        pass
    return vals


def walk_pb_strict(data: bytes):
    """Like walk_pb but raises ValueError on the first malformed record.

    Safety gates must not be bypassable by a crafted prefix: the tolerant
    walker stops at the first malformed record, so a blacklisted field
    hidden behind garbage would never be seen (review 07.12 HIGH-2).
    Decoders keep using the tolerant walk_pb; gates use this one.
    """
    fields = []
    i = 0
    n = len(data)
    while i < n:
        try:
            key, i = read_varint(data, i)
        except IndexError:
            raise ValueError("truncated field key at offset %d" % i)
        fnum, wt = key >> 3, key & 7
        if fnum == 0:
            raise ValueError("field number 0 at offset %d" % i)
        try:
            if wt == 0:
                val, i = read_varint(data, i)
                fields.append((fnum, "varint", val))
            elif wt == 2:
                ln, i = read_varint(data, i)
                if i + ln > n:
                    raise ValueError("truncated bytes field %d" % fnum)
                fields.append((fnum, "bytes", data[i:i + ln]))
                i += ln
            elif wt == 5:
                if i + 4 > n:
                    raise ValueError("truncated fixed32 field %d" % fnum)
                fields.append((fnum, "fixed32", data[i:i + 4]))
                i += 4
            elif wt == 1:
                if i + 8 > n:
                    raise ValueError("truncated fixed64 field %d" % fnum)
                fields.append((fnum, "fixed64", data[i:i + 8]))
                i += 8
            else:
                raise ValueError("invalid wire type %d for field %d"
                                 % (wt, fnum))
        except IndexError:
            raise ValueError("truncated value for field %d" % fnum)
    return fields


def walk_pb(data: bytes):
    """Minimal protobuf walker. Returns list of (field, kind, value).

    kind: 'varint' | 'bytes' | 'fixed32' | 'fixed64' | 'wt<N>' | 'truncated'.
    Tolerant: stops at the first malformed record instead of raising.
    Safety gates that must not be bypassed use walk_pb_strict instead.
    """
    fields = []
    i = 0
    n = len(data)
    while i < n:
        try:
            key, i = read_varint(data, i)
        except IndexError:
            break
        fnum = key >> 3
        wt = key & 7
        try:
            if wt == 0:
                val, i = read_varint(data, i)
                fields.append((fnum, "varint", val))
            elif wt == 2:
                ln, i = read_varint(data, i)
                if i + ln > n:
                    fields.append((fnum, "truncated", None))
                    break
                fields.append((fnum, "bytes", data[i:i + ln]))
                i += ln
            elif wt == 5:
                if i + 4 > n:
                    fields.append((fnum, "truncated", None))
                    break
                fields.append((fnum, "fixed32", data[i:i + 4]))
                i += 4
            elif wt == 1:
                if i + 8 > n:
                    fields.append((fnum, "truncated", None))
                    break
                fields.append((fnum, "fixed64", data[i:i + 8]))
                i += 8
            else:
                fields.append((fnum, "wt%d" % wt, None))
                break
        except IndexError:
            fields.append((fnum, "truncated", None))
            break
    return fields