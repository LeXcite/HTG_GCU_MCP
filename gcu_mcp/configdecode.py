"""Structural dump of a configuration segment blob.

Scope: recursive protobuf walk with ASCII inference - enough for an AI
agent to read "field 14: str(8) 'Freq_In2'" and "field 3: varint 1044"
out of a raw segment. Semantic (named-field) decoding waits for the
.proto assembly (PLAN_AND_SECURITY.md step 2); until then field names
are the schema numbers from data/schema_proto.txt.

The blob layout itself is verified first (commands.check_segment_blob:
[u32 len][protobuf body][u32 vendor crc]) - an erased or corrupt blob
is refused instead of dumped as junk.
"""
from gcu_mcp import commands, pb

# a LEN field this printable is shown as a string, not walked
_PRINTABLE_RATIO = 0.85
# recursion cap for nested submessages (review 07.12 L16): a specifically
# nested segment must not turn the dump into a RecursionError; past the cap
# the bytes are shown as hex instead of being walked deeper.
MAX_WALK_DEPTH = 48


def _is_printable(payload: bytes) -> bool:
    if not payload:
        return False
    printable = sum(1 for c in payload if 32 <= c < 127)
    return printable / len(payload) >= _PRINTABLE_RATIO


def _strict_walk(payload: bytes, indent: str, depth: int = 0) -> list | None:
    """Walk payload as protobuf; return indented lines, or None.

    None means "does not parse cleanly to the end" (or the depth cap is
    reached) - the caller then shows the bytes as hex instead of guessing.
    This is what lets a 2-byte submessage (e.g. 08 01 = {field 1: varint
    1}) get structured output.
    """
    if depth > MAX_WALK_DEPTH:
        return None
    lines = []
    i = 0
    n = len(payload)
    while i < n:
        try:
            key, i = pb.read_varint(payload, i)
        except IndexError:
            return None
        fnum, wt = key >> 3, key & 7
        try:
            if wt == 0:
                val, i = pb.read_varint(payload, i)
                lines.append("%s%d: varint %d" % (indent, fnum, val))
            elif wt == 2:
                ln, i = pb.read_varint(payload, i)
                if i + ln > n:
                    return None
                val = payload[i:i + ln]
                i += ln
                if _is_printable(val):
                    text = "".join(chr(c) if 32 <= c < 127 else "."
                                   for c in val)
                    lines.append("%s%d: str(%d) %r"
                                 % (indent, fnum, ln, text))
                    continue
                sub = (_strict_walk(val, indent + "    ", depth + 1)
                       if val else None)
                if sub is not None:
                    lines.append("%s%d: submessage(%d):" % (indent, fnum, ln))
                    lines.extend(sub)
                elif ln <= 24:
                    lines.append("%s%d: bytes(%d) %s"
                                 % (indent, fnum, ln, val.hex(" ")))
                else:
                    lines.append("%s%d: bytes(%d) %s ..."
                                 % (indent, fnum, ln, val[:24].hex(" ")))
            elif wt == 5:
                if i + 4 > n:
                    return None
                lines.append("%s%d: fixed32 %d"
                             % (indent, fnum, int.from_bytes(payload[i:i + 4],
                                                             "little")))
                i += 4
            elif wt == 1:
                if i + 8 > n:
                    return None
                lines.append("%s%d: fixed64 %d"
                             % (indent, fnum, int.from_bytes(payload[i:i + 8],
                                                             "little")))
                i += 8
            else:
                return None
        except IndexError:
            return None
    return lines


def walk_tree(payload: bytes, indent: str = "",
              max_hex: int = 24) -> list:
    """Recursively dump protobuf records as indented lines.

    Tolerant at the top level: a truncated or malformed record ends that
    branch with a note instead of raising (the dump must never fail on raw
    unit data). LEN fields that parse cleanly are recursed into (see
    _strict_walk); the rest are shown as hex.
    """
    lines = []
    for fnum, kind, val in pb.walk_pb(payload):
        if kind == "varint":
            lines.append("%s%d: varint %d" % (indent, fnum, val))
        elif kind == "bytes":
            if _is_printable(val or b""):
                text = "".join(chr(c) if 32 <= c < 127 else "."
                               for c in val)
                lines.append("%s%d: str(%d) %r" % (indent, fnum, len(val), text))
                continue
            sub = _strict_walk(val, indent + "    ") if val else None
            if sub is not None:
                lines.append("%s%d: submessage(%d):" % (indent, fnum, len(val)))
                lines.extend(sub)
            elif len(val) <= max_hex:
                lines.append("%s%d: bytes(%d) %s"
                             % (indent, fnum, len(val), val.hex(" ")))
            else:
                lines.append("%s%d: bytes(%d) %s ..."
                             % (indent, fnum, len(val), val[:max_hex].hex(" ")))
        elif kind == "fixed32":
            v = int.from_bytes(val, "little") if val else 0
            lines.append("%s%d: fixed32 %d" % (indent, fnum, v))
        elif kind == "fixed64":
            v = int.from_bytes(val, "little") if val else 0
            lines.append("%s%d: fixed64 %d" % (indent, fnum, v))
        elif kind == "truncated":
            lines.append("%s%d: <truncated>" % (indent, fnum))
        else:
            lines.append("%s%d: <%s>" % (indent, fnum, kind))
    return lines


def dump_segment(data: bytes) -> str:
    """Verify a segment blob and return its structural dump as text.

    Raises ValueError when the blob fails verification (wrong size, bad
    vendor CRC, erased) - dumping junk would mislead the reader.
    """
    chk = commands.check_segment_blob(data)
    if not chk["ok"]:
        raise ValueError("segment blob invalid: %s"
                         % (chk["error"] or "crc mismatch"))
    body = data[4:4 + chk["body_len"]]
    header = "segment blob: %d bytes, body %d, crc ok" % (len(data),
                                                          chk["body_len"])
    return "\n".join([header] + walk_tree(body))
