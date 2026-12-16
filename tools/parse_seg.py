"""parse_seg.py - decode a ReadConfiguration segment blob (offline).

Input: raw segment data as saved by cfgseg_scan.py (captures/cfgseg_*/segNN.bin).

Observed layout (segment 0 = Configuration, bench unit, fw 2.0.10,
capture 20261206_231142): a 4-byte little-endian header followed by nested
protobuf records grouped in top-level fields 3/4/5. The recursive dump below
prints every field with guessed names based on schema_proto.txt InputParam
hints (id=1, paramId=2, type=3, alias=5, limits 0x08-prefixed fields).

Usage:
    python -u parse_seg.py <segNN.bin> [--max-bytes 24]
"""
import argparse
import sys


def read_varint(buf, i):
    v = 0
    s = 0
    while True:
        b = buf[i]
        i += 1
        v |= (b & 0x7F) << s
        if not (b & 0x80):
            return v, i
        s += 7
        if s > 63:
            raise ValueError("varint too long at %d" % i)


def walk(buf, indent, out, max_bytes):
    """Recursively dump protobuf records; tolerates junk by stopping."""
    i = 0
    n = len(buf)
    while i < n:
        try:
            key, i = read_varint(buf, i)
        except IndexError:
            out.append("%s<cut off: varint key>" % indent)
            return
        f, wt = key >> 3, key & 7
        if wt == 0:
            try:
                v, i = read_varint(buf, i)
            except IndexError:
                out.append("%s%d: <cut off>" % (indent, f))
                return
            out.append("%s%d: varint %d" % (indent, f, v))
        elif wt == 2:
            try:
                ln, i = read_varint(buf, i)
            except IndexError:
                out.append("%s%d: <cut off: len>" % (indent, f))
                return
            if i + ln > n:
                out.append("%s%d: bytes len=%d OVERFLOWS (have %d)" % (indent, f, ln, n - i))
                return
            payload = buf[i:i + ln]
            # printable ASCII guess (alias strings, etc.)
            txt = "".join(chr(c) if 32 <= c < 127 else "." for c in payload)
            printable = sum(1 for c in payload if 32 <= c < 127)
            if ln and printable / ln > 0.85:
                out.append("%s%d: str(%d) %r" % (indent, f, ln, txt))
            elif ln <= max_bytes:
                out.append("%s%d: bytes(%d) %s" % (indent, f, ln, payload.hex(" ")))
            else:
                out.append("%s%d: bytes(%d) %s ..." % (
                    indent, f, ln, payload[:max_bytes].hex(" ")))
                out.append("%s  sub-walk:" % indent)
                walk(payload, indent + "    ", out, max_bytes)
            i += ln
        elif wt == 5:
            if i + 4 > n:
                out.append("%s%d: <cut off: i32>" % (indent, f))
                return
            import struct
            out.append("%s%d: fixed32 %d" % (indent, f, struct.unpack_from("<I", buf, i)[0]))
            i += 4
        elif wt == 1:
            if i + 8 > n:
                out.append("%s%d: <cut off: i64>" % (indent, f))
                return
            import struct
            out.append("%s%d: fixed64 %d" % (indent, f, struct.unpack_from("<Q", buf, i)[0]))
            i += 8
        else:
            out.append("%s%d: wired type %d - stopping here (%d of %d bytes consumed)"
                       % (indent, f, wt, i, n))
            return


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("path")
    ap.add_argument("--max-bytes", type=int, default=24)
    args = ap.parse_args()

    data = open(args.path, "rb").read()
    print("file %s, %d bytes" % (args.path, len(data)))
    if len(data) >= 4:
        hdr = int.from_bytes(data[:4], "little")
        print("header u32 LE = %d (0x%08x); body from offset 4" % (hdr, hdr))
        body = data[4:]
    else:
        body = data
    out = []
    walk(body, "", out, args.max_bytes)
    print("\n".join(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())