"""Wire layer: CRCs, COBS framing and the GCU link frame.

Algorithms are byte-faithful copies of the verified primitives in
tools/cobs_probe.py (reverse-engineered from the vendor's datalogger binary,
evidence in evidence/). The shared test vectors (tests/test_wire.py) are the contract:
change them only with a new wire capture.

Frame (PROTOCOL_GCU.md section 2):
    TX: COBS( 02 00 <len u16 LE> <crc32c(payload) u32 LE>
              <crc32c(header[0..7]) u32 LE> <payload> ) 00
    RX: stream split on 0x00; each segment COBS-decoded; unit discards unless
        size >= 12, size == len + 12, len <= 0x8000, hdr[0] != 0 and both
        CRCs match.

Two CRCs live in this product - do not mix them:
- crc32c (Castagnoli): the link frame, here and in the unit firmware.
- vendor_crc32 (poly 0x04C11DB7, init 0, no final XOR): config-file/segment
  trailer (data/crc32_table.py, bundle table B.bFB; verified 06.12 against
  the segment-0 trailer, tests/test_wire.py).
"""

MAX_PAYLOAD = 0x8000
HEADER_MAGIC = b"\x02\x00"

# ---------------------------------------------------------------- crc32c

_CRC_TABLE = []
for _i in range(256):
    _crc = _i
    for _ in range(8):
        _crc = (_crc >> 1) ^ (0x82F63B78 if _crc & 1 else 0)
    _CRC_TABLE.append(_crc)


def crc32c(data: bytes, crc: int = 0xFFFFFFFF) -> int:
    """Castagnoli CRC32C: init 0xFFFFFFFF, reflected poly 0x82F63B78, final ~crc.

    Check value: crc32c(b"123456789") == 0xE3069283.
    """
    for b in data:
        crc = (crc >> 8) ^ _CRC_TABLE[(crc ^ b) & 0xFF]
    return crc ^ 0xFFFFFFFF


# ---------------------------------------------------------------- vendor CRC32

_VENDOR_TABLE = None


def _vendor_table():
    """Non-reflected CRC32 table for poly 0x04C11DB7 (matches data/crc32_table.py).

    table[i] is the remainder of byte i placed in the top position:
    crc = i << 24, then 8 shifts with XOR of the polynomial on overflow.
    Check: table[1] == 0x04C11DB7.
    """
    global _VENDOR_TABLE
    if _VENDOR_TABLE is None:
        table = []
        for i in range(256):
            crc = i << 24
            for _ in range(8):
                crc = ((crc << 1) ^ 0x04C11DB7) if crc & 0x80000000 else crc << 1
                crc &= 0xFFFFFFFF
            table.append(crc)
        _VENDOR_TABLE = table
    return _VENDOR_TABLE


def vendor_crc32(data: bytes) -> int:
    """Vendor config CRC: poly 0x04C11DB7 normal form, init 0, no final XOR.

    Usage (bundle function aZr): r = (r << 8) ^ table[((r >>> 24) ^ byte) & 0xFF].
    Verified 06.12: segment-0 blob trailer == vendor_crc32(blob[:-4]).
    """
    table = _vendor_table()
    r = 0
    for b in data:
        r = ((r << 8) ^ table[((r >> 24) ^ b) & 0xFF]) & 0xFFFFFFFF
    return r


# ---------------------------------------------------------------- COBS

def cobs_encode(data: bytes) -> bytes:
    """COBS encode, faithful to encodeCobs @0x433780 (0xFF escape at 254)."""
    n = len(data)
    out = bytearray(n + n // 254 + 2)
    end = 1  # slot 0 reserved for the first code byte
    write_idx = 1
    code_slot = 0
    code = 1

    def put(i, v):
        nonlocal end
        out[i] = v
        end = max(end, i + 1)

    for b in data:
        if b == 0:
            put(code_slot, code)
            next_w = write_idx + 1
            code = 1
            code_slot = write_idx
            write_idx = next_w
        else:
            code = (code + 1) & 0xFF
            put(write_idx, b)
            next_w = write_idx + 1
            if code == 0xFF:
                # group reached 254 bytes: emit FF code, start a new group
                put(code_slot, 0xFF)
                next_w = write_idx + 2
                write_idx = write_idx + 1
                code = 1
                code_slot = write_idx
                write_idx = next_w
            else:
                write_idx = next_w
    put(code_slot, code)
    return bytes(out[:end])


def cobs_decode(segment: bytes):
    """COBS decode one 0x00-delimited segment; None if malformed.

    Mirrors the inline decoder in dataAvaliableCobs: implicit 0x00 is
    inserted between groups only (code != 0xFF and more bytes remain).
    """
    out = bytearray()
    i = 0
    n = len(segment)
    while i < n:
        code = segment[i]
        i += 1
        if code == 0:
            return None
        cnt = code - 1
        if i + cnt > n:
            return None
        out.extend(segment[i:i + cnt])
        i += cnt
        if code != 0xFF and i < n:
            out.append(0)
    return bytes(out)


# ---------------------------------------------------------------- frames

def build_frame(payload: bytes) -> bytes:
    """Build a complete TX frame: COBS(header+crcs+payload) + 0x00 delimiter."""
    if len(payload) > MAX_PAYLOAD:
        raise ValueError("payload too long (%d > %d)" % (len(payload), MAX_PAYLOAD))
    crc_a = crc32c(payload)
    hdr8 = HEADER_MAGIC + len(payload).to_bytes(2, "little") + crc_a.to_bytes(4, "little")
    crc_b = crc32c(hdr8)
    inner = hdr8 + crc_b.to_bytes(4, "little") + payload
    return cobs_encode(inner) + b"\x00"


def parse_frames(buf: bytes):
    """Split a raw stream on 0x00, decode and validate frames.

    Returns (frames, remainder) where frames is a list of (status, data):
    - 'valid'      data = decoded frame (12-byte header + payload)
    - 'badcrc'     data = decoded frame failing a CRC or size check
    - 'short'      data = decoded frame shorter than 12 bytes
    - 'decode_err' data = the raw COBS segment that failed to decode
    remainder = trailing bytes after the last complete 0x00-delimited segment.
    """
    frames = []
    while True:
        idx = buf.find(0)
        if idx < 0:
            break
        seg = buf[:idx]
        buf = buf[idx + 1:]
        dec = cobs_decode(seg)
        if dec is None:
            frames.append(("decode_err", seg))
            continue
        if len(dec) < 12:
            frames.append(("short", dec))
            continue
        ln = int.from_bytes(dec[2:4], "little")
        crc_a = int.from_bytes(dec[4:8], "little")
        crc_b = int.from_bytes(dec[8:12], "little")
        ok = (
            dec[0] != 0
            and ln <= MAX_PAYLOAD
            and len(dec) == ln + 12
            and crc32c(dec[:8]) == crc_b
            and crc32c(dec[12:12 + ln]) == crc_a
        )
        frames.append(("valid" if ok else "badcrc", dec))
    return frames, buf