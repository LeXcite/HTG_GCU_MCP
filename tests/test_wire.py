"""Tests for gcu_mcp.wire - CRC, COBS and frame layer.

Vectors are the confirmed wire contract (PROTOCOL_GCU.md sections 2/6/6.3):
- crc32c check value for "123456789" = 0xE3069283
- Ping(seq=1) frame on the wire (capture 06.12.2026)
- segment-0 trailer verified 06.12: vendor CRC32 over data[:-4] = 0x16E48839
"""
import importlib.util
import os
import random

import pytest
from conftest import CAP_SEG0, MCP_ROOT

from gcu_mcp import wire

CRC_TABLE_FILE = os.path.join(MCP_ROOT, "data", "crc32_table.py")

# Ping(seq=1), unversioned payload 3a 02 08 01 - exact bytes from the 06.12 capture.
PING_PAYLOAD = bytes.fromhex("3a020801")
PING_FRAME = bytes.fromhex("02020204 0da0bc15 1f643ace b93a020801 00".replace(" ", ""))


class TestCrc32c:
    def test_check_value(self):
        assert wire.crc32c(b"123456789") == 0xE3069283

    def test_empty(self):
        assert wire.crc32c(b"") == 0x00000000

    def test_incremental_matches_one_shot(self):
        data = bytes(range(256)) * 3
        assert wire.crc32c(data[:100] + data[100:]) == wire.crc32c(data)


class TestVendorCrc32:
    def test_table_matches_data_crc32_table(self):
        """Runtime-generated table must equal the bundle-extracted table."""
        spec = importlib.util.spec_from_file_location("crc32_table", CRC_TABLE_FILE)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        assert wire._vendor_table() == mod.CRC32_TABLE

    @pytest.mark.skipif(not os.path.exists(CAP_SEG0), reason="capture missing")
    def test_segment0_trailer_vector(self):
        data = open(CAP_SEG0, "rb").read()
        trailer = int.from_bytes(data[-4:], "little")
        assert wire.vendor_crc32(data[:-4]) == trailer == 0x16E48839

    def test_empty(self):
        assert wire.vendor_crc32(b"") == 0


class TestCobs:
    @pytest.mark.parametrize("data,expected", [
        (b"\x41\x00\x42", bytes.fromhex("02410242")),
        (b"", bytes.fromhex("01")),
        (b"\x00", bytes.fromhex("0101")),
        (b"\x00\x00", bytes.fromhex("010101")),
        (b"\x41\x42\x43", bytes.fromhex("04414243")),
    ])
    def test_encode_vectors(self, data, expected):
        assert wire.cobs_encode(data) == expected

    def test_encode_254_escape(self):
        big = b"\x41" * 254
        enc = wire.cobs_encode(big)
        assert len(enc) == 256
        assert enc[0] == 0xFF
        assert enc[-1] == 0x01
        assert wire.cobs_decode(enc) == big

    def test_roundtrip_random(self):
        rnd = random.Random(1234)
        for _ in range(200):
            data = bytes(rnd.choice((0, rnd.randrange(1, 256)))
                         for _ in range(rnd.randrange(0, 600)))
            assert wire.cobs_decode(wire.cobs_encode(data)) == data

    def test_decode_rejects_embedded_zero(self):
        assert wire.cobs_decode(b"\x02\x00\x42") is None


class TestFrames:
    def test_ping_frame_exact_vector(self):
        assert wire.build_frame(PING_PAYLOAD) == PING_FRAME

    def test_roundtrip(self):
        payload = bytes.fromhex("0801 3a02080a".replace(" ", ""))
        frame = wire.build_frame(payload)
        frames, rest = wire.parse_frames(frame + b"\xff\xfe")
        assert len(frames) == 1
        status, dec = frames[0]
        assert status == "valid"
        assert dec[12:] == payload
        assert rest == b"\xff\xfe"

    def test_header_layout(self):
        frame = wire.build_frame(PING_PAYLOAD)
        frames, _ = wire.parse_frames(frame)
        dec = frames[0][1]
        assert dec[0:2] == b"\x02\x00"          # magic
        assert int.from_bytes(dec[2:4], "little") == len(PING_PAYLOAD)
        assert wire.crc32c(dec[12:]) == int.from_bytes(dec[4:8], "little")
        assert wire.crc32c(dec[:8]) == int.from_bytes(dec[8:12], "little")

    def test_badcrc_status(self):
        frame = bytearray(wire.build_frame(PING_PAYLOAD))
        frame[-2] ^= 0xFF  # corrupt the COBS stream tail (payload byte)
        frames, _ = wire.parse_frames(bytes(frame))
        assert frames[0][0] in ("badcrc", "decode_err")

    def test_short_status(self):
        short = wire.cobs_encode(b"\x02\x00\x05\x00") + b"\x00"  # len=5 but no payload
        frames, _ = wire.parse_frames(short)
        assert frames[0][0] == "short"

    def test_incomplete_frame_is_remainder(self):
        frame = wire.build_frame(PING_PAYLOAD)
        frames, rest = wire.parse_frames(frame[:-3])
        assert frames == []
        assert rest == frame[:-3]

    def test_payload_too_long_rejected(self):
        with pytest.raises(ValueError):
            wire.build_frame(b"\x00" * (wire.MAX_PAYLOAD + 1))

    def test_multi_frame_stream(self):
        stream = wire.build_frame(PING_PAYLOAD) + wire.build_frame(b"\x9a\x03\x00")
        frames, rest = wire.parse_frames(stream)
        assert rest == b""
        assert [f[0] for f in frames] == ["valid", "valid"]
        assert frames[0][1][12:] == PING_PAYLOAD
        assert frames[1][1][12:] == b"\x9a\x03\x00"