"""Tests for gcu_mcp.pb - minimal protobuf layer.

Vectors are the confirmed wire payloads (PROTOCOL_GCU.md section 6.2,
selftest of tools/cobs_probe.py).
"""
import pytest

from gcu_mcp import pb


class TestVarint:
    @pytest.mark.parametrize("value,expected", [
        (0, b"\x00"),
        (1, b"\x01"),
        (127, b"\x7f"),
        (128, b"\x80\x01"),
        (300, b"\xac\x02"),
        (1044, b"\x94\x08"),
        (2200, b"\x98\x11"),
        (16383, b"\xff\x7f"),
        (16384, b"\x80\x80\x01"),
    ])
    def test_encode(self, value, expected):
        assert pb.pb_varint(value) == expected

    @pytest.mark.parametrize("value", [0, 1, 127, 128, 300, 1044, 2200, 16383, 65535, 2**32 - 1])
    def test_roundtrip(self, value):
        enc = pb.pb_varint(value)
        got, next_i = pb.read_varint(enc, 0)
        assert got == value
        assert next_i == len(enc)

    @pytest.mark.parametrize("value", [-1, -1044])
    def test_negative_raises_not_hangs(self, value):
        # a negative value would loop forever in the shift (HIGH-1);
        # the builder must reject it immediately
        with pytest.raises(ValueError):
            pb.pb_varint(value)


class TestBuilders:
    def test_key(self):
        assert pb.pb_key(1, 0) == b"\x08"
        assert pb.pb_key(7, 2) == b"\x3a"
        assert pb.pb_key(100, 2) == bytes.fromhex("a206")
        assert pb.pb_key(151, 2) == bytes.fromhex("ba09")

    def test_varint_field(self):
        assert pb.pb_varint_field(1, 1) == b"\x08\x01"

    def test_bytes_field(self):
        assert pb.pb_bytes_field(7, b"\x08\x01") == bytes.fromhex("3a020801")

    def test_packed_u32_empty_is_omitted(self):
        assert pb.pb_packed_u32(2, []) == b""

    def test_packed_u32(self):
        assert pb.pb_packed_u32(2, [0, 1, 2, 3]) == bytes.fromhex("120400010203")

    def test_unpacked_u32(self):
        assert pb.pb_unpacked_u32(2, [0, 1]) == bytes.fromhex("10001001")


class TestWalk:
    def test_pong_response(self):
        # Response{version=1, pong{seq_no=1}} from the 06.12 wire log
        fields = pb.walk_pb(bytes.fromhex("080122020801"))
        assert fields == [(1, "varint", 1), (4, "bytes", b"\x08\x01")]

    def test_firmware_id_response(self):
        fields = pb.walk_pb(bytes.fromhex("08019a030608800410 8002".replace(" ", "")))
        assert (1, "varint", 1) in fields
        sub = next(v for f, k, v in fields if k == "bytes" and f == 51)
        assert pb.walk_pb(sub) == [(1, "varint", 512), (2, "varint", 256)]

    def test_fixed32_and_fixed64(self):
        blob = pb.pb_key(9, 1) + b"\x01" * 8 + pb.pb_key(8, 5) + b"\x02" * 4
        fields = pb.walk_pb(blob)
        assert fields[0] == (9, "fixed64", b"\x01" * 8)
        assert fields[1] == (8, "fixed32", b"\x02" * 4)

    def test_truncated(self):
        # length byte promises 10 bytes, only 2 present
        fields = pb.walk_pb(bytes.fromhex("120a0102"))
        assert fields[-1][1] == "truncated"

    def test_empty(self):
        assert pb.walk_pb(b"") == []

    def test_logger_data_packed_roundtrip(self):
        # DataloggerDataResp{seqNo=1, data=[7,1044,2200], timestamp=9268397}
        inner = (pb.pb_varint_field(1, 1)
                 + pb.pb_packed_u32(2, [7, 1044, 2200])
                 + pb.pb_varint_field(3, 9268397))
        resp = pb.pb_varint_field(1, 1) + pb.pb_bytes_field(102, inner)
        fields = pb.walk_pb(resp)
        sub = next(v for f, k, v in fields if f == 102)
        parsed = pb.walk_pb(sub)
        assert parsed[0] == (1, "varint", 1)
        assert parsed[1][0] == 2 and parsed[1][1] == "bytes"
        values, i = [], 0
        blob = parsed[1][2]
        while i < len(blob):
            v, i = pb.read_varint(blob, i)
            values.append(v)
        assert values == [7, 1044, 2200]
        assert (3, "varint", 9268397) in parsed