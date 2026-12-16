"""Tests for gcu_mcp.commands - payload builders and response decoders.

Every TX vector here was confirmed on the wire 06.12.2026 (PROTOCOL_GCU.md
sections 6.1/6.2) or computed from the schema field numbers (Command oneof,
schema_proto.txt lines 412-507). The blacklist encodes PLAN_AND_SECURITY.md
section 3: erase/bootloader/firmware/key-exchange commands must not exist in
the server code at all.
"""
import os

import pytest
from conftest import CAP_SEG0

from gcu_mcp import commands, pb, wire


class TestBuilders:
    def test_ping(self):
        assert commands.ping(1) == bytes.fromhex("08013a020801")
        assert commands.ping(10) == bytes.fromhex("08013a02080a")

    def test_get_device_id(self):
        assert commands.get_device_id() == bytes.fromhex("0801920300")

    def test_get_firmware_id(self):
        assert commands.get_firmware_id() == bytes.fromhex("08019a0300")

    def test_fault_get_fault_count(self):
        assert commands.fault_get_fault_count() == bytes.fromhex("0801d20a00")

    def test_fault_get_faults(self):
        # field 171 LEN 0: 171<<3|2 = 1370 -> varint da 0a
        assert commands.fault_get_faults() == bytes.fromhex("0801da0a00")

    def test_logger_start_packed(self):
        assert commands.logger_start([0, 1, 2, 3]) == \
            bytes.fromhex("0801a20606120400010203")

    def test_logger_start_unpacked(self):
        assert commands.logger_start([0, 1], packed=False) == \
            bytes.fromhex("0801a2060410 001001".replace(" ", ""))

    def test_logger_start_mode_passive(self):
        assert commands.logger_start([], mode=1) == bytes.fromhex("0801a206021801")

    def test_logger_start_frequency(self):
        assert commands.logger_start([], frequency=100) == bytes.fromhex("0801a206020864")

    def test_logger_get_data(self):
        assert commands.logger_get_data() == bytes.fromhex("0801b20600")

    def test_logger_stop(self):
        assert commands.logger_stop() == bytes.fromhex("0801aa0600")

    def test_read_config(self):
        # field 151 LEN 2 {segment=0}
        assert commands.read_config(0) == bytes.fromhex("0801ba09020800")
        assert commands.read_config(2) == bytes.fromhex("0801ba09020802")

    def test_write_config(self):
        # field 150 LEN 6 {segment=3, data=2 bytes aa bb}
        assert commands.write_config(3, b"\xaa\xbb") == \
            bytes.fromhex("0801b20906080312 02aabb".replace(" ", ""))

    @pytest.mark.parametrize("builder", [
        lambda: commands.read_config(-1),
        lambda: commands.write_config(-1, b"\xaa"),
        lambda: commands.logger_start([-1]),
    ])
    def test_negative_values_rejected(self, builder):
        # pb_varint would loop forever on a negative value (HIGH-1)
        with pytest.raises(ValueError):
            builder()


class TestBlacklist:
    @pytest.mark.parametrize("field", [2, 3, 4, 5, 10])
    def test_field_is_blacklisted(self, field):
        # firmware/key-exchange plane: never in the server, no gate exists
        assert field in commands.COMMAND_BLACKLIST

    @pytest.mark.parametrize("field", [152, 162])
    def test_destructive_fields_gated_not_blacklisted(self, field):
        # erase family: reachable only with --allow-destructive + confirm
        # (decision 07.12), so NOT in the never-blacklist anymore
        assert field not in commands.COMMAND_BLACKLIST
        assert field in commands.DESTRUCTIVE_FIELDS

    def test_read_only_fields_are_state_free(self):
        for field in (7, 50, 51, 102, 151, 170, 171, 220):
            assert field in commands.READ_ONLY_FIELDS
            assert field not in commands.COMMAND_BLACKLIST
            assert field not in commands.DESTRUCTIVE_FIELDS

    @pytest.mark.parametrize("name", [
        # erase_config moved here-out 07.12: the erase family is gated
        # (--allow-destructive + confirm), not absent - its builder exists
        # and is tested in test_reset_erase.py / test_new_decoders.py
        "reset_to_bootloader", "firmware_public_key",
        "encryption_public_key", "aes_key", "key_exchange",
        "firmware_upload", "calibration_erase",
    ])
    def test_no_builder_exists(self, name):
        assert not hasattr(commands, name)

    def test_read_commands_not_blacklisted(self):
        for field in (50, 51, 100, 101, 102, 150, 151, 170, 171):
            assert field not in commands.COMMAND_BLACKLIST

    def test_raw_command_builds_versioned_field(self):
        # raw_command(220, b"\x08\x01") = Command{version=1, scopeData={..}}
        # field 220 LEN 2: key (220<<3)|2 = 1762 -> varint e2 0d
        assert commands.raw_command(220, b"\x08\x01") == \
            bytes.fromhex("0801e20d020801")

    @pytest.mark.parametrize("field", [0, 1, -5])
    def test_raw_command_rejects_bad_field(self, field):
        with pytest.raises(ValueError):
            commands.raw_command(field, b"")

    def test_blacklist_uses_named_constants(self):
        assert commands.COMMAND_BLACKLIST == \
            frozenset({2, 3, 4, 5, 10})
        assert commands.DESTRUCTIVE_FIELDS == \
            frozenset({commands.FIELD_ERASE_CONFIG,
                       commands.FIELD_CALIBRATION_ERASE})


class TestDecoders:
    def test_pong(self):
        out = commands.decode_response(bytes.fromhex("08012202080a"))
        assert out["kind"] == "pong"
        assert out["seq_no"] == 10

    def test_firmware_id(self):
        out = commands.decode_response(bytes.fromhex("08019a030608800410 8002".replace(" ", "")))
        assert out["kind"] == "firmwareId"
        assert out["major"] == 512
        assert out["minor"] == 256
        assert out["build"] == 0

    def test_fault_count(self):
        out = commands.decode_response(bytes.fromhex("0801d20a020807"))
        assert out["kind"] == "faultGetFaultCount"
        assert out["active_fault_count"] == 7

    def test_logger_started(self):
        out = commands.decode_response(bytes.fromhex("0801a20600"))
        assert out["kind"] == "loggerStarted"

    def test_logger_stopped(self):
        out = commands.decode_response(bytes.fromhex("0801aa0600"))
        assert out["kind"] == "loggerStopped"

    def test_logger_data_with_seq(self):
        payload = bytes.fromhex("0801b2060c080112 03010203 18add9b504".replace(" ", ""))
        out = commands.decode_response(payload)
        assert out["kind"] == "loggerData"
        assert out["seq_no"] == 1
        assert out["data"] == [1, 2, 3]
        assert isinstance(out["timestamp"], int) and out["timestamp"] > 0

    def test_logger_data_seq_omitted(self):
        # proto3: seqNo=0 absent; data=[1,1]; no timestamp
        payload = bytes.fromhex("0801b2060412020101")
        out = commands.decode_response(payload)
        assert out["seq_no"] == 0
        assert out["data"] == [1, 1]

    def test_read_config_with_echo(self):
        # {segment=2, data=ff 00}
        out = commands.decode_response(bytes.fromhex("0801ba09061002 1a02ff00".replace(" ", "")))
        assert out["kind"] == "readConfiguration"
        assert out["result"] == 0
        assert out["segment"] == 2
        assert out["data"] == b"\xff\x00"

    def test_read_config_seg0_no_echo(self):
        # segment 0: result and segment both absent (proto3 defaults)
        out = commands.decode_response(bytes.fromhex("0801ba09041a02abcd"))
        assert out["result"] == 0
        assert out["segment"] == 0
        assert out["data"] == b"\xab\xcd"

    def test_read_config_error_result(self):
        out = commands.decode_response(bytes.fromhex("0801ba09020865"))
        assert out["result"] == 101
        assert commands.RESULT_NAMES[101] == "notSupported"

    def test_write_config(self):
        out = commands.decode_response(bytes.fromhex("0801b209041001 1802".replace(" ", "")))
        assert out["kind"] == "writeConfiguration"
        assert out["segment"] == 1
        assert out["bytes_written"] == 2

    def test_faults_list(self):
        # FaultGetFaultsResp{faults=[FaultItem{type=1,category=1,fault_id=3}]}
        item = (pb.pb_varint_field(1, 1) + pb.pb_varint_field(3, 1)
                + pb.pb_varint_field(4, 3))
        payload = pb.pb_varint_field(1, 1) + pb.pb_bytes_field(171, pb.pb_bytes_field(1, item))
        out = commands.decode_response(payload)
        assert out["kind"] == "faultGetFaults"
        assert out["faults"][0]["fault_id"] == 3
        assert out["faults"][0]["category"] == 1

    def test_unknown_response(self):
        out = commands.decode_response(bytes.fromhex("0801"))
        assert out["kind"] == "unknown"
        assert out["version"] == 1


class TestSegmentBlob:
    def _blob(self, body: bytes, corrupt_trailer=False, wrong_len=False) -> bytes:
        crc = wire.vendor_crc32(len(body).to_bytes(4, "little") + body)
        if corrupt_trailer:
            crc ^= 0xDEADBEEF
        declared = len(body) + 1 if wrong_len else len(body)
        return declared.to_bytes(4, "little") + body + crc.to_bytes(4, "little")

    def test_ok(self):
        info = commands.check_segment_blob(self._blob(b"hello world"))
        assert info["ok"] is True
        assert info["body_len"] == 11
        assert info["crc_ok"] is True

    def test_corrupt_trailer(self):
        info = commands.check_segment_blob(self._blob(b"hello world", corrupt_trailer=True))
        assert info["ok"] is False
        assert info["crc_ok"] is False

    def test_wrong_declared_len(self):
        info = commands.check_segment_blob(self._blob(b"hello world", wrong_len=True))
        assert info["ok"] is False

    def test_too_short(self):
        info = commands.check_segment_blob(b"\x01\x02")
        assert info["ok"] is False

    def test_trailing_bytes_reported(self):
        # valid body + trailer, then extra bytes: structurally wrong and
        # the error must say why (crc_ok alone would not)
        blob = self._blob(b"hello world") + b"\x00\x00"
        info = commands.check_segment_blob(blob)
        assert info["ok"] is False
        assert info["crc_ok"] is False
        assert "trailing" in info["error"]

    @pytest.mark.skipif(not os.path.exists(CAP_SEG0), reason="capture missing")
    def test_real_seg0_vector(self):
        data = open(CAP_SEG0, "rb").read()
        info = commands.check_segment_blob(data)
        assert info["ok"] is True
        assert info["body_len"] == 795
        assert len(data) == 803