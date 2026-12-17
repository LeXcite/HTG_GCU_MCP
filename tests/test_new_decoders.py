"""Decoder batch for the Response oneof fields that had no decoder before
the 07.12 night pass (schema-derived synthetic vectors; each plane gets
pinned live wire vectors as it is probed - PROTOCOL_GCU 6.8).

Covers: bare result(3), publicKey(5), candump start/stop(15/16), CAN setup/
send(20/21/30), virtualInputOverride(110), pid tuner(120-123), map tuner
(130-137), eraseConfiguration(152), writeCalibration(155), driver
calibration(160-162), scope(220), isoTp(250/251).
"""
import pytest

from gcu_mcp import commands, pb


def _resp(field: int, inner: bytes) -> bytes:
    return pb.pb_varint_field(1, 1) + pb.pb_bytes_field(field, inner)


def _var(*pairs):
    out = b""
    for f, v in pairs:
        out += pb.pb_varint_field(f, v)
    return out


class TestBareResult:
    def test_result_varint_response(self):
        # Response{version=1, result=3 (verifyError)} - no bytes field at all
        payload = pb.pb_varint_field(1, 1) + pb.pb_varint_field(3, 3)
        out = commands.decode_response(payload)
        assert out["kind"] == "result"
        assert out["result"] == 3
        assert out["result_name"] == "verifyError"

    def test_result_ok(self):
        payload = pb.pb_varint_field(1, 1) + pb.pb_varint_field(3, 0)
        out = commands.decode_response(payload)
        assert out["kind"] == "result"
        assert out["result_name"] == "ok"


class TestIdentityAndKeys:
    def test_public_key(self):
        inner = (pb.pb_bytes_field(1, b"\x01\x02")
                 + pb.pb_bytes_field(2, b"\xaa\xbb"))
        out = commands.decode_response(_resp(5, inner))
        assert out["kind"] == "publicKey"
        assert out["serial_number"] == "0102"
        assert out["keychain"] == "aabb"

    def test_firmware_id_still_works(self):
        # regression: the bare-result fallback must not steal bytes-field kinds
        inner = _var((1, 512), (2, 256), (3, 0))
        out = commands.decode_response(_resp(51, inner))
        assert out["kind"] == "firmwareId"
        assert out["major"] == 512
        # vendor 8.8 packing (PROTOCOL_GCU 5 item 4): 512/256 = 0x0200/0x0100
        # -> studio "2.0.1", loader "2.0.10"
        assert out["version"] == "2.0.1"
        assert out["version_loader"] == "2.0.10"


class TestCanPlane:
    def test_candump_start_stop_kinds(self):
        assert commands.decode_response(_resp(15, b""))["kind"] == "candumpStart"
        assert commands.decode_response(_resp(16, b""))["kind"] == "candumpStop"

    @pytest.mark.parametrize("field,kind", [(20, "canSetupBaudrate"),
                                            (21, "canSetupTermination"),
                                            (30, "canSendMessage")])
    def test_can_result_families(self, field, kind):
        inner = _var((1, 0x123), (2, 1))
        out = commands.decode_response(_resp(field, inner))
        assert out["kind"] == kind
        assert out["can_id"] == 0x123
        assert out["result"] == 1
        assert out["result_name"] == "Fault"

    def test_can_ok_name(self):
        inner = _var((1, 7), (2, 0))
        out = commands.decode_response(_resp(30, inner))
        assert out["result_name"] == "Ok"


class TestVirtualInputOverride:
    def test_echo(self):
        out = commands.decode_response(_resp(110, _var((1, 4))))
        assert out["kind"] == "virtualInputOverride"
        assert out["virtual_input_id"] == 4


class TestPidTuner:
    def test_start_count(self):
        out = commands.decode_response(_resp(120, _var((1, 3))))
        assert out["kind"] == "pidTunerStart"
        assert out["pid_count"] == 3

    def test_set_echo(self):
        out = commands.decode_response(_resp(121, _var((1, 2))))
        assert out["kind"] == "pidTunerSet"
        assert out["pid_id"] == 2

    def test_get_pid(self):
        inner = _var((1, 1), (2, 10), (3, 20), (4, 30), (5, 0), (6, 100))
        out = commands.decode_response(_resp(122, inner))
        assert out["kind"] == "pidTunerGet"
        assert out["pid_id"] == 1
        assert out["p"] == 10
        assert out["i"] == 20
        assert out["d"] == 30
        assert out["low_limit"] == 0
        assert out["high_limit"] == 100

    def test_reset(self):
        # schema typo "pidTUnerReset" - the kind name here is corrected
        out = commands.decode_response(_resp(123, _var((1, 5))))
        assert out["kind"] == "pidTunerReset"
        assert out["pid_id"] == 5


class TestMapTuner:
    def test_start_count(self):
        out = commands.decode_response(_resp(130, _var((1, 12))))
        assert out["kind"] == "mapTunerStart"
        assert out["map_count"] == 12

    def test_get_map_details(self):
        inner = _var((1, 2), (2, 16), (3, 8))
        out = commands.decode_response(_resp(131, inner))
        assert out["kind"] == "mapTunerGetMapDetails"
        assert out["map_id"] == 2
        assert out["size_x"] == 16
        assert out["size_y"] == 8

    def test_set_map_label_result(self):
        inner = (_var((1, 1), (2, 0), (3, 3))
                 + _var((4, 1)))  # mapTunerWrongValue
        out = commands.decode_response(_resp(132, inner))
        assert out["kind"] == "mapTunerSetMapLabel"
        assert out["result"] == 1
        assert out["result_name"] == "mapTunerWrongValue"

    def test_get_map_label_raw(self):
        inner = (_var((1, 1), (2, 1), (3, 0))
                 + pb.pb_bytes_field(4, b"\x01\x02")
                 + _var((5, 0)))
        out = commands.decode_response(_resp(133, inner))
        assert out["kind"] == "mapTunerGetMapLabel"
        assert out["label_hex"] == "0102"
        assert out["result"] == 0

    def test_set_map_value_result(self):
        inner = _var((1, 1), (2, 2), (3, 3), (4, 3))  # MapNotFound
        out = commands.decode_response(_resp(134, inner))
        assert out["kind"] == "mapTunerSetMapValue"
        assert out["result_name"] == "mapTunerMapNotFound"

    def test_get_map_value_raw(self):
        inner = (_var((1, 1), (2, 0), (3, 0))
                 + pb.pb_bytes_field(4, b"\x7f")
                 + _var((5, 0)))
        out = commands.decode_response(_resp(135, inner))
        assert out["kind"] == "mapTunerGetMapValue"
        assert out["value_hex"] == "7f"

    def test_get_map_raw_collections(self):
        # repeated type17: keep every occurrence raw (bytes -> hex, varint -> int)
        inner = (_var((1, 3))
                 + pb.pb_bytes_field(2, b"\x01")
                 + _var((2, 2))
                 + pb.pb_bytes_field(3, b"\x09")
                 + _var((4, 100)))
        out = commands.decode_response(_resp(136, inner))
        assert out["kind"] == "mapTunerGetMap"
        assert out["map_id"] == 3
        assert out["x"] == ["01", 2]
        assert out["y"] == ["09"]
        assert out["values"] == [100]

    def test_get_last_get_value_raw(self):
        inner = (_var((1, 1))
                 + pb.pb_bytes_field(2, b"\x0a")
                 + pb.pb_bytes_field(3, b"\x0b")
                 + _var((4, 7)))
        out = commands.decode_response(_resp(137, inner))
        assert out["kind"] == "mapTunerGetLastGetValue"
        assert out["map_id"] == 1
        assert out["x_hex"] == "0a"
        assert out["y_hex"] == "0b"
        # value is a varint here, not bytes: reported raw
        assert out["value_raw"] == 7


class TestConfigPlaneAdditions:
    def test_erase_config_real_vector(self):
        # journal_eraseprobe_20261207_025841.log: erase of segment 1,
        # resp EraseConfigurationResp{segment=1, result omitted -> 0 ok}
        out = commands.decode_response(bytes.fromhex("0801c209021001"))
        assert out["kind"] == "eraseConfiguration"
        assert out["segment"] == 1
        assert out["result"] == 0
        assert out["result_name"] == "ok"

    def test_erase_config_verify_error(self):
        inner = _var((1, 3), (2, 2))  # result=verifyError, segment=2
        out = commands.decode_response(_resp(152, inner))
        assert out["result_name"] == "verifyError"
        assert out["segment"] == 2

    def test_write_calibration(self):
        inner = _var((1, 0), (2, 64))
        out = commands.decode_response(_resp(155, inner))
        assert out["kind"] == "writeCalibration"
        assert out["result"] == 0
        assert out["bytes_written"] == 64

    def test_calibration_status_names(self):
        out = commands.decode_response(_resp(161, _var((1, 2))))
        assert out["kind"] == "calibrationStatus"
        assert out["status"] == 2
        assert out["status_name"] == "Busy"

    def test_calibration_start_erase_kinds(self):
        assert commands.decode_response(_resp(160, b""))["kind"] == "calibrationStart"
        assert commands.decode_response(_resp(162, b""))["kind"] == "calibrationErase"


class TestScopeAndIsoTp:
    def test_scope_data(self):
        inner = (_var((1, 1), (3, 5), (4, 9))
                 + pb.pb_bytes_field(2, b"\x01\x02"))
        out = commands.decode_response(_resp(220, inner))
        assert out["kind"] == "scopeData"
        assert out["channel"] == 1
        assert out["sequence_no"] == 5
        assert out["timestamp"] == 9
        assert out["data_hex"] == "0102"

    def test_iso_tp_send_result(self):
        out = commands.decode_response(_resp(250, _var((1, 0x7E0), (2, 1))))
        assert out["kind"] == "isoTpSendMessage"
        assert out["target_id"] == 0x7E0
        assert out["result_name"] == "Fault"

    def test_iso_tp_push(self):
        inner = _var((1, 0x7E8)) + pb.pb_bytes_field(2, b"\x10\x14")
        out = commands.decode_response(_resp(251, inner))
        assert out["kind"] == "isoTpResp"
        assert out["source_id"] == 0x7E8
        assert out["data_hex"] == "1014"
