"""Wave-2 runtime-handle plane: faultClean (172), virtualInputSet (111),
ioTunerSetInputParam (200).

Builders and decoders are pinned to the 07.12 live wire vectors
(captures/journal_20261207_014158.log, bench unit, fw
512.256.0). Per project rule the vectors are the hardware contract: change
them only with a new wire capture.

virtualInputOverride (110) has NO test here on purpose: the unit is silent
to it (PROTOCOL_GCU 5 item 9) - no wire vector exists to pin.
"""
import asyncio
import inspect

import pytest
from test_server import FakeLink

from gcu_mcp import commands, safeguards, server, transport

# ---- wire vectors (journal_20261207_014158.log) ----------------------------

# faultClean: request and response are the same bytes (both empty messages)
FAULT_CLEAN_VECTOR = bytes.fromhex("0801e20a00")
# VirtualInputSet{id=1}: request and response also coincide (same shape)
VI_SET_VECTOR = bytes.fromhex("0801fa06020801")
# IoTunerSetInputParamReq{inputId=255, paramId=0 (default, omitted)}
IOT_REQ_255_0 = bytes.fromhex("0801c20c0308ff01")
# IoTunerSetInputParamReq{inputId=3, paramId=7}
IOT_REQ_3_7 = bytes.fromhex("0801c20c0408031007")
# Resp{inputId=255, status=3 InputIdOutOfRange}
IOT_RESP_OOR = bytes.fromhex("0801c20c0508ff011803")
# Resp{inputId=1, paramId=0xFFFFFFFF, status omitted (=0 Ok)} - sweep probe
IOT_RESP_OK_SWEEP = bytes.fromhex("0801c20c08080110ffffffff0f")


class TestRuntimeBuilders:
    def test_fault_clean_vector(self):
        assert commands.fault_clean() == FAULT_CLEAN_VECTOR

    def test_virtual_input_set_vector(self):
        assert commands.virtual_input_set(1) == VI_SET_VECTOR

    def test_io_tuner_vector_param_zero_omitted(self):
        # proto3: paramId=0 is indistinguishable from omitted - not sent
        assert commands.io_tuner_set_input_param(255, 0) == IOT_REQ_255_0

    def test_io_tuner_vector_with_param(self):
        assert commands.io_tuner_set_input_param(3, 7) == IOT_REQ_3_7

    @pytest.mark.parametrize("call", [
        lambda: commands.virtual_input_set(-1),
        lambda: commands.virtual_input_set(2 ** 32),
        lambda: commands.io_tuner_set_input_param(-1, 0),
        lambda: commands.io_tuner_set_input_param(0, -5),
        lambda: commands.io_tuner_set_input_param(0, 2 ** 32),
    ])
    def test_ids_outside_uint32_refused(self, call):
        with pytest.raises(ValueError):
            call()


class TestRuntimeDecoders:
    def test_fault_clean_kind(self):
        out = commands.decode_response(FAULT_CLEAN_VECTOR)
        assert out["kind"] == "faultClean"

    def test_virtual_input_set_echo(self):
        out = commands.decode_response(VI_SET_VECTOR)
        assert out["kind"] == "virtualInputSet"
        assert out["virtual_input_id"] == 1

    def test_io_tuner_out_of_range(self):
        out = commands.decode_response(IOT_RESP_OOR)
        assert out["kind"] == "ioTunerSetInputParam"
        assert out["input_id"] == 255
        assert out["status"] == 3
        assert out["status_name"] == "InputIdOutOfRange"

    def test_io_tuner_ok_status_omitted(self):
        # proto3 default: absent status field means Ok
        out = commands.decode_response(IOT_RESP_OK_SWEEP)
        assert out["kind"] == "ioTunerSetInputParam"
        assert out["input_id"] == 1
        assert out["param_id"] == 0xFFFFFFFF
        assert out["status"] == 0
        assert out["status_name"] == "Ok"


class TestRuntimeTools:
    def _tools(self, responses):
        link = FakeLink(responses)
        return server.GcuTools(link), link

    def test_fault_clean_sends_vector(self):
        tools, link = self._tools({172: FAULT_CLEAN_VECTOR})
        out = tools.fault_clean(confirm=True)
        assert out["cleared"] is True
        assert link.requests[0] == FAULT_CLEAN_VECTOR

    def test_fault_clean_requires_confirm(self):
        tools, _ = self._tools({172: FAULT_CLEAN_VECTOR})
        with pytest.raises(safeguards.GuardError):
            tools.fault_clean()

    def test_virtual_input_set_echo(self):
        tools, link = self._tools({111: VI_SET_VECTOR})
        out = tools.virtual_input_set(1, confirm=True)
        assert out["echo_ok"] is True
        assert link.requests[0] == VI_SET_VECTOR

    def test_virtual_input_set_requires_confirm(self):
        tools, _ = self._tools({111: VI_SET_VECTOR})
        with pytest.raises(safeguards.GuardError):
            tools.virtual_input_set(1)

    def test_io_tuner_reports_status(self):
        tools, link = self._tools({200: IOT_RESP_OOR})
        out = tools.io_tuner_set_input_param(255, confirm=True)
        assert out["status_name"] == "InputIdOutOfRange"
        assert out["accepted"] is False
        assert link.requests[0] == IOT_REQ_255_0

    def test_io_tuner_ok_accepted(self):
        tools, _ = self._tools({200: IOT_RESP_OK_SWEEP})
        out = tools.io_tuner_set_input_param(1, 0xFFFFFFFF, confirm=True)
        assert out["accepted"] is True
        assert out["status_name"] == "Ok"

    def test_io_tuner_requires_confirm(self):
        tools, _ = self._tools({200: IOT_RESP_OOR})
        with pytest.raises(safeguards.GuardError):
            tools.io_tuner_set_input_param(255)


class TestRuntimeRegistration:
    def test_new_tools_registered(self):
        srv = server.build_server(transport.GcuLink("COMX"))
        listing = srv.list_tools()
        resolved = asyncio.run(listing) if inspect.isawaitable(listing) else listing
        names = {t.name for t in resolved}
        assert {"fault_clean", "virtual_input_set",
                "io_tuner_set_input_param"} <= names
