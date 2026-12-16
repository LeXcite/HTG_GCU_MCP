"""Curated reset (field 9) and erase_config (field 152) tools.

Reset wire vector pinned from the 07.12 live probe (PROTOCOL_GCU 6.6):
TX 08 01 4a 01 00 rebooted the unit; no answer comes back (the unit
restarts), so LinkTimeout is the EXPECTED outcome, not a failure.

Erase response vector pinned from journal_eraseprobe_20261207_025841.log:
08 01 c2 09 02 10 01 (segment 1, result 0).

erase_config policy: --allow-destructive at server start AND confirm=True
(per-call), plus a Rule-#2 style pre-read: the current blob is backed up
before erasing; an already-erased 8x0xFF segment needs no backup; a failed
pre-read aborts the erase.
"""
import contextlib

import pytest

from gcu_mcp import commands, pb, safeguards, server, transport

RESET_VEC = bytes.fromhex("08014a0100")
ERASE_RESP_SEG1_OK = bytes.fromhex("0801c209021001")
ERASED_BLOB = b"\xff" * 8


def _read_resp(segment: int, data: bytes) -> bytes:
    """Response{version=1, readConfiguration={result=0, segment, data}}."""
    inner = (pb.pb_varint_field(1, 0)
             + pb.pb_varint_field(2, segment)
             + pb.pb_bytes_field(3, data))
    return pb.pb_varint_field(1, 1) + pb.pb_bytes_field(151, inner)


class SeqFakeLink:
    """Fake link whose per-field responses are popped in order."""

    # approved bench-unit serial (identity guard; these tests model the
    # bench unit - test_unit_guards.py covers foreign/unknown/flag cases)
    unit_serial = "GCU2204187"

    def __init__(self, responses):
        self.port = "COMX"
        self.is_open = True
        self.responses = {k: list(v) for k, v in responses.items()}
        self.requests = []

    @contextlib.contextmanager
    def transaction(self):
        yield

    def exchange(self, payload, note="", timeout=None):
        if not self.is_open:
            raise transport.LinkError("link not open")
        self.requests.append(payload)
        for fnum, _kind, _val in pb.walk_pb(payload):
            if fnum == commands.FIELD_VERSION:
                continue
            queue = self.responses.get(fnum)
            if queue:
                item = queue.pop(0)
                if isinstance(item, Exception):
                    raise item
                return item
        raise transport.LinkTimeout("no answer (fake)")


class TestResetBuilder:
    def test_reset_vector_matches_live_probe(self):
        # PROTOCOL_GCU 6.6: the exact bytes that rebooted the unit
        assert commands.reset() == RESET_VEC

    def test_reset_field_constant(self):
        assert commands.FIELD_RESET == 9


class TestResetTool:
    def test_sends_vector_and_reports_expected_reboot(self):
        link = SeqFakeLink({9: [transport.LinkTimeout("unit rebooting")]})
        tools = server.GcuTools(link)
        out = tools.reset(confirm=True)
        assert out["sent"] is True
        assert out["reboot_expected"] is True
        assert link.requests[0] == RESET_VEC

    def test_timeout_is_not_an_error(self):
        # the expected wire outcome (no answer, unit reboots) must not raise
        link = SeqFakeLink({9: [transport.LinkTimeout("silent")]})
        tools = server.GcuTools(link)
        out = tools.reset(confirm=True)  # must not raise
        assert "note" in out

    def test_unexpected_answer_is_reported(self):
        # Response{version=1, result=0} - the bare CommandResult shape
        resp = (pb.pb_varint_field(1, 1) + pb.pb_varint_field(3, 0))
        link = SeqFakeLink({9: [resp]})
        tools = server.GcuTools(link)
        out = tools.reset(confirm=True)
        assert out["sent"] is True
        assert out.get("response", {}).get("kind") == "result"

    def test_requires_confirm(self):
        link = SeqFakeLink({9: [transport.LinkTimeout("x")]})
        tools = server.GcuTools(link)
        with pytest.raises(safeguards.GuardError):
            tools.reset()
        assert link.requests == []

    def test_real_link_error_propagates(self):
        link = SeqFakeLink({9: [transport.LinkError("write failed")]})
        tools = server.GcuTools(link)
        with pytest.raises(transport.LinkError, match="write failed"):
            tools.reset(confirm=True)

    def test_link_gone_counts_as_reboot(self):
        # the unit reboots and disappears from the USB bus mid-read: the
        # transport raises LinkGone (a LinkError family) - for reset() this
        # is an expected outcome, not a failure
        link = SeqFakeLink({9: [transport.LinkGone("read failed: port gone")]})
        tools = server.GcuTools(link)
        out = tools.reset(confirm=True)
        assert out["sent"] is True
        assert out["reboot_expected"] is True


class TestEraseBuilder:
    def test_erase_request_shape(self):
        # Command{version=1, eraseConfiguration={segment=1}}
        vec = commands.erase_config(1)
        assert vec == (bytes.fromhex("0801")
                       + bytes.fromhex("c209")
                       + bytes.fromhex("02")
                       + bytes.fromhex("0801"))

    def test_negative_segment_refused(self):
        with pytest.raises(ValueError):
            commands.erase_config(-1)


class TestEraseTool:
    def _tools(self, responses, tmp_path, allow=True):
        link = SeqFakeLink(responses)
        tools = server.GcuTools(link, backup_dir=str(tmp_path),
                                allow_destructive=allow)
        return tools, link

    def test_requires_allow_destructive(self, tmp_path):
        tools, _ = self._tools({}, tmp_path, allow=False)
        with pytest.raises(safeguards.GuardError, match="destructive"):
            tools.erase_config(0, confirm=True)

    def test_requires_confirm(self, tmp_path):
        tools, link = self._tools({}, tmp_path)
        with pytest.raises(safeguards.GuardError, match="confirm"):
            tools.erase_config(0)
        assert link.requests == []

    def test_happy_path_backs_up_then_erases(self, tmp_path):
        blob = bytes(range(60))  # a real >16 B blob
        link = SeqFakeLink({
            151: [_read_resp(0, blob), _read_resp(0, ERASED_BLOB)],
            152: [ERASE_RESP_SEG1_OK.replace(b"\x10\x01", b"\x10\x00")],
        })
        tools = server.GcuTools(link, backup_dir=str(tmp_path),
                                allow_destructive=True)
        out = tools.erase_config(0, confirm=True)
        assert out["erased"] is True
        assert out["result"] == 0
        # backup happened and holds the pre-erase blob
        assert out["backup"] is not None
        with open(out["backup"], "rb") as f:
            assert f.read() == blob
        # readback reports the erased state
        assert out["readback_all_ff"] is True
        # wire order: read -> erase -> readback (version field excluded)
        fields = [f for r in link.requests for f, _k, _v in pb.walk_pb(r)
                  if f != 1]
        assert fields == [151, 152, 151]

    def test_erased_segment_needs_no_backup(self, tmp_path):
        link = SeqFakeLink({
            151: [_read_resp(4, ERASED_BLOB), _read_resp(4, ERASED_BLOB)],
            152: [bytes.fromhex("0801c209021004")],  # segment 4, result 0
        })
        tools = server.GcuTools(link, backup_dir=str(tmp_path),
                                allow_destructive=True)
        out = tools.erase_config(4, confirm=True)
        assert out["erased"] is True
        assert out["backup"] is None
        assert "erased" in out["backup_note"]

    def test_failed_preread_aborts_before_erase(self, tmp_path):
        link = SeqFakeLink({
            151: [transport.LinkTimeout("silent")],
            152: [ERASE_RESP_SEG1_OK],
        })
        tools = server.GcuTools(link, backup_dir=str(tmp_path),
                                allow_destructive=True)
        with pytest.raises(safeguards.GuardError, match="abort"):
            tools.erase_config(0, confirm=True)
        # the erase itself was never sent
        assert all(152 not in [f for f, _k, _v in pb.walk_pb(r)]
                   for r in link.requests)

    def test_foreign_preread_frame_aborts(self, tmp_path):
        # a stale/wrong-plane frame instead of readConfiguration -> refuse
        foreign = pb.pb_varint_field(1, 1) + pb.pb_bytes_field(4, b"")  # pong
        link = SeqFakeLink({151: [foreign], 152: [ERASE_RESP_SEG1_OK]})
        tools = server.GcuTools(link, backup_dir=str(tmp_path),
                                allow_destructive=True)
        with pytest.raises(safeguards.GuardError):
            tools.erase_config(0, confirm=True)
