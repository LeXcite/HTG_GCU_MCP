"""Tests for the MCP server layer: fault-table parser, GcuTools logic (with a
fake link, no hardware) and tool/resource registration on the MCPServer."""
import asyncio
import contextlib
import inspect
import os

import pytest
from conftest import FAULTS_TXT
from conftest import seg_blob as _seg_blob

from gcu_mcp import faulttable, pb, safeguards, server, transport


class FakeLink:
    """Scripted stand-in for GcuLink: maps request oneof field -> response."""

    # approved bench-unit serial: the identity guard lets state-changing
    # operations through for this fake (test_unit_guards.py covers the
    # foreign/unknown/flag cases explicitly)
    unit_serial = "GCU2204187"

    def __init__(self, responses):
        self.responses = dict(responses)
        self.requests = []

    @contextlib.contextmanager
    def transaction(self):
        yield

    def exchange(self, payload, note="", timeout=None):
        self.requests.append(payload)
        for fnum, _kind, _val in pb.walk_pb(payload):
            if fnum != 1 and fnum in self.responses:
                return self.responses[fnum]
        raise transport.LinkTimeout("no answer (fake)")

    def ping(self, expected_seq=None, timeout=None):
        return expected_seq if expected_seq is not None else 1

    def close(self):
        pass


PONG = bytes.fromhex("080122020801")
FW = bytes.fromhex("08019a0306088004108002")
FAULT_COUNT = bytes.fromhex("0801d20a020807")
STARTED = bytes.fromhex("0801a20600")
STOPPED = bytes.fromhex("0801aa0600")
LOGGER_DATA = bytes.fromhex("0801b2060c0801120301020318add9b504")


class TestFaultTable:
    SAMPLE = (
        "Category 1 — Configuration faults\n"
        "0x0003\tInput ID duplication\tInput ID\tTwo inputs share an ID.\n"
        "0x0004\tInput unknown type\tInput type value\tConfig requests unknown type.\n"
        "Category 2 — Runtime faults\n"
        "0x0103\tSomething else\t0\tAdvice here.\n"
    )

    def test_parses_categories_and_codes(self):
        table = faulttable.parse_fault_table(self.SAMPLE)
        assert table[(1, 0x0003)]["name"] == "Input ID duplication"
        assert table[(1, 0x0004)]["advice"].startswith("Config requests")
        assert table[(2, 0x0103)]["name"] == "Something else"

    def test_missing_file_gives_empty(self):
        assert faulttable.parse_fault_table("") == {}

    def test_real_mirror_file(self):
        if not os.path.exists(FAULTS_TXT):
            pytest.skip("mirror missing")
        with open(FAULTS_TXT, encoding="utf-8") as f:
            table = faulttable.parse_fault_table(f.read())
        assert len(table) > 20
        assert table[(1, 0x0003)]["name"] == "Input ID duplication"


class TestGcuTools:
    def _tools(self, responses, **kw):
        link = FakeLink(responses)
        return server.GcuTools(link, **kw), link

    def test_ping(self):
        tools, _ = self._tools({7: PONG})
        assert tools.ping()["ok"] is True

    def test_info_firmware(self):
        tools, _ = self._tools({51: FW, 50: b""})
        out = tools.info()
        assert out["firmware"]["major"] == 512
        assert out["firmware"]["minor"] == 256
        # FW is the live in-car vector (build field absent); the 8.8 decode
        # must still yield the vendor strings (PROTOCOL_GCU 5 item 4)
        assert out["firmware"]["version"] == "2.0.1"
        assert out["firmware"]["version_loader"] == "2.0.10"

    def test_info_device_id_silence_tolerant(self):
        # no 50 in responses -> exchange raises LinkTimeout -> note, not crash
        tools, _ = self._tools({51: FW})
        out = tools.info()
        assert out["device_id"] is None
        assert any("no answer" in n or "silent" in n for n in out["notes"])

    def test_faults_with_description(self):
        item = (pb.pb_varint_field(1, 1) + pb.pb_varint_field(3, 1)
                + pb.pb_varint_field(4, 3))
        inner = pb.pb_bytes_field(1, item)  # FaultGetFaultsResp{faults=[item]}
        faults_resp = pb.pb_varint_field(1, 1) + pb.pb_bytes_field(171, inner)
        table = {(1, 3): {"name": "Input ID duplication", "param": "Input ID",
                          "advice": "Give each input a unique ID."}}
        tools, _ = self._tools({170: FAULT_COUNT, 171: faults_resp}, fault_table=table)
        out = tools.faults()
        assert out["active_fault_count"] == 7
        assert out["faults"][0]["fault_id"] == 3
        assert out["faults"][0]["description"] == "Input ID duplication"

    def test_logger_flow(self):
        tools, _link = self._tools({100: STARTED, 102: LOGGER_DATA, 101: STOPPED})
        assert tools.logger_start([0, 1, 2, 3])["started"] is True
        out = tools.logger_get()
        assert out["data"] == [1, 2, 3]
        assert out["seq_no"] == 1
        assert tools.logger_stop()["stopped"] is True

    def test_read_config_crc_ok(self):
        body = b"\x1a\x0c" + bytes(10)
        resp_data = pb.pb_bytes_field(151,
                                            pb.pb_bytes_field(3, _seg_blob(body)))
        resp_data = pb.pb_varint_field(1, 1) + resp_data
        tools, _ = self._tools({151: resp_data})
        out = tools.read_config(0)
        assert out["length"] == len(_seg_blob(body))
        assert out["crc_ok"] is True
        assert out["sha256"]

    def test_segments_refuses_high_without_force(self):
        tools, _ = self._tools({151: PONG})
        with pytest.raises(ValueError, match="force"):
            tools.segments(max_segment=13)

    def test_segments_matrix(self):
        erased = _seg_blob(b"\xff" * 8)
        resp = pb.pb_varint_field(1, 1) + pb.pb_bytes_field(
            151, pb.pb_bytes_field(3, erased))
        tools, _ = self._tools({151: resp})
        out = tools.segments(max_segment=1)
        assert len(out["segments"]) == 2
        assert out["warning"]

    def test_write_config_requires_confirm(self, tmp_path):
        tools, _ = self._tools({151: PONG}, backup_dir=str(tmp_path))
        with pytest.raises(safeguards.GuardError):
            tools.write_config(0, "aabb", confirm=False)

    def test_write_config_refuses_8byte_backup(self, tmp_path):
        # current segment content is an 8-byte erased blob -> backup refused,
        # and NO write command may be sent
        erased = pb.pb_varint_field(1, 1) + pb.pb_bytes_field(
            151, pb.pb_bytes_field(3, b"\xff" * 8))
        tools, link = self._tools({151: erased}, backup_dir=str(tmp_path))
        with pytest.raises(safeguards.GuardError):
            tools.write_config(0, "aabbccdd", confirm=True)
        assert self._writes_sent(link) == []

    def test_write_config_backup_then_write(self, tmp_path):
        body = bytes(range(40))
        read_resp = pb.pb_varint_field(1, 1) + pb.pb_bytes_field(
            151, pb.pb_bytes_field(3, _seg_blob(body)))
        write_resp = pb.pb_varint_field(1, 1) + pb.pb_bytes_field(
            150, pb.pb_varint_field(1, 0))
        tools, _link = self._tools({151: read_resp, 150: write_resp},
                                   backup_dir=str(tmp_path))
        out = tools.write_config(0, body.hex(), confirm=True)
        assert out["written"] is True
        assert os.path.exists(out["backup"])
        assert open(out["backup"], "rb").read() == _seg_blob(body)

    def test_info_firmware_foreign_frame_noted(self):
        # getFirmwareId answered with a pong (stale/foreign frame): the
        # tool must note it, not report firmware={None, None, None}
        tools, _ = self._tools({51: PONG, 50: b""})
        out = tools.info()
        assert out["firmware"] is None
        assert any("kind" in n for n in out["notes"])

    def test_read_config_reports_blob_error(self):
        # valid body + trailer + extra bytes: structurally wrong blob;
        # the error text must reach the tool output, not just crc_ok=False
        bad = _seg_blob(b"hello world") + b"\x00\x00"
        resp_data = pb.pb_varint_field(1, 1) + pb.pb_bytes_field(
            151, pb.pb_bytes_field(3, bad))
        tools, _ = self._tools({151: resp_data})
        out = tools.read_config(0)
        assert out["crc_ok"] is False
        assert "trailing" in out["error"]

    def _writes_sent(self, link):
        return [r for r in link.requests
                if any(f == 150 for f, _k, _v in pb.walk_pb(r))]

    def test_read_config_negative_segment_rejected(self):
        tools, link = self._tools({})
        with pytest.raises(ValueError):
            tools.read_config(-1)
        assert link.requests == []

    def test_logger_start_negative_input_rejected(self):
        tools, link = self._tools({})
        with pytest.raises(ValueError):
            tools.logger_start([-1])
        assert link.requests == []

    def test_write_config_empty_data_refused(self, tmp_path):
        tools, link = self._tools({151: PONG}, backup_dir=str(tmp_path))
        with pytest.raises(safeguards.GuardError, match="empty"):
            tools.write_config(0, "", confirm=True)
        assert self._writes_sent(link) == []

    def test_write_config_refuses_foreign_backup(self, tmp_path):
        # backup read answered with a pong (stale/foreign frame in the
        # buffer) -> the backup would be of nothing; refuse before writing
        tools, link = self._tools({151: PONG}, backup_dir=str(tmp_path))
        with pytest.raises(safeguards.GuardError, match="readConfiguration"):
            tools.write_config(0, "aabb", confirm=True)
        assert self._writes_sent(link) == []

    def test_write_config_written_false_on_error_result(self, tmp_path):
        body = bytes(range(40))
        read_resp = pb.pb_varint_field(1, 1) + pb.pb_bytes_field(
            151, pb.pb_bytes_field(3, _seg_blob(body)))
        write_resp = pb.pb_varint_field(1, 1) + pb.pb_bytes_field(
            150, pb.pb_varint_field(1, 1))  # result=flashWriteError
        tools, _ = self._tools({151: read_resp, 150: write_resp},
                               backup_dir=str(tmp_path))
        out = tools.write_config(0, body.hex(), confirm=True)
        assert out["written"] is False

    def test_segments_hard_cap_even_with_force(self):
        tools, _ = self._tools({})
        with pytest.raises(ValueError, match="cap"):
            tools.segments(max_segment=10**6, force=True)

    # ---- raw_exchange (universal access, gated) -----------------------------

    def test_raw_exchange_read_field_needs_no_confirm(self):
        resp = pb.pb_varint_field(1, 1) + pb.pb_bytes_field(220, b"")
        tools, link = self._tools({220: resp})
        out = tools.raw_exchange(220, "")
        # 220 decodes as scopeData since the 07.12 decoder batch
        assert out["kind"] == "scopeData"
        assert "raw_hex" in out
        assert len(link.requests) == 1

    def test_raw_exchange_state_field_requires_confirm(self):
        tools, link = self._tools({172: pb.pb_varint_field(1, 1)})
        with pytest.raises(safeguards.GuardError, match="confirm"):
            tools.raw_exchange(172, "")
        assert link.requests == []

    def test_raw_exchange_destructive_needs_flag(self):
        tools, link = self._tools({152: pb.pb_varint_field(1, 1)})
        with pytest.raises(safeguards.GuardError, match="destructive"):
            tools.raw_exchange(152, "", confirm=True)
        assert link.requests == []

    def test_raw_exchange_destructive_with_flag_and_confirm(self):
        # 07.12 policy evolution (review M4): raw field 152 is pre-read and
        # backup-verified too - the escape hatch is not an easier way to
        # destroy a segment than the curated tool. The fake must answer the
        # pre-read; an erased blob needs no backup (allow_erased path).
        read_resp = (pb.pb_varint_field(1, 1)
                     + pb.pb_bytes_field(
                         151, pb.pb_varint_field(1, 0)
                         + pb.pb_bytes_field(3, b"\xff" * 8)))
        tools, link = self._tools({151: read_resp,
                                   152: pb.pb_varint_field(1, 1)},
                                  allow_destructive=True)
        out = tools.raw_exchange(152, "", confirm=True)
        assert "raw_hex" in out
        assert out["backup"] is None  # already-erased segment
        assert len(link.requests) == 2  # pre-read + erase

    def test_raw_exchange_blacklist_never(self):
        # field 10 = keyExchange: no flag, no confirm reaches it
        tools, link = self._tools({})
        with pytest.raises(safeguards.GuardError, match="blacklist"):
            tools.raw_exchange(10, "", confirm=True)
        assert link.requests == []

    def test_raw_exchange_bad_field(self):
        tools, link = self._tools({})
        with pytest.raises(ValueError):
            tools.raw_exchange(1, "")
        assert link.requests == []

    # ---- decode_config -------------------------------------------------------

    def test_decode_config_returns_dump(self):
        body = b"\x1a\x02\x08\x01"  # LEN field 3 {varint 1}
        resp_data = pb.pb_varint_field(1, 1) + pb.pb_bytes_field(
            151, pb.pb_bytes_field(3, _seg_blob(body)))
        tools, _ = self._tools({151: resp_data})
        out = tools.decode_config(0)
        assert out["crc_ok"] is True
        assert out["dump"]
        assert any("varint 1" in line for line in out["dump"])


class TestServerRegistration:
    @staticmethod
    def _sync(value):
        """Resolve an MCP SDK call that may be sync or awaitable."""
        return asyncio.run(value) if inspect.isawaitable(value) else value

    def test_tools_and_resources_registered(self):
        srv = server.build_server(transport.GcuLink("COMX"),
                                  fault_table={(1, 3): {"name": "x", "param": "", "advice": ""}})
        tools = self._sync(srv.list_tools())
        names = {t.name for t in tools}
        expected = {"ping", "info", "faults", "logger_start",
                    "logger_stop", "logger_get", "read_config",
                    "segments", "write_config", "raw_exchange",
                    "decode_config"}
        assert expected <= names
        resources = self._sync(srv.list_resources())
        uris = {str(r.uri) for r in resources}
        assert any("opcodes" in u for u in uris)
        assert any("faults" in u for u in uris)
        assert any("protocol" in u for u in uris)

    def test_forbidden_commands_absent_from_tools(self):
        srv = server.build_server(transport.GcuLink("COMX"))
        tools = self._sync(srv.list_tools())
        names = {t.name for t in tools}
        # firmware/key-exchange plane: never a tool, no gate exists
        for banned in ("write_calibration", "firmware", "key_exchange",
                       "bootloader"):
            assert banned not in names
        # erase_config EXISTS since the 07.12 policy evolution (erase family
        # moved from "absent" to "gated"): --allow-destructive + confirm +
        # pre-read backup; its refusals are tested in test_reset_erase.py
        assert "erase_config" in names


class TestErrorTranslation:
    """Expected failures must reach the client with their reason.

    The MCP SDK hides the text of any non-ToolError exception (it treats
    them as crashes: "the exception's own text stays on the server"), so
    an agent would see only "Error executing tool X". The tool wrappers
    therefore translate the domain families - ValueError (caller input),
    GuardError (safety refusal), LinkError (transport) - into ToolError
    with the original message. Real crashes stay hidden by design.
    """

    @staticmethod
    def _call(srv, name, args):
        """Run one tool call; return the raised exception."""
        try:
            asyncio.run(srv.call_tool(name, args))
        except Exception as exc:  # the test asserts on the exception itself
            return exc
        raise AssertionError("call succeeded, expected a refusal")

    def test_guard_error_reason_reaches_client(self):
        srv = server.build_server(transport.GcuLink("COMX"))
        err = self._call(srv, "raw_exchange",
                         {"field": 172, "payload_hex": ""})
        assert "confirm" in str(err)

    def test_destructive_reason_reaches_client(self):
        srv = server.build_server(transport.GcuLink("COMX"))
        err = self._call(srv, "raw_exchange",
                         {"field": 152, "payload_hex": "", "confirm": True})
        assert "destructive" in str(err)

    def test_value_error_reason_reaches_client(self):
        srv = server.build_server(transport.GcuLink("COMX"))
        err = self._call(srv, "raw_exchange", {"field": 1, "payload_hex": ""})
        assert "field" in str(err)

    def test_link_error_reason_reaches_client(self):
        class DeadLink:
            def ping(self):
                raise transport.LinkError("port died mid-session")

            def exchange(self, *args, **kwargs):
                raise transport.LinkError("port died mid-session")

        srv = server.build_server(DeadLink())
        err = self._call(srv, "ping", {})
        assert "port died" in str(err)

    def test_unexpected_crash_stays_hidden(self):
        # a bug (not a domain family) must NOT leak its text to the client
        class BrokenLink:
            def ping(self):
                raise RuntimeError("internal state corrupted")

        srv = server.build_server(BrokenLink())
        err = self._call(srv, "ping", {})
        assert "internal state corrupted" not in str(err)