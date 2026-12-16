"""CAN candump plane (fields 15/16/17): start/stop capture, unsolicited
frame interception in the transport, decode, and the curated tools.

CandumpResp (schema_proto.txt candump.proto): canId=1, timestamp=2, msgId=3,
isExtended=4, data=5(bytes), isFd=6, isBrs=7. The unit streams these as
Response{version=1, candump=17: bytes} frames while a capture is active;
they must be captured, never returned as the answer to some other request.

No live wire vector exists yet (first bench probe pending) - synthetic
vectors below are schema-derived and get pinned by a journal capture once
the live probe runs (PROTOCOL_GCU 6.8).
"""
import collections
import contextlib

import pytest

from gcu_mcp import commands, pb, safeguards, server, transport, wire


def _resp(field: int, inner: bytes) -> bytes:
    """Response{version=1, <field>: inner}."""
    return pb.pb_varint_field(1, 1) + pb.pb_bytes_field(field, inner)


def _candump_inner(can_id=0x1A2, ts=99, msg_id=7, data=b"\x01\x02",
                   extended=0, is_fd=0, is_brs=0) -> bytes:
    inner = (pb.pb_varint_field(1, can_id)
             + pb.pb_varint_field(2, ts)
             + pb.pb_varint_field(3, msg_id))
    if extended:
        inner += pb.pb_varint_field(4, 1)
    if data:
        inner += pb.pb_bytes_field(5, data)
    if is_fd:
        inner += pb.pb_varint_field(6, 1)
    if is_brs:
        inner += pb.pb_varint_field(7, 1)
    return inner


CANDUMP_FRAME = wire.build_frame(_resp(17, _candump_inner()))
PONG_FRAME = wire.build_frame(bytes.fromhex("080122020801"))

# Command{version=1, candumpStart={}} / candumpStop={} - field 15/16 LEN 0
CANDUMP_START_VEC = bytes.fromhex("08017a00")
CANDUMP_STOP_VEC = bytes.fromhex("0801820100")


class CandumpFakeSerial:
    """pyserial stand-in scripted with rx chunks (test_transport pattern)."""

    instances = []

    def __init__(self, **kwargs):
        self.written = []
        self.rx_chunks = list(getattr(CandumpFakeSerial, "next_rx", []))
        self.closed = False
        CandumpFakeSerial.instances.append(self)

    def write(self, data):
        self.written.append(bytes(data))
        return len(data)

    def flush(self):
        pass

    def read(self, n):
        if self.rx_chunks:
            return self.rx_chunks.pop(0)
        return b""

    def close(self):
        self.closed = True


@pytest.fixture(autouse=True)
def _fake_serial(monkeypatch):
    CandumpFakeSerial.instances = []
    monkeypatch.setattr(transport.serial, "Serial", CandumpFakeSerial)
    yield
    CandumpFakeSerial.next_rx = []


class TestTransportInterception:
    def test_candump_frame_captured_not_returned(self):
        # a candump frame arrives BEFORE the real answer: exchange must skip
        # it (capture) and return the pong payload
        CandumpFakeSerial.next_rx = [CANDUMP_FRAME, PONG_FRAME]
        link = transport.GcuLink("COMX")
        link.open()
        out = link.exchange(bytes.fromhex("08013a020801"), timeout=1.0)
        assert out == bytes.fromhex("080122020801")
        frames, dropped = link.candump_frames()
        assert dropped == 0
        assert len(frames) == 1
        assert frames[0] == _candump_inner()
        link.close()

    def test_candump_frames_clear(self):
        CandumpFakeSerial.next_rx = [CANDUMP_FRAME, PONG_FRAME]
        link = transport.GcuLink("COMX")
        link.open()
        link.exchange(bytes.fromhex("08013a020801"), timeout=1.0)
        frames, _ = link.candump_frames(clear=True)
        assert len(frames) == 1
        frames2, _ = link.candump_frames()
        assert frames2 == []
        link.close()

    def test_buffer_overflow_counts_dropped(self):
        CandumpFakeSerial.next_rx = [CANDUMP_FRAME, CANDUMP_FRAME,
                                     CANDUMP_FRAME, PONG_FRAME]
        link = transport.GcuLink("COMX", candump_cap=2)
        link.open()
        link.exchange(bytes.fromhex("08013a020801"), timeout=1.0)
        frames, dropped = link.candump_frames()
        assert len(frames) == 2      # ring kept the newest
        assert dropped == 1          # the oldest was dropped
        link.close()

    def test_capture_survives_close(self):
        CandumpFakeSerial.next_rx = [CANDUMP_FRAME, PONG_FRAME]
        link = transport.GcuLink("COMX")
        link.open()
        link.exchange(bytes.fromhex("08013a020801"), timeout=1.0)
        link.close()
        frames, _ = link.candump_frames()
        assert len(frames) == 1      # readable after disconnect

    def test_candump_frame_journaled(self, tmp_path):
        import os
        CandumpFakeSerial.next_rx = [CANDUMP_FRAME, PONG_FRAME]
        path = os.path.join(str(tmp_path), "j.log")
        link = transport.GcuLink("COMX", journal_path=path)
        link.open()
        link.exchange(bytes.fromhex("08013a020801"), timeout=1.0)
        link.close()
        text = open(path, encoding="utf-8").read()
        assert "candump" in text


class TestCandumpDecode:
    def test_decode_full_frame(self):
        d = commands.decode_candump(_candump_inner())
        assert d["can_id"] == 0x1A2
        assert d["timestamp"] == 99
        assert d["msg_id"] == 7
        assert d["is_extended"] is False
        assert d["data_hex"] == "01 02"
        assert d["is_fd"] is False
        assert d["is_brs"] is False

    def test_decode_flags(self):
        d = commands.decode_candump(
            _candump_inner(extended=1, is_fd=1, is_brs=1, data=b""))
        assert d["is_extended"] is True
        assert d["is_fd"] is True
        assert d["is_brs"] is True
        assert d["data_hex"] == ""

    def test_decode_response_kind_candump(self):
        out = commands.decode_response(_resp(17, _candump_inner()))
        assert out["kind"] == "candump"
        assert out["can_id"] == 0x1A2


class TestCandumpBuilders:
    def test_start_vector(self):
        assert commands.candump_start() == CANDUMP_START_VEC

    def test_stop_vector(self):
        assert commands.candump_stop() == CANDUMP_STOP_VEC


class CandumpToolLink:
    """Fake link with candump buffer support for tool tests."""

    def __init__(self, responses=None, frames=None):
        self.port = "COMX"
        self.is_open = True
        self.responses = dict(responses or {})
        self._frames = collections.deque(frames or [])
        self._dropped = 0
        self.requests = []

    @contextlib.contextmanager
    def transaction(self):
        yield

    def candump_frames(self, clear=False):
        out = list(self._frames)
        if clear:
            self._frames.clear()
        return out, self._dropped

    def exchange(self, payload, note="", timeout=None):
        if not self.is_open:
            raise transport.LinkError("link not open")
        self.requests.append(payload)
        for fnum, _kind, _val in pb.walk_pb(payload):
            if fnum != commands.FIELD_VERSION and fnum in self.responses:
                return self.responses[fnum]
        raise transport.LinkTimeout("no answer (fake)")


class TestCandumpTools:
    def test_start_sends_vector(self):
        # real response shape: Response{version=1, candumpStart={}}
        start_resp = pb.pb_varint_field(1, 1) + pb.pb_bytes_field(15, b"")
        link = CandumpToolLink({15: start_resp})
        tools = server.GcuTools(link)
        out = tools.candump_start(confirm=True)
        assert out["started"] is True
        assert link.requests[0] == CANDUMP_START_VEC

    def test_start_requires_confirm(self):
        tools = server.GcuTools(CandumpToolLink({15: b""}))
        with pytest.raises(safeguards.GuardError):
            tools.candump_start()

    def test_stop_sends_vector(self):
        stop_resp = pb.pb_varint_field(1, 1) + pb.pb_bytes_field(16, b"")
        link = CandumpToolLink({16: stop_resp})
        tools = server.GcuTools(link)
        out = tools.candump_stop(confirm=True)
        assert out["stopped"] is True
        assert link.requests[0] == CANDUMP_STOP_VEC

    def test_stop_requires_confirm(self):
        tools = server.GcuTools(CandumpToolLink({16: b""}))
        with pytest.raises(safeguards.GuardError):
            tools.candump_stop()

    def test_read_decodes_and_limits(self):
        frames = [_candump_inner(can_id=i) for i in range(5)]
        link = CandumpToolLink(frames=frames)
        tools = server.GcuTools(link)
        out = tools.candump_read(limit=2)
        assert out["count"] == 5
        assert len(out["frames"]) == 2
        assert out["frames"][-1]["can_id"] == 4  # newest kept
        assert out["cleared"] is False

    def test_read_clear(self):
        link = CandumpToolLink(frames=[_candump_inner()])
        tools = server.GcuTools(link)
        out = tools.candump_read(clear=True)
        assert out["count"] == 1
        assert tools.candump_read()["count"] == 0

    def test_read_works_while_disconnected(self):
        # candump_read is a local buffer read - no wire, no guard
        link = CandumpToolLink(frames=[_candump_inner()])
        link.is_open = False
        tools = server.GcuTools(link)
        assert tools.candump_read()["count"] == 1
