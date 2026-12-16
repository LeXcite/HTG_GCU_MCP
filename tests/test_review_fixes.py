"""Review-fix batch (python-reviewer night run 07.12).

Each test pins one review finding:
- HIGH-1: a write timeout must NOT pass for a successful reboot
  (LinkWriteTimeout family, reset() propagates it).
- HIGH-2: the transport blacklist wall must not be bypassable by a
  malformed protobuf prefix (strict scan refuses the whole payload).
- M3/M4: destructive paths share one Rule-#2 pre-read/backup helper;
  the raw erase path (field 152) backs up too; backup crc/sha reported.
- M5: late/split candump frames survive the pre-TX drain (captured, not
  lost); the kept split tail is capped.
- M6: candump_read limit validation (negative refused, 0 = no frames).
- M8: port re-discovery - port_connect(port=...) switches the port.
- L11: proto3 int32 negatives decoded back to signed ints.
- L12: the bare-result fallback needs the ABSENCE of any bytes field.
- L13: a foreign erase response is not reported as result ok.
- L16: configdecode recursion depth is capped (no RecursionError).
- L17: logger_start mode validated against {active, passive}.
- L21: a TX that never left the host is journaled as an anomaly.
- L22: candump_cap must be positive.
"""
import contextlib
import hashlib
import struct

import pytest
import serial

from gcu_mcp import commands, configdecode, pb, safeguards, server, transport, wire


def _seg_blob(body: bytes) -> bytes:
    """Valid segment blob: [u32 LE body_len][body][u32 LE vendor crc]."""
    head = struct.pack("<I", len(body))
    crc = wire.vendor_crc32(head + body)
    return head + body + struct.pack("<I", crc)


def _read_resp(segment: int, data: bytes) -> bytes:
    """Response{version=1, readConfiguration={result=0, segment, data}}."""
    inner = (pb.pb_varint_field(1, 0)
             + pb.pb_varint_field(2, segment)
             + pb.pb_bytes_field(3, data))
    return pb.pb_varint_field(1, 1) + pb.pb_bytes_field(151, inner)


ERASED = b"\xff" * 8
ERASE_OK_SEG0 = bytes.fromhex("0801c209021000")


class SeqFakeLink:
    """Fake link whose per-field responses are popped in order."""

    # approved bench-unit serial (identity guard lets writes through;
    # test_unit_guards.py covers the foreign/unknown cases)
    unit_serial = "GCU2204187"

    def __init__(self, responses):
        self.port = "COMX"
        self.baudrate = 921600
        self.journal_path = None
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

    def candump_frames(self, clear=False):
        return [], 0


class PortFake:
    """Fake link with an open/close lifecycle for port-rediscovery tests."""

    unit_serial = "GCU2204187"

    def __init__(self, open_error=None):
        self.port = "COMX"
        self.baudrate = 921600
        self.journal_path = None
        self.is_open = False
        self.open_error = open_error
        self.open_calls = 0

    def open(self):
        if self.open_error is not None:
            raise self.open_error
        if self.is_open:
            raise transport.LinkError("link already open on %s" % self.port)
        self.is_open = True
        self.open_calls += 1

    def close(self):
        self.is_open = False


@pytest.fixture
def _serial(monkeypatch):
    """Fake pyserial class with scripted write errors and one-shot RX."""

    class S:
        instances = []
        next_write_error = None
        rx_data = b""

        def __init__(self, **kw):
            self.written = []
            self.closed = False
            S.instances.append(self)

        def write(self, d):
            if S.next_write_error is not None:
                raise S.next_write_error
            self.written.append(bytes(d))
            return len(d)

        def flush(self):
            pass

        def read(self, n):
            out, S.rx_data = S.rx_data, b""
            return out

        def close(self):
            self.closed = True

    S.instances = []
    S.next_write_error = None
    S.rx_data = b""
    monkeypatch.setattr(transport.serial, "Serial", S)
    return S


# ---- HIGH-1: write timeout is not a reboot ----------------------------------


class TestWriteTimeoutFamily:
    def test_link_write_timeout_is_a_link_timeout(self):
        assert issubclass(transport.LinkWriteTimeout, transport.LinkTimeout)

    def test_serial_write_timeout_raises_the_family(self, _serial):
        link = transport.GcuLink("COMX", write_timeout=0.1)
        link.open()  # sync byte must succeed first
        _serial.next_write_error = serial.SerialTimeoutException("drain stall")
        with pytest.raises(transport.LinkWriteTimeout):
            link.exchange(commands.ping(1), timeout=0.2)
        link.close()

    def test_reset_write_timeout_propagates(self):
        # the write itself failed: the command may never have reached the
        # unit, so reporting reboot_expected would be a false success
        link = SeqFakeLink({9: [transport.LinkWriteTimeout("write timeout")]})
        tools = server.GcuTools(link)
        with pytest.raises(transport.LinkWriteTimeout):
            tools.reset(confirm=True)

    def test_reset_still_accepts_silence_and_gone(self):
        # regression: the fix must not break the two expected outcomes
        for exc in (transport.LinkTimeout("silent"),
                    transport.LinkGone("port gone")):
            link = SeqFakeLink({9: [exc]})
            tools = server.GcuTools(link)
            out = tools.reset(confirm=True)
            assert out["reboot_expected"] is True


# ---- HIGH-2: the blacklist wall is not bypassable ----------------------------


class TestBlacklistWall:
    def test_strict_walk_rejects_invalid_wire_type(self):
        with pytest.raises(ValueError):
            pb.walk_pb_strict(bytes.fromhex("ff00"))  # field 15, wt 7

    def test_strict_walk_rejects_truncated(self):
        with pytest.raises(ValueError):
            pb.walk_pb_strict(bytes.fromhex("08010a"))  # wt2 with no length

    def test_strict_walk_accepts_valid_payload(self):
        assert pb.walk_pb_strict(bytes.fromhex("08015200")) == [
            (1, "varint", 1), (10, "bytes", b"")]

    def test_malformed_prefix_hiding_field_10_is_refused(self, _serial):
        # 08 01 (version) + ff 00 (invalid wt-7 record) + 52 00 (field 10,
        # keyExchange): the tolerant walker stops at ff 00 and never sees
        # field 10; the strict gate must refuse the whole payload and the
        # frame must never reach the port.
        link = transport.GcuLink("COMX")
        link.open()
        ser = _serial.instances[0]
        with pytest.raises(transport.LinkError, match="malformed"):
            link.exchange(bytes.fromhex("0801ff005200"))
        assert ser.written == [b"\x00"]  # only the open sync byte
        link.close()

    def test_valid_payload_still_passes_the_gate(self, _serial):
        link = transport.GcuLink("COMX")
        link.open()
        ser = _serial.instances[0]
        _serial.rx_data = wire.build_frame(bytes.fromhex("080122020801"))
        link.exchange(commands.ping(1), timeout=1.0)
        assert len(ser.written) == 2  # sync byte + ping frame
        link.close()


# ---- M3/M4: one Rule-#2 pre-read/backup helper, raw erase covered ------------


class TestPrereadBackup:
    def test_erase_reports_backup_crc_bad(self, tmp_path):
        blob = bytearray(_seg_blob(bytes(range(60))))
        blob[-1] ^= 0xFF  # break the vendor CRC
        link = SeqFakeLink({
            151: [_read_resp(0, bytes(blob)), _read_resp(0, ERASED)],
            152: [ERASE_OK_SEG0],
        })
        tools = server.GcuTools(link, backup_dir=str(tmp_path),
                                allow_destructive=True)
        out = tools.erase_config(0, confirm=True)
        assert out["erased"] is True
        assert out["backup"] is not None
        # a CRC-bad blob is still backed up (preserving the damage is the
        # point) but the report says so
        assert out["backup_crc_ok"] is False
        assert out["backup_sha256"] == hashlib.sha256(bytes(blob)).hexdigest()

    def test_write_reports_backup_crc_and_sha(self, tmp_path):
        blob = _seg_blob(bytes(range(60)))
        link = SeqFakeLink({
            151: [_read_resp(0, blob), _read_resp(0, blob)],
            150: [bytes.fromhex("0801b209051000180a")],  # result 0
        })
        tools = server.GcuTools(link, backup_dir=str(tmp_path),
                                allow_destructive=True)
        out = tools.write_config(0, blob.hex(), confirm=True)
        assert out["backup_crc_ok"] is True
        assert out["backup_sha256"] == hashlib.sha256(blob).hexdigest()

    def test_raw_erase_152_backs_up_before_erasing(self, tmp_path):
        # the escape hatch must not be an easier way to destroy a segment
        # than the curated tool (Rule #2)
        blob = _seg_blob(bytes(range(60)))
        link = SeqFakeLink({
            151: [_read_resp(0, blob), _read_resp(0, ERASED)],
            152: [ERASE_OK_SEG0],
        })
        tools = server.GcuTools(link, backup_dir=str(tmp_path),
                                allow_destructive=True)
        out = tools.raw_exchange(152, "", confirm=True)
        fields = [f for r in link.requests for f, _k, _v in pb.walk_pb(r)
                  if f != 1]
        assert fields == [151, 152]  # pre-read happened before the erase
        assert out["backup"] is not None
        with open(out["backup"], "rb") as f:
            assert f.read() == blob

    def test_raw_erase_152_malformed_refused_before_wire(self, tmp_path):
        link = SeqFakeLink({})
        tools = server.GcuTools(link, backup_dir=str(tmp_path),
                                allow_destructive=True)
        with pytest.raises(safeguards.GuardError, match="malformed"):
            tools.raw_exchange(152, "ff00", confirm=True)
        assert link.requests == []

    def test_raw_erase_152_reads_segment_from_payload(self, tmp_path):
        # EraseConfigurationReq{segment=4} -> the pre-read targets segment 4
        blob = _seg_blob(bytes(range(60)))
        link = SeqFakeLink({
            151: [_read_resp(4, blob), _read_resp(4, ERASED)],
            152: [bytes.fromhex("0801c209021004")],
        })
        tools = server.GcuTools(link, backup_dir=str(tmp_path),
                                allow_destructive=True)
        payload = pb.pb_varint_field(1, 4).hex()
        tools.raw_exchange(152, payload, confirm=True)
        # both inner messages (pre-read and erase) must carry segment 4
        inner_seg = []
        for r in link.requests:
            for f, kind, val in pb.walk_pb(r):
                if f in (151, 152) and kind == "bytes":
                    for ff, kk, vv in pb.walk_pb(val):
                        if ff == 1 and kk == "varint":
                            inner_seg.append(vv)
        assert inner_seg == [4, 4]


# ---- M5: late/split candump frames survive the pre-TX drain ------------------


class TestStaleDrain:
    def test_late_candump_frame_is_captured_not_dropped(self, _serial):
        link = transport.GcuLink("COMX")
        link.open()
        inner = pb.pb_varint_field(1, 42)
        push = pb.pb_varint_field(1, 1) + pb.pb_bytes_field(17, inner)
        # a complete candump push frame sitting in the RX buffer when the
        # next exchange starts: it is data, not an answer - capture it
        link._rx = bytearray(wire.build_frame(push))
        _serial.rx_data = wire.build_frame(bytes.fromhex("080122020801"))
        link.exchange(commands.ping(1), timeout=1.0)
        frames, _dropped = link.candump_frames()
        assert frames == [inner]
        link.close()

    def test_split_tail_is_kept(self):
        # an incomplete frame (no 0x00 yet) completes with future reads;
        # dropping it would lose the frame for good
        link = transport.GcuLink("COMX")
        link._rx = bytearray(b"\x01\x02\x03")
        link._drain_stale()
        assert bytes(link._rx) == b"\x01\x02\x03"

    def test_split_tail_is_capped(self):
        link = transport.GcuLink("COMX")
        link._rx = bytearray(b"\x01" * (transport.STALE_TAIL_KEEP + 5000))
        link._drain_stale()
        assert len(link._rx) <= transport.STALE_TAIL_KEEP

    def test_complete_stale_answer_is_still_dropped(self, _serial):
        # regression of the original HIGH-2 drain fix: a complete late
        # response must never be returned as the answer to the new request
        link = transport.GcuLink("COMX")
        link.open()
        late = wire.build_frame(pb.pb_varint_field(1, 1)
                                + pb.pb_bytes_field(4, b""))  # pong, stale
        link._rx = bytearray(late)
        _serial.rx_data = wire.build_frame(bytes.fromhex("080122020802"))
        out = link.exchange(commands.ping(2), timeout=1.0)
        resp = commands.decode_response(out)
        assert resp.get("seq_no") == 2  # the fresh answer, not the stale one
        link.close()


# ---- M6: candump_read limit validation ---------------------------------------


class TestCandumpReadLimit:
    def test_negative_limit_refused(self):
        tools = server.GcuTools(SeqFakeLink({}))
        with pytest.raises(ValueError, match="limit"):
            tools.candump_read(limit=-1)

    def test_zero_limit_returns_no_frames_but_total_count(self):
        class CapLink(SeqFakeLink):
            def candump_frames(self, clear=False):
                return [b"\x01", b"\x02"], 0

        tools = server.GcuTools(CapLink({}))
        out = tools.candump_read(limit=0)
        assert out["count"] == 2
        assert out["frames"] == []

    def test_positive_limit_caps(self):
        class CapLink(SeqFakeLink):
            def candump_frames(self, clear=False):
                return [bytes([i]) for i in range(5)], 0

        tools = server.GcuTools(CapLink({}))
        out = tools.candump_read(limit=2)
        assert out["count"] == 5
        assert len(out["frames"]) == 2


# ---- M8: port re-discovery ----------------------------------------------------


class TestPortRediscovery:
    def test_port_connect_switches_port_when_closed(self):
        # the unit re-enumerates on a different COM number after a crash or
        # reset (observed COM6 -> COM7 -> COM6, 07.12 night): the tool layer
        # must be able to follow it without a server restart
        link = PortFake()
        tools = server.GcuTools(link)
        out = tools.port_connect(port="COM7")
        assert link.port == "COM7"
        assert out["port"] == "COM7"
        assert link.is_open is True

    def test_port_connect_refuses_switch_while_open(self):
        link = PortFake()
        tools = server.GcuTools(link)
        tools.port_connect()
        with pytest.raises(safeguards.GuardError, match="disconnect"):
            tools.port_connect(port="COM7")
        assert link.port == "COMX"

    def test_port_connect_race_reports_idempotent(self):
        # two workers pass the is_open check, one wins open(), the other
        # gets "already open" - that is idempotent success, not an error
        err = transport.LinkError("link already open on COMX")
        link = PortFake(open_error=err)
        tools = server.GcuTools(link)
        out = tools.port_connect()
        assert out["already_connected"] is True

    def test_port_connect_tool_exposes_port_param(self):
        srv = server.build_server(transport.GcuLink("COMX"))
        import asyncio
        import inspect
        listing = srv.list_tools()
        resolved = (asyncio.run(listing) if inspect.isawaitable(listing)
                    else listing)
        tc = next(t for t in resolved if t.name == "port_connect")
        assert "port" in tc.input_schema.get("properties", {})


# ---- L11: proto3 int32 negatives ----------------------------------------------


class TestSignedDecodes:
    def test_pid_get_int32_negatives_converted(self):
        neg1 = (1 << 64) - 1  # -1 travels as a 10-byte varint
        inner = (pb.pb_varint_field(1, 7)
                 + pb.pb_varint_field(2, neg1)
                 + pb.pb_varint_field(3, 0)
                 + pb.pb_varint_field(4, neg1)
                 + pb.pb_varint_field(5, 100)
                 + pb.pb_varint_field(6, 200))
        payload = pb.pb_varint_field(1, 1) + pb.pb_bytes_field(122, inner)
        out = commands.decode_response(payload)
        assert out["kind"] == "pidTunerGet"
        assert out["p"] == -1
        assert out["i"] == 0
        assert out["d"] == -1
        assert out["low_limit"] == 100
        assert out["high_limit"] == 200

    def test_pid_get_positives_untouched(self):
        inner = (pb.pb_varint_field(1, 7) + pb.pb_varint_field(2, 300)
                 + pb.pb_varint_field(5, 0) + pb.pb_varint_field(6, 1000))
        payload = pb.pb_varint_field(1, 1) + pb.pb_bytes_field(122, inner)
        out = commands.decode_response(payload)
        assert out["p"] == 300
        assert out["high_limit"] == 1000


# ---- L12: bare-result fallback boundary ---------------------------------------


class TestBareResultBoundary:
    def test_unknown_bytes_field_blocks_the_fallback(self):
        payload = (pb.pb_varint_field(1, 1) + pb.pb_bytes_field(99, b"")
                   + pb.pb_varint_field(3, 0))
        out = commands.decode_response(payload)
        # an unrecognised oneof field means "unknown response", not a bare
        # CommandResult - the fallback is for varint-only shapes
        assert out["kind"] == "unknown"
        assert "result" not in out

    def test_varint_only_still_decodes_as_result(self):
        out = commands.decode_response(
            pb.pb_varint_field(1, 1) + pb.pb_varint_field(3, 3))
        assert out["kind"] == "result"
        assert out["result"] == 3


# ---- L13: foreign erase response ------------------------------------------------


class TestEraseForeignResponse:
    def test_not_reported_as_ok(self, tmp_path):
        blob = _seg_blob(bytes(range(60)))
        foreign = pb.pb_varint_field(1, 1) + pb.pb_bytes_field(4, b"")  # pong
        link = SeqFakeLink({
            151: [_read_resp(0, blob), _read_resp(0, ERASED)],
            152: [foreign],
        })
        tools = server.GcuTools(link, backup_dir=str(tmp_path),
                                allow_destructive=True)
        out = tools.erase_config(0, confirm=True)
        assert out["erased"] is False
        assert out["result"] is None
        assert "pong" in out["result_name"]


# ---- L16: recursion cap ----------------------------------------------------------


class TestRecursionCap:
    def test_deep_nesting_does_not_raise_recursion_error(self):
        # 2000 levels: past the CPython recursion limit without a cap
        body = b""
        for _ in range(2000):
            body = pb.pb_bytes_field(1, body)
        blob = _seg_blob(body)
        out = configdecode.dump_segment(blob)  # must return, not RecursionError
        assert isinstance(out, str)
        assert "segment blob" in out


# ---- L17: logger mode validation ---------------------------------------------------


class TestLoggerMode:
    def test_invalid_mode_refused(self):
        link = SeqFakeLink({})
        tools = server.GcuTools(link)
        with pytest.raises(ValueError, match="mode"):
            tools.logger_start([0], mode="Passive")
        assert link.requests == []

    def test_active_and_passive_accepted(self):
        for mode in ("active", "passive"):
            link = SeqFakeLink({100: [bytes.fromhex("08016400")]})
            tools = server.GcuTools(link)
            out = tools.logger_start([0], mode=mode)
            assert out["mode"] == mode


# ---- L21/L22: journal honesty + cap validation --------------------------------------


class TestJournalHonesty:
    def test_write_failure_journaled_as_anomaly(self, _serial, tmp_path):
        jpath = str(tmp_path / "j.log")
        link = transport.GcuLink("COMX", journal_path=jpath)
        link.open()
        _serial.next_write_error = serial.SerialException("device gone")
        with pytest.raises(transport.LinkError):
            link.exchange(commands.ping(1), timeout=0.5)
        link.close()
        text = open(jpath, encoding="utf-8").read()
        # the TX line alone would claim a frame that never left the host
        assert "never left" in text

    def test_candump_cap_must_be_positive(self):
        with pytest.raises(ValueError):
            transport.GcuLink("COMX", candump_cap=0)