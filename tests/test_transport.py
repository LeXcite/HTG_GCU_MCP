"""Tests for gcu_mcp.transport - serial link with journal, timeouts and
single-owner semantics. No hardware: a FakeSerial stands in for pyserial.
PLAN_AND_SECURITY.md safeguards 4 (single port owner) and 6 (timeouts with
explicit messages, not a hang)."""
import os

import pytest
import serial

from gcu_mcp import transport, wire


class FakeSerial:
    """Minimal pyserial stand-in. rx_chunks: list of bytes returned by read()."""

    instances = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.written = []
        self.rx_chunks = list(getattr(FakeSerial, "next_rx", []))
        self.rx_error = getattr(FakeSerial, "next_rx_error", None)
        self.closed = False
        FakeSerial.instances.append(self)

    def write(self, data):
        if getattr(self, "write_raises", None):
            raise self.write_raises
        self.written.append(bytes(data))
        return len(data)

    def flush(self):
        pass

    def read(self, n):
        if self.rx_error:
            raise self.rx_error
        if self.rx_chunks:
            return self.rx_chunks.pop(0)
        return b""

    def close(self):
        self.closed = True


@pytest.fixture(autouse=True)
def _reset_fake(monkeypatch):
    FakeSerial.instances = []
    monkeypatch.setattr(transport.serial, "Serial", FakeSerial)
    yield
    FakeSerial.next_rx = []
    FakeSerial.next_rx_error = None


class TestOpen:
    def test_open_writes_sync_byte(self):
        link = transport.GcuLink("COMX")
        link.open()
        assert FakeSerial.instances[0].written[0] == b"\x00"
        assert FakeSerial.instances[0].kwargs["baudrate"] == 921600
        link.close()

    def test_open_busy_gives_friendly_error(self, monkeypatch):
        def boom(**kwargs):
            raise serial.SerialException("Access is denied.")
        monkeypatch.setattr(transport.serial, "Serial", boom)
        link = transport.GcuLink("COMX")
        with pytest.raises(transport.LinkError, match="busy"):
            link.open()

    def test_close(self):
        link = transport.GcuLink("COMX")
        link.open()
        link.close()
        assert FakeSerial.instances[0].closed

    def test_open_sync_write_failure_is_link_error(self, monkeypatch):
        # a write failure on the sync byte is a LinkError (write-failure
        # family), not a LinkTimeout (no-answer family)
        def factory(**kwargs):
            inst = FakeSerial(**kwargs)
            inst.write_raises = serial.SerialException("nope")
            return inst
        monkeypatch.setattr(transport.serial, "Serial", factory)
        link = transport.GcuLink("COMX")
        with pytest.raises(transport.LinkError) as ei:
            link.open()
        assert not isinstance(ei.value, transport.LinkTimeout)
        assert FakeSerial.instances[0].closed

    def test_open_twice_raises(self):
        link = transport.GcuLink("COMX")
        link.open()
        with pytest.raises(transport.LinkError, match="already open"):
            link.open()
        link.close()

    def test_journal_failure_closes_port(self, monkeypatch):
        def boom(path):
            raise OSError("no such directory")
        monkeypatch.setattr(transport.journal, "Journal", boom)
        link = transport.GcuLink("COMX", journal_path="X:\\nope\\j.log")
        with pytest.raises(transport.LinkError, match="journal"):
            link.open()
        assert FakeSerial.instances[0].closed


class TestExchange:
    def test_returns_payload_of_valid_frame(self):
        FakeSerial.next_rx = [wire.build_frame(bytes.fromhex("08012202080a"))]
        link = transport.GcuLink("COMX")
        link.open()
        out = link.exchange(bytes.fromhex("08013a02080a"), timeout=1.0)
        assert out == bytes.fromhex("08012202080a")
        link.close()

    def test_syncs_frame_then_payload(self):
        # first chunk: sync noise + a frame split across two reads
        frame = wire.build_frame(bytes.fromhex("080122020801"))
        FakeSerial.next_rx = [frame[:5], frame[5:]]
        link = transport.GcuLink("COMX")
        link.open()
        out = link.exchange(bytes.fromhex("08013a020801"), timeout=1.0)
        assert out == bytes.fromhex("080122020801")
        link.close()

    def test_timeout_raises_with_message(self):
        link = transport.GcuLink("COMX", read_timeout=0.2)
        link.open()
        with pytest.raises(transport.LinkTimeout, match="no answer"):
            link.exchange(bytes.fromhex("08013a020801"))
        link.close()

    def test_write_timeout_raises(self):
        FakeSerial.next_rx = []
        link = transport.GcuLink("COMX")
        link.open()
        inst = FakeSerial.instances[-1]
        inst.write_raises = serial.SerialTimeoutException("write")
        with pytest.raises(transport.LinkTimeout, match="hung"):
            link.exchange(bytes.fromhex("08013a020801"))
        link.close()

    def test_badcrc_frame_is_skipped_then_valid_found(self):
        good = wire.build_frame(bytes.fromhex("080122020801"))
        bad = bytearray(good)
        bad[-2] ^= 0xFF
        FakeSerial.next_rx = [bytes(bad) + good]
        link = transport.GcuLink("COMX")
        link.open()
        out = link.exchange(bytes.fromhex("08013a020801"), timeout=1.0)
        assert out == bytes.fromhex("080122020801")
        link.close()

    def test_journal_records_tx_and_rx(self, tmp_path):
        path = os.path.join(str(tmp_path), "j.log")
        FakeSerial.next_rx = [wire.build_frame(bytes.fromhex("080122020801"))]
        link = transport.GcuLink("COMX", journal_path=path)
        link.open()
        link.exchange(bytes.fromhex("08013a020801"), note="test tx", timeout=1.0)
        link.close()
        text = open(path, encoding="utf-8").read()
        assert "TX" in text and "test tx" in text
        assert "RX" in text

    def test_stale_rx_buffer_is_drained_before_tx(self, tmp_path):
        # a late frame from a previous timed-out exchange must not be
        # returned as the answer to the new request (HIGH-2)
        path = os.path.join(str(tmp_path), "j.log")
        stale = wire.build_frame(bytes.fromhex("080122020807"))
        fresh = wire.build_frame(bytes.fromhex("08012202080a"))
        FakeSerial.next_rx = [fresh]
        link = transport.GcuLink("COMX", journal_path=path)
        link.open()
        link._rx = bytearray(stale)  # leftover from a previous exchange
        out = link.exchange(bytes.fromhex("08013a02080a"), timeout=1.0)
        assert out == bytes.fromhex("08012202080a")
        link.close()
        text = open(path, encoding="utf-8").read()
        assert "stale" in text

    def test_blacklisted_field_refused_before_write(self):
        # Command{version=1, keyExchange={}} - field 10, wire type 2
        payload = bytes.fromhex("08015200")
        link = transport.GcuLink("COMX")
        link.open()
        with pytest.raises(transport.LinkError, match="blacklist"):
            link.exchange(payload)
        assert FakeSerial.instances[0].written == [b"\x00"]  # only sync byte
        link.close()

    def test_blacklisted_field_beyond_first_is_refused(self):
        # Command{version=1, ping{seq=1}, keyExchange={}}: the blacklisted
        # field is NOT first - the check must scan all of them
        payload = (bytes.fromhex("0801")        # version=1
                   + bytes.fromhex("3a020801")  # ping{seq_no=1}
                   + bytes.fromhex("5200"))     # keyExchange{}
        link = transport.GcuLink("COMX")
        link.open()
        with pytest.raises(transport.LinkError, match="blacklist"):
            link.exchange(payload)
        assert FakeSerial.instances[0].written == [b"\x00"]
        link.close()

    def test_read_error_wrapped_and_link_closed(self):
        FakeSerial.next_rx_error = serial.SerialException("usb gone")
        link = transport.GcuLink("COMX")
        link.open()
        with pytest.raises(transport.LinkError, match="read failed"):
            link.exchange(bytes.fromhex("08013a020801"), timeout=0.5)
        assert FakeSerial.instances[0].closed

    def test_read_error_is_link_gone(self):
        # device gone mid-read is its own family: reset() treats it as the
        # expected reboot outcome, write failures still propagate
        FakeSerial.next_rx_error = serial.SerialException("usb gone")
        link = transport.GcuLink("COMX")
        link.open()
        with pytest.raises(transport.LinkGone):
            link.exchange(bytes.fromhex("08013a020801"), timeout=0.5)
        link.close()

    def test_transaction_serializes_callers(self):
        import threading
        import time as _time
        link = transport.GcuLink("COMX")
        link.open()
        order = []
        a_in = threading.Event()

        def caller_a():
            with link.transaction():
                order.append("a_in")
                a_in.set()
                _time.sleep(0.15)
                order.append("a_out")

        def caller_b():
            a_in.wait(timeout=2)
            with link.transaction():
                order.append("b_in")

        ta = threading.Thread(target=caller_a)
        tb = threading.Thread(target=caller_b)
        ta.start(); tb.start()
        ta.join(timeout=3); tb.join(timeout=3)
        assert order == ["a_in", "a_out", "b_in"]
        link.close()


class TestPing:
    def test_ping_returns_matching_seq(self):
        # answer with pong seq=7 while the link asked for its own seq
        FakeSerial.next_rx = [wire.build_frame(bytes.fromhex("080122020807"))]
        link = transport.GcuLink("COMX")
        link.open()
        seq = link.ping(expected_seq=7, timeout=1.0)
        assert seq == 7
        link.close()

    def test_ping_mismatch_raises(self):
        FakeSerial.next_rx = [wire.build_frame(bytes.fromhex("080122020809"))]
        link = transport.GcuLink("COMX")
        link.open()
        with pytest.raises(transport.LinkError, match="seq"):
            link.ping(expected_seq=7, timeout=1.0)
        link.close()