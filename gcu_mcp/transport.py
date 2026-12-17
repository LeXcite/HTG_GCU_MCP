"""Serial link for the GCU direct UART port.

PLAN_AND_SECURITY.md safeguards:
- 4 (single port owner): a failed open reports the port as busy with the
  "close the GUI/browser tab" hint; the server never reopens silently.
- 6 (timeouts and retries): every wait has a deadline and raises LinkTimeout
  with an explicit message - a hung unit produces an error and a journal
  record, never a silent block (the lesson of BENCH_DEAD_UNIT 15.2).

Review fixes (07.12):
- an RLock serialises exchange() and whole write sequences (transaction()):
  the MCP SDK runs sync tools in worker threads, so two concurrent calls
  would otherwise interleave TX/RX on one port (HIGH-3).
- exchange() drains a leftover RX buffer before TX: a late frame from a
  previous timed-out exchange is stale by definition and must never be
  returned as the answer to the new request (HIGH-2).
- exchange() refuses any payload carrying a blacklisted Command oneof
  field - scanned with the STRICT protobuf walker so a malformed prefix
  cannot hide one (review 07.12 HIGH-2), defense-in-depth below the
  tool layer.
- read failures (USB unplugged mid-read) are wrapped into LinkError and the
  link is closed instead of leaking a raw pyserial exception (MED-6).

The port parameters (921600 8N1, sync 0x00 on open) match ComPort::open in
the native app for VID 0x04D8 PID 0xE4C0..E4C3 (PROTOCOL_GCU.md section 1).
"""
import collections
import contextlib
import threading
import time

import serial
import serial.tools.list_ports

from gcu_mcp import commands, journal, pb, wire

DEFAULT_BAUD = 921600
# candump capture ring size (frames). 8192 CAN frames is hours on a quiet
# bench bus; overflow drops the oldest and counts (candump_frames.dropped).
DEFAULT_CANDUMP_CAP = 8192
# Pre-TX drain: an incomplete frame tail (no 0x00 yet) is kept - it
# completes with future reads - but capped so a stream that never carries
# a sync byte cannot grow the RX buffer without bound (review L15).
STALE_TAIL_KEEP = 4096
# Hard cap on the RX buffer inside one exchange: a legit frame is <= 12 B
# header + 0x8000 payload; anything beyond 4x that is stream garbage.
RX_CAP = 4 * (12 + 0x8000)


class LinkError(Exception):
    """Link-level failure (open, write, protocol)."""


class LinkTimeout(LinkError):
    """No answer within the deadline (the unit stayed silent while polling)."""


class LinkWriteTimeout(LinkTimeout):
    """The WRITE itself timed out: the unit is not draining OUT (hung).

    Distinct from a plain LinkTimeout on purpose (review 07.12 HIGH-1):
    the command may never have reached the unit, so callers that treat
    silence as an expected outcome (reset) must NOT swallow this one.
    """


class LinkGone(LinkError):
    """The device disappeared mid-read (USB unplug or reboot): the port is
    gone and the link was closed. For reset() this is an EXPECTED outcome
    (the unit reboots); for other tools it surfaces as a normal link error.
    """


class GcuLink:
    def __init__(self, port: str, baudrate: int = DEFAULT_BAUD,
                 journal_path: str | None = None, write_timeout: float = 2.0,
                 read_timeout: float = 2.0,
                 candump_cap: int = DEFAULT_CANDUMP_CAP):
        if candump_cap < 1:
            # a zero-length deque silently drops every frame and counts it
            raise ValueError("candump_cap must be >= 1, got %d" % candump_cap)
        self.port = port
        self.baudrate = baudrate
        self.journal_path = journal_path
        self.write_timeout = write_timeout
        self.read_timeout = read_timeout
        self._ser = None
        self._journal = None
        self._rx = bytearray()
        self._seq = 0
        self._lock = threading.RLock()
        # USB serial number of the connected unit, read at open() (pyserial
        # reports it from the driver). None when the driver does not report
        # one. Used by the unit-identity guard: state-changing operations
        # are approved for the bench unit serial only (commands.py
        # BENCH_UNIT_SERIALS), the in-car unit stays read-only.
        self.unit_serial = None
        # candump capture survives close(): frames read before a disconnect
        # stay inspectable via candump_frames() until cleared.
        self._candump = collections.deque(maxlen=candump_cap)
        self._candump_dropped = 0

    # ---- lifecycle ---------------------------------------------------------

    @property
    def is_open(self) -> bool:
        """True while the serial port is held open (explicit port control)."""
        return self._ser is not None

    def open(self) -> None:
        with self._lock:
            if self._ser is not None:
                raise LinkError("link already open on %s" % self.port)
            try:
                self._ser = serial.Serial(
                    port=self.port, baudrate=self.baudrate, bytesize=8,
                    parity="N", stopbits=1, timeout=0.05,
                    write_timeout=self.write_timeout)
            except serial.SerialException as e:
                raise LinkError(
                    "cannot open %s: %s - port busy? close the GUI/browser "
                    "tab that holds it (single port owner)" % (self.port, e)) from e
            # unit identity for the state-changing-operation guard (07.12):
            # read the USB serial the driver reports; a missing attribute or
            # an empty string both mean "unknown" (None). pyserial 3.5's
            # Windows backend has no serial_number attribute at all, so fall
            # back to serial.tools.list_ports, which reads the serial from the
            # USB descriptor via the device instance path (17.12).
            sn = None
            try:
                sn = self._ser.serial_number
            except Exception:
                sn = None
            if not sn:
                try:
                    sn = next(
                        (i.serial_number
                         for i in serial.tools.list_ports.comports()
                         if i.device == self.port),
                        None)
                except Exception:
                    sn = None
            self.unit_serial = sn or None
            if self.journal_path:
                try:
                    self._journal = journal.Journal(self.journal_path)
                    self._journal.event(
                        "link opened port=%s baud=%d unit_serial=%s"
                        % (self.port, self.baudrate,
                           self.unit_serial or "unknown"))
                except OSError as e:
                    self.close()
                    raise LinkError(
                        "journal open failed (%s): %s" % (self.journal_path, e)) from e
            try:
                self._ser.write(b"\x00")  # sync byte on open, like ComPort::open
                self._ser.flush()
            except serial.SerialException as e:
                self.close()
                # LinkError, not LinkTimeout: this is a write failure, the
                # same family exchange() uses for write errors. The unit may
                # well be hung - the message says so.
                raise LinkError(
                    "sync write failed: %s - unit may be hung" % e) from e

    def close(self) -> None:
        with self._lock:
            if self._ser is not None:
                try:
                    self._ser.close()
                except Exception:
                    pass
                self._ser = None
            if self._journal is not None:
                try:
                    self._journal.event("link closed")
                except Exception:
                    pass
                self._journal.close()
                self._journal = None

    def __enter__(self):
        self.open()
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    @contextlib.contextmanager
    def transaction(self):
        """Hold the line for a multi-step sequence (backup-read -> write ->
        read-back). Concurrent exchange() calls block until it exits."""
        with self._lock:
            yield

    # ---- candump capture -----------------------------------------------------

    @staticmethod
    def _candump_inner(payload: bytes) -> bytes | None:
        """Inner CandumpResp bytes if this Response carries field 17."""
        for fnum, kind, val in pb.walk_pb(payload):
            if fnum == commands.FIELD_CANDUMP and kind == "bytes":
                return val
        return None

    def _capture_candump(self, payload: bytes) -> None:
        """Ring-buffer one unsolicited candump frame; journal it.

        Called under the exchange lock from _poll_response. Overflow drops
        the oldest frame (deque maxlen) and counts the drop - the count is
        reported by candump_frames() so silence is never mistaken for an
        empty bus.
        """
        inner = self._candump_inner(payload)
        if inner is None:
            return
        if len(self._candump) == self._candump.maxlen:
            self._candump_dropped += 1
            if self._candump_dropped == 1 and self._journal:
                self._journal.anomaly(
                    "candump buffer full (%d frames) - dropping oldest"
                    % self._candump.maxlen)
        self._candump.append(inner)
        if self._journal:
            self._journal.rx(inner, "candump frame captured (push, not a reply)")

    def candump_frames(self, clear: bool = False):
        """Return (frames, dropped): captured CandumpResp payloads, oldest
        first. clear=True empties the buffer and resets the drop count.
        Works while the link is closed (the buffer outlives close())."""
        with self._lock:
            frames = list(self._candump)
            dropped = self._candump_dropped
            if clear:
                self._candump.clear()
                self._candump_dropped = 0
            return frames, dropped

    # ---- exchange ----------------------------------------------------------

    def _check_not_blacklisted(self, payload: bytes) -> None:
        """Refuse a payload carrying ANY blacklisted Command oneof field.

        The tool layer has no builders for those fields at all; this is a
        second wall so future code cannot synthesize them by hand - it
        therefore scans every top-level field with the STRICT walker
        (review 07.12 HIGH-2): a malformed record hides whatever follows
        it from the tolerant walker, so a crafted prefix (garbage record,
        then a keyExchange field) used to slip through. Strict mode
        refuses the whole payload instead of truncating the scan.
        Layer note: LinkError here is by design - transport does not import
        safeguards; tool-level refusals surface as GuardError instead.
        """
        try:
            fields = pb.walk_pb_strict(payload)
        except ValueError as e:
            raise LinkError(
                "refusing malformed Command payload: %s - the blacklist "
                "scan requires well-formed protobuf" % e)
        for fnum, _kind, _val in fields:
            if fnum == commands.FIELD_VERSION:
                continue
            if fnum in commands.COMMAND_BLACKLIST:
                raise LinkError(
                    "refusing blacklisted command field %d (erase/bootloader/"
                    "firmware/key-exchange family - PLAN_AND_SECURITY.md "
                    "section 3)" % fnum)

    def _drain_stale(self) -> None:
        """Resolve leftover RX bytes from a previous (likely timed-out)
        exchange before the next TX. Called under the exchange lock.

        Complete frames are resolved first (review 07.12 M5): unsolicited
        candump pushes are DATA, not answers - they are captured into the
        ring buffer instead of being dropped. Everything else that is
        complete answered an old request and is dropped (the original
        HIGH-2 invariant: a stale frame is never the answer to the new
        request). An incomplete tail is KEPT - it is a split frame that
        completes with future reads - but capped at STALE_TAIL_KEEP so a
        stream without a sync byte cannot grow the buffer without bound.
        """
        if not self._rx:
            return
        frames, rest = wire.parse_frames(bytes(self._rx))
        captured = stale = 0
        for status, dec in frames:
            if status == "valid":
                out = dec[12:]
                if self._candump_inner(out) is not None:
                    self._capture_candump(out)
                    captured += 1
                    continue
            stale += 1
        if len(rest) > STALE_TAIL_KEEP:
            rest = rest[-STALE_TAIL_KEEP:]
            if self._journal:
                self._journal.anomaly(
                    "stale RX tail capped to %d byte(s)" % STALE_TAIL_KEEP)
        self._rx = bytearray(rest)
        if self._journal and (captured or stale or rest):
            self._journal.anomaly(
                "pre-TX drain: %d late candump frame(s) captured, %d stale "
                "frame(s) dropped, %d byte(s) kept as split-frame tail"
                % (captured, stale, len(rest)))

    def _send(self, payload: bytes, note: str) -> None:
        """Frame, journal and write one Command payload. Under the lock."""
        frame = wire.build_frame(payload)
        if self._journal:
            self._journal.tx(frame, note or "")
        try:
            self._ser.write(frame)
            self._ser.flush()
        except serial.SerialTimeoutException as e:
            # the journal already carries the TX line; record that it never
            # left the host so the log cannot claim a wire transmission
            # (review 07.12 L21)
            if self._journal:
                self._journal.anomaly(
                    "TX frame never left the host (write timeout: %s)" % e)
            raise LinkWriteTimeout(
                "write timeout (%.1fs) - unit is not draining OUT (hung?). "
                "Power-cycle it." % self.write_timeout) from e
        except serial.SerialException as e:
            if self._journal:
                self._journal.anomaly(
                    "TX frame never left the host (%s: %s)"
                    % (type(e).__name__, e))
            raise LinkError("write failed: %s" % e) from e

    def _poll_response(self, note: str, timeout: float | None) -> bytes:
        """Read until a valid frame arrives or the deadline passes.

        Anomalous frames are journaled and skipped; the wait continues.
        Raises LinkTimeout when the unit stays silent. Under the lock.
        """
        deadline = time.monotonic() + (timeout if timeout is not None
                                       else self.read_timeout)
        anomalies = 0
        while time.monotonic() < deadline:
            try:
                chunk = self._ser.read(4096)
            except serial.SerialException as e:
                self.close()
                raise LinkGone(
                    "read failed: %s - port gone? link closed" % e) from e
            if chunk:
                self._rx.extend(chunk)
                if len(self._rx) > RX_CAP:
                    # stream garbage without sync bytes: drop the oldest
                    # bytes so the buffer stays bounded (review L15)
                    overflow = len(self._rx) - RX_CAP
                    del self._rx[:overflow]
                    if self._journal:
                        self._journal.anomaly(
                            "RX buffer over cap: dropped %d oldest byte(s)"
                            % overflow)
                frames, rest = wire.parse_frames(bytes(self._rx))
                self._rx = bytearray(rest)
                for status, dec in frames:
                    if status == "valid":
                        out = dec[12:]
                        # unsolicited candump pushes are captured, never
                        # returned as the answer to some other request
                        if self._candump_inner(out) is not None:
                            self._capture_candump(out)
                            continue
                        if self._journal:
                            self._journal.rx(out, note or "")
                        return out
                    anomalies += 1
                    if self._journal:
                        self._journal.anomaly("%s frame skipped (%d bytes)"
                                              % (status, len(dec)))
            else:
                time.sleep(0.005)
        raise LinkTimeout(
            "no answer within %.1fs (%d anomalous frame(s)) - unit silent "
            "or wrong plane" % (timeout if timeout is not None
                                else self.read_timeout, anomalies))

    def exchange(self, payload: bytes, note: str = "",
                 timeout: float | None = None) -> bytes:
        """Send one Command payload; return the first valid Response payload.

        Atomic under the line lock (a concurrent exchange blocks); stale RX
        bytes are drained before TX; anomalous frames are journaled and
        skipped. Raises LinkTimeout when the unit stays silent.
        """
        with self._lock:
            if self._ser is None:
                raise LinkError("link not open")
            self._check_not_blacklisted(payload)
            self._drain_stale()
            self._send(payload, note)
            return self._poll_response(note, timeout)

    def ping(self, expected_seq: int | None = None,
             timeout: float | None = None) -> int:
        """Send Ping and require the echoed Pong. Returns the seq used."""
        if expected_seq is None:
            with self._lock:  # review L7: RMW under the line lock
                self._seq += 1
                expected_seq = self._seq
        out = self.exchange(commands.ping(expected_seq),
                            note="ping seq=%d" % expected_seq, timeout=timeout)
        resp = commands.decode_response(out)
        if resp["kind"] != "pong" or resp.get("seq_no") != expected_seq:
            raise LinkError(
                "pong seq mismatch: sent %d, got kind=%s seq=%s"
                % (expected_seq, resp["kind"], resp.get("seq_no")))
        return expected_seq
