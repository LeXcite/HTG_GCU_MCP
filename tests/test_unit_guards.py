"""Unit-protection guards (07.12, after the bench-unit crash).

Two mechanical walls, both born from the same lesson: pidTunerStart (120)
crashed the bench unit on fw 512.256.0, and the in-car unit must never be
exposed to that vector (or to flash writes) by accident.

1. CRASH-RISK FIELDS (120/121/123/130/132/134 - the tuner set-family):
   refused without --allow-crash-risk at server start. confirm=true is NOT
   enough - an autonomous agent must not be able to reach a crash vector
   with a confirmation flag alone. Read-only tuner gets (122/131/133/
   135-137) are unaffected.

2. UNIT IDENTITY (USB serial allowlist): write_config / erase_config /
   raw_exchange(state-changing) are refused unless the connected unit's
   USB serial is an approved bench unit (the bench unit, nothing more to
   lose). The in-car unit (any other serial) and unknown
   identities are read-only by default; --allow-any-unit overrides.
   Read-only tools work on ANY unit (in-car shakedown plan, wave 3).
"""
import contextlib
import types

import pytest

from gcu_mcp import commands, pb, safeguards, server, transport


class BenchLink:
    """Fake link standing in for the approved bench unit."""

    port = "COMX"
    baudrate = 921600
    journal_path = None
    is_open = True
    unit_serial = "GCU2204187"

    def __init__(self, responses=None):
        self.responses = {k: list(v) for k, v in (responses or {}).items()}
        self.requests = []

    @contextlib.contextmanager
    def transaction(self):
        yield

    def exchange(self, payload, note="", timeout=None):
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


class ForeignLink(BenchLink):
    """Fake link standing in for the in-car unit (unknown foreign serial)."""

    unit_serial = "CARUNIT99"


class AnonymousLink(BenchLink):
    """Fake link that does not report a USB serial at all (identity unknown,
    fail-closed: state-changing operations must be refused)."""

    unit_serial = None


def _write_ok(nbytes):
    """WriteConfigurationResp{result=ok, segment=0, bytesWritten=nbytes}."""
    inner = (pb.pb_varint_field(1, 0)
             + pb.pb_varint_field(2, 0)
             + pb.pb_varint_field(3, nbytes))
    return pb.pb_varint_field(1, 1) + pb.pb_bytes_field(150, inner)


ERASE_OK = bytes.fromhex("0801c209021000")
TUNER_START_RESP = bytes.fromhex("0801c20700")  # the vector that crashed it
BLOB = bytes(range(60))  # >= 16 B so write_backup accepts it (CRC bad is ok)


def _read_resp(segment: int, data: bytes) -> bytes:
    inner = (pb.pb_varint_field(1, 0)
             + pb.pb_varint_field(2, segment)
             + pb.pb_bytes_field(3, data))
    return pb.pb_varint_field(1, 1) + pb.pb_bytes_field(151, inner)


# ---- wall 1: crash-risk fields -----------------------------------------------


class TestCrashRiskGate:
    def test_field_set_matches_schema(self):
        # state-changing tuner family only; the get family stays read-only
        assert commands.CRASH_RISK_FIELDS == frozenset(
            {120, 121, 123, 130, 132, 134})
        for ro in (122, 131, 133, 135, 136, 137):
            assert ro in commands.READ_ONLY_FIELDS
            assert ro not in commands.CRASH_RISK_FIELDS

    def test_confirm_alone_does_not_reach_the_crash_vector(self):
        # THE point of the wall: confirm=true must NOT be enough
        link = BenchLink({120: [TUNER_START_RESP]})
        tools = server.GcuTools(link)
        with pytest.raises(safeguards.GuardError, match="crash"):
            tools.raw_exchange(120, "", confirm=True)
        assert link.requests == []

    def test_all_crash_fields_refused(self):
        for field in sorted(commands.CRASH_RISK_FIELDS):
            link = BenchLink({})
            tools = server.GcuTools(link)
            with pytest.raises(safeguards.GuardError, match="crash"):
                tools.raw_exchange(field, "", confirm=True)
            assert link.requests == []

    def test_flag_opens_the_gate(self):
        link = BenchLink({120: [TUNER_START_RESP]})
        tools = server.GcuTools(link, allow_crash_risk=True)
        out = tools.raw_exchange(120, "", confirm=True)
        assert out["kind"] == "pidTunerStart"
        assert len(link.requests) == 1

    def test_readonly_tuner_get_untouched(self):
        # reads never crashed anything: no confirm, no crash flag needed
        inner = pb.pb_varint_field(1, 7)
        resp = pb.pb_varint_field(1, 1) + pb.pb_bytes_field(122, inner)
        link = BenchLink({122: [resp]})
        tools = server.GcuTools(link)
        out = tools.raw_exchange(122, "")
        assert out["kind"] == "pidTunerGet"

    def test_build_server_accepts_the_flag(self):
        srv = server.build_server(BenchLink(), allow_crash_risk=True)
        assert srv is not None


# ---- wall 2: unit identity ---------------------------------------------------


class TestUnitIdentityGate:
    def test_bench_unit_serial_is_approved(self):
        link = BenchLink({151: [_read_resp(0, BLOB), _read_resp(0, BLOB)],
                          150: [_write_ok(len(BLOB))]})
        tools = server.GcuTools(link)
        out = tools.write_config(0, BLOB.hex(), confirm=True)
        assert out["written"] is True

    def test_foreign_serial_write_refused(self):
        # the in-car unit: any serial that is not an approved bench unit
        link = ForeignLink({151: [_read_resp(0, BLOB)],
                            150: [_write_ok(4)]})
        tools = server.GcuTools(link)
        with pytest.raises(safeguards.GuardError, match="bench unit"):
            tools.write_config(0, "aabbccdd", confirm=True)
        assert link.requests == []

    def test_unknown_identity_refused_fail_closed(self):
        # no USB serial reported -> cannot verify -> refuse
        link = AnonymousLink({151: [_read_resp(0, BLOB)],
                              150: [_write_ok(4)]})
        tools = server.GcuTools(link)
        with pytest.raises(safeguards.GuardError, match="identity"):
            tools.write_config(0, "aabbccdd", confirm=True)
        assert link.requests == []

    def test_allow_any_unit_overrides(self):
        link = ForeignLink({151: [_read_resp(0, BLOB), _read_resp(0, BLOB)],
                            150: [_write_ok(len(BLOB))]})
        tools = server.GcuTools(link, allow_any_unit=True)
        out = tools.write_config(0, BLOB.hex(), confirm=True)
        assert out["written"] is True

    def test_erase_foreign_refused(self):
        link = ForeignLink({})
        tools = server.GcuTools(link, allow_destructive=True)
        with pytest.raises(safeguards.GuardError, match="bench unit"):
            tools.erase_config(0, confirm=True)
        assert link.requests == []

    def test_raw_state_changing_foreign_refused(self):
        # faultClean via the escape hatch on the in-car unit: refused
        link = ForeignLink({172: [bytes.fromhex("0801d20900")]})
        tools = server.GcuTools(link)
        with pytest.raises(safeguards.GuardError, match="bench unit"):
            tools.raw_exchange(172, "", confirm=True)
        assert link.requests == []

    def test_raw_readonly_foreign_allowed(self):
        # the in-car read-only shakedown (wave 3) must keep working
        resp = bytes.fromhex("0801d20a020807")  # faultGetFaultCountResp
        link = ForeignLink({170: [resp]})
        tools = server.GcuTools(link)
        out = tools.raw_exchange(170, "")
        assert out["kind"] == "faultGetFaultCount"

    def test_crash_field_on_foreign_needs_both_walls(self):
        # even with --allow-crash-risk, a foreign unit is still refused
        # by the identity wall (state-changing field)
        link = ForeignLink({120: [TUNER_START_RESP]})
        tools = server.GcuTools(link, allow_crash_risk=True)
        with pytest.raises(safeguards.GuardError, match="bench unit"):
            tools.raw_exchange(120, "", confirm=True)
        assert link.requests == []

    def test_port_connect_reports_unit_serial(self):
        link = BenchLink()
        tools = server.GcuTools(link)
        out = tools.port_connect()
        assert out["unit_serial"] == "GCU2204187"


# ---- transport exposes the serial --------------------------------------------


class TestLinkSerial:
    def test_open_reads_usb_serial(self, monkeypatch):
        class S:
            def __init__(self, **kw):
                self.serial_number = "GCU2204187"
                self.closed = False

            def write(self, d):
                return len(d)

            def flush(self):
                pass

            def read(self, n):
                return b""

            def close(self):
                self.closed = True

        monkeypatch.setattr(transport.serial, "Serial", S)
        link = transport.GcuLink("COMX")
        link.open()
        assert link.unit_serial == "GCU2204187"
        link.close()

    def test_missing_serial_is_none_not_crash(self, monkeypatch):
        class S:
            def __init__(self, **kw):
                pass  # no serial_number attribute at all

            def write(self, d):
                return len(d)

            def flush(self):
                pass

            def read(self, n):
                return b""

            def close(self):
                pass

        monkeypatch.setattr(transport.serial, "Serial", S)
        link = transport.GcuLink("COMX")
        link.open()
        assert link.unit_serial is None
        link.close()

    def test_missing_serial_falls_back_to_list_ports(self, monkeypatch):
        """Windows pyserial 3.5 has no Serial.serial_number attribute; the
        fallback must read the serial from serial.tools.list_ports instead
        (17.12, second-PC diagnosis). pyserial's own value still wins when
        present (POSIX), so the fallback only fires on a falsy result."""

        class S:
            def __init__(self, **kw):
                pass  # no serial_number attribute at all

            def write(self, d):
                return len(d)

            def flush(self):
                pass

            def read(self, n):
                return b""

            def close(self):
                pass

        monkeypatch.setattr(transport.serial, "Serial", S)
        monkeypatch.setattr(
            transport.serial.tools.list_ports, "comports",
            lambda: [types.SimpleNamespace(device="COMX",
                                           serial_number="GCU2204187")])
        link = transport.GcuLink("COMX")
        link.open()
        assert link.unit_serial == "GCU2204187"
        link.close()