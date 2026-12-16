"""Explicit port connect/disconnect control (night task 07.12).

The server must start WITHOUT grabbing the port (single port owner: the
native GUI or another process may need COM6). GcuTools gains
port_connect/port_disconnect/port_status; every wire tool refuses with a
friendly hint when the link is closed. Policy checks (confirm, blacklist,
destructive gate) run BEFORE the connection guard so refusals stay
deterministic regardless of link state.

The real GcuLink reports state via is_open; a fake link without the
attribute is treated as connected (legacy compatibility of the guard).
"""
import contextlib

import pytest

from gcu_mcp import commands, pb, safeguards, server, transport

# pong{seq_no=1} - any valid response stands in for "the wire works"
PONG = bytes.fromhex("080122020801")


class PortFakeLink:
    """Fake link with a real open/close lifecycle for port-control tests."""

    def __init__(self, responses=None, open_error=None):
        self.port = "COMX"
        self.baudrate = 921600
        self.journal_path = None
        self.is_open = False
        self.open_calls = 0
        self.close_calls = 0
        self.responses = dict(responses or {})
        self.open_error = open_error
        self.requests = []

    def open(self):
        if self.open_error is not None:
            raise self.open_error
        if self.is_open:
            raise transport.LinkError("link already open on %s" % self.port)
        self.is_open = True
        self.open_calls += 1

    def close(self):
        self.is_open = False
        self.close_calls += 1

    @contextlib.contextmanager
    def transaction(self):
        yield

    def exchange(self, payload, note="", timeout=None):
        if not self.is_open:
            raise transport.LinkError("link not open")
        self.requests.append(payload)
        for fnum, _kind, _val in pb.walk_pb(payload):
            if fnum != commands.FIELD_VERSION and fnum in self.responses:
                return self.responses[fnum]
        raise transport.LinkTimeout("no answer (fake)")

    def ping(self, expected_seq=None, timeout=None):
        if not self.is_open:
            raise transport.LinkError("link not open")
        return expected_seq if expected_seq is not None else 1


class TestPortStatus:
    def test_reports_disconnected(self):
        tools = server.GcuTools(PortFakeLink())
        st = tools.port_status()
        assert st["connected"] is False
        assert st["port"] == "COMX"
        assert st["baudrate"] == 921600

    def test_reports_connected(self):
        link = PortFakeLink()
        link.open()
        st = server.GcuTools(link).port_status()
        assert st["connected"] is True


class TestWireRefusalWhenDisconnected:
    """Every wire tool must refuse with the port_connect hint, not a raw
    'link not open' or an AttributeError deep inside the transport."""

    @pytest.mark.parametrize("call", [
        lambda t: t.ping(),
        lambda t: t.info(),
        lambda t: t.faults(),
        lambda t: t.fault_clean(confirm=True),
        lambda t: t.logger_start([0]),
        lambda t: t.logger_stop(),
        lambda t: t.logger_get(),
        lambda t: t.read_config(0),
        lambda t: t.segments(0),
        lambda t: t.write_config(0, "00", confirm=True),
        lambda t: t.virtual_input_set(1, confirm=True),
        lambda t: t.io_tuner_set_input_param(0, confirm=True),
        lambda t: t.raw_exchange(170, "", confirm=False),
        lambda t: t.decode_config(0),
        lambda t: t.reset(confirm=True),
        lambda t: t.candump_start(confirm=True),
        lambda t: t.candump_stop(confirm=True),
    ])
    def test_refusal_mentions_port_connect(self, call):
        tools = server.GcuTools(PortFakeLink(), allow_destructive=True)
        with pytest.raises(safeguards.GuardError, match="port_connect"):
            call(tools)

    def test_erase_config_refuses_when_disconnected(self):
        tools = server.GcuTools(PortFakeLink(), allow_destructive=True)
        with pytest.raises(safeguards.GuardError, match="port_connect"):
            tools.erase_config(0, confirm=True)

    def test_policy_check_wins_over_connection_guard(self):
        # confirm gate fires even when disconnected: deterministic refusals
        tools = server.GcuTools(PortFakeLink())
        with pytest.raises(safeguards.GuardError, match="confirm"):
            tools.fault_clean()

    def test_legacy_fake_without_is_open_is_treated_connected(self):
        class OldFake:
            def __init__(self):
                self.requests = []

            @contextlib.contextmanager
            def transaction(self):
                yield

            def exchange(self, payload, note="", timeout=None):
                self.requests.append(payload)
                return PONG

            def ping(self, expected_seq=None, timeout=None):
                return 1

        tools = server.GcuTools(OldFake())
        assert tools.ping()["ok"] is True


class TestConnectCycle:
    def test_connect_then_ping_works(self):
        link = PortFakeLink({commands.FIELD_PING: PONG})
        tools = server.GcuTools(link)
        out = tools.port_connect()
        assert out["connected"] is True
        assert out["already_connected"] is False
        assert link.is_open is True
        assert tools.ping()["ok"] is True

    def test_connect_idempotent(self):
        link = PortFakeLink()
        tools = server.GcuTools(link)
        tools.port_connect()
        out = tools.port_connect()
        assert out["already_connected"] is True
        assert link.open_calls == 1

    def test_disconnect_idempotent(self):
        link = PortFakeLink()
        tools = server.GcuTools(link)
        tools.port_connect()
        out = tools.port_disconnect()
        assert out["connected"] is False
        assert out["was_connected"] is True
        out2 = tools.port_disconnect()
        assert out2["was_connected"] is False  # no raise on double disconnect

    def test_disconnect_then_wire_tools_refuse_again(self):
        link = PortFakeLink({commands.FIELD_PING: PONG})
        tools = server.GcuTools(link)
        tools.port_connect()
        tools.port_disconnect()
        with pytest.raises(safeguards.GuardError, match="port_connect"):
            tools.ping()

    def test_reconnect_after_disconnect(self):
        link = PortFakeLink({commands.FIELD_PING: PONG})
        tools = server.GcuTools(link)
        tools.port_connect()
        tools.port_disconnect()
        out = tools.port_connect()
        assert out["already_connected"] is False
        assert link.open_calls == 2
        assert tools.ping()["ok"] is True

    def test_connect_failure_propagates_and_stays_closed(self):
        err = transport.LinkError(
            "cannot open COMX: Access is denied - port busy?")
        link = PortFakeLink(open_error=err)
        tools = server.GcuTools(link)
        with pytest.raises(transport.LinkError, match="busy"):
            tools.port_connect()
        assert link.is_open is False
        assert tools.port_status()["connected"] is False


class TestTransportIsOpen:
    @pytest.fixture
    def _fake_serial(self, monkeypatch):
        class S:
            def __init__(self, **kw):
                self.written = []
                self.closed = False

            def write(self, d):
                self.written.append(bytes(d))
                return len(d)

            def flush(self):
                pass

            def read(self, n):
                return b""

            def close(self):
                self.closed = True
        monkeypatch.setattr(transport.serial, "Serial", S)

    def test_is_open_lifecycle(self, _fake_serial):
        link = transport.GcuLink("COMX")
        assert link.is_open is False
        link.open()
        assert link.is_open is True
        link.close()
        assert link.is_open is False
        # close() on a closed link stays a safe no-op
        link.close()
        assert link.is_open is False


class TestRegistration:
    def test_new_tools_registered(self):
        srv = server.build_server(transport.GcuLink("COMX"))

        import asyncio
        import inspect
        listing = srv.list_tools()
        resolved = asyncio.run(listing) if inspect.isawaitable(listing) else listing
        names = {t.name for t in resolved}
        assert {"port_connect", "port_disconnect", "port_status",
                "candump_start", "candump_stop", "candump_read",
                "reset", "erase_config"} <= names

    def test_main_starts_disconnected_by_default(self):
        # __main__ must not open the port at startup (lazy); the flag
        # --auto-connect restores the old eager behaviour. Checked at the
        # source level here, live-verified separately with a bogus port.
        import gcu_mcp.__main__ as m
        src = open(m.__file__, encoding="utf-8").read()
        assert "--auto-connect" in src
        # eager open only under the flag
        assert "if args.auto_connect:" in src
