"""Tests for gcu_mcp.journal - append-only TX/RX dump (PLAN_AND_SECURITY.md
safeguard 5: every command and reply verifiable after the fact)."""
import os

from gcu_mcp import journal


class TestJournal:
    def test_tx_rx_lines(self, tmp_path):
        path = os.path.join(str(tmp_path), "j.log")
        j = journal.Journal(path)
        j.tx(b"\x3a\x02\x08\x01", note="ping seq=1")
        j.rx(b"\x08\x01\x22\x02\x08\x01", note="pong")
        j.close()
        text = open(path, encoding="utf-8").read()
        assert "TX" in text and "ping seq=1" in text and "3a 02 08 01" in text
        assert "RX" in text and "pong" in text and "08 01 22 02 08 01" in text

    def test_appends_across_reopen(self, tmp_path):
        path = os.path.join(str(tmp_path), "j.log")
        j = journal.Journal(path)
        j.event("open")
        j.close()
        j2 = journal.Journal(path)
        j2.event("reused")
        j2.close()
        text = open(path, encoding="utf-8").read()
        assert "open" in text and "reused" in text

    def test_anomaly_and_event(self, tmp_path):
        path = os.path.join(str(tmp_path), "j.log")
        j = journal.Journal(path)
        j.anomaly("badcrc frame skipped")
        j.event("link opened")
        j.close()
        text = open(path, encoding="utf-8").read()
        assert "badcrc" in text and "link opened" in text

    def test_every_line_has_timestamp(self, tmp_path):
        path = os.path.join(str(tmp_path), "j.log")
        j = journal.Journal(path)
        j.tx(b"\x00")
        j.close()
        for line in open(path, encoding="utf-8"):
            assert "T" in line.split(" ")[0]  # ISO-8601 date+time prefix

    def test_context_manager(self, tmp_path):
        path = os.path.join(str(tmp_path), "j.log")
        with journal.Journal(path) as j:
            j.event("ctx")
        assert os.path.getsize(path) > 0