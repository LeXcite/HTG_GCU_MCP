"""Tests for gcu_mcp.safeguards - confirm gate and backup-before-write.

Rule #2 (AGENTS.md): before any write the server must Read first and check
the copy is not an 8-byte erased blob. PLAN_AND_SECURITY.md section 4.
"""
import os

import pytest

from gcu_mcp import safeguards


class TestConfirmGate:
    def test_confirm_true_passes(self):
        safeguards.require_confirm(True, "write_config")

    def test_confirm_false_raises(self):
        with pytest.raises(safeguards.GuardError, match="confirm=True"):
            safeguards.require_confirm(False, "write_config")


class TestWriteBackup:
    def test_writes_dated_file(self, tmp_path):
        data = bytes(range(64))
        path = safeguards.write_backup(str(tmp_path), 0, data, stamp="20261207_000000")
        assert os.path.exists(path)
        assert open(path, "rb").read() == data
        assert "seg00" in os.path.basename(path)
        assert "20261207_000000" in os.path.basename(path)

    def test_default_stamp_is_now(self, tmp_path):
        path = safeguards.write_backup(str(tmp_path), 3, bytes(range(32)))
        base = os.path.basename(path)
        assert base.startswith("seg03_")
        assert base.endswith(".bin")

    def test_eight_byte_blob_refused(self, tmp_path):
        # the erased-flash signature seen on segments 1..5,7: 8 x 0xFF
        with pytest.raises(safeguards.GuardError, match="8 bytes"):
            safeguards.write_backup(str(tmp_path), 1, b"\xff" * 8)

    def test_empty_refused(self, tmp_path):
        with pytest.raises(safeguards.GuardError):
            safeguards.write_backup(str(tmp_path), 1, b"")

    def test_creates_directory(self, tmp_path):
        target = os.path.join(str(tmp_path), "backups", "nested")
        path = safeguards.write_backup(target, 0, bytes(range(16)))
        assert os.path.exists(path)

    def test_same_stamp_collision_keeps_both_files(self, tmp_path):
        # two backups of the same segment with an identical stamp must not
        # destroy each other (O_EXCL + suffix); the first file stays intact
        first_data = bytes(range(40))
        second_data = bytes(range(20, 60))
        stamp = "20261207_000000"
        first = safeguards.write_backup(str(tmp_path), 0, first_data, stamp=stamp)
        second = safeguards.write_backup(str(tmp_path), 0, second_data, stamp=stamp)
        assert first != second
        assert open(first, "rb").read() == first_data
        assert open(second, "rb").read() == second_data


class TestBlacklistGuard:
    def test_blacklisted_raises(self):
        with pytest.raises(safeguards.GuardError):
            safeguards.assert_not_blacklisted(10)  # keyExchange - never

    def test_allowed_passes(self):
        safeguards.assert_not_blacklisted(151)  # readConfiguration
        safeguards.assert_not_blacklisted(150)  # writeConfiguration
        safeguards.assert_not_blacklisted(152)  # erase: gated, not blacklisted