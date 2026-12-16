"""Tests for gcu_mcp.configdecode - recursive protobuf dump of config segments.

The dump is structural (field numbers + values + ASCII inference), not
semantic: named-field decoding waits for the .proto step (PLAN step 2).
Vectors: the real 803 B segment-0 capture from the dead unit (06.12).
"""
import os

import pytest
from conftest import CAP_SEG0, seg_blob

from gcu_mcp import configdecode


@pytest.mark.skipif(not os.path.exists(CAP_SEG0), reason="capture missing")
class TestRealSeg0:
    def test_dump_has_alias_and_threshold(self):
        with open(CAP_SEG0, "rb") as f:
            data = f.read()
        text = configdecode.dump_segment(data)
        assert "Freq_In2" in text      # alias string inference
        assert "1044" in text          # threshold candidate as a varint

    def test_dump_reports_crc_status(self):
        with open(CAP_SEG0, "rb") as f:
            data = f.read()
        text = configdecode.dump_segment(data)
        assert "crc ok" in text


def test_dump_small_blob():
    blob = seg_blob(b"\x1a\x02\x08\x01")
    text = configdecode.dump_segment(blob)
    assert "varint 1" in text


def test_dump_rejects_erased_blob():
    # an 8-byte 0xFF blob is not a valid segment: refuse, do not dump junk
    with pytest.raises(ValueError):
        configdecode.dump_segment(b"\xff" * 8)


def test_walk_tolerates_truncation():
    lines = configdecode.walk_tree(b"\x1a\x05\x08")  # LEN promises 5, has 1
    assert lines  # must not raise
