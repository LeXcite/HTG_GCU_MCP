"""Shared test paths and helpers for the gcu_mcp suite.

Plain module-level names (not fixtures) - tests import them directly:
    from conftest import CAP_SEG0, seg_blob

pytest puts this directory on sys.path (rootdir prepend mode), so the
import works from any test module.
"""
import os

HERE = os.path.dirname(os.path.abspath(__file__))
MCP_ROOT = os.path.normpath(os.path.join(HERE, ".."))
REPO_ROOT = os.path.normpath(os.path.join(MCP_ROOT, ".."))

# Wire-contract artifacts. The repo ships vendored copies (evidence/ and
# data/) so a fresh clone runs the full suite; the research tree (captures/
# here, the docs mirror one level up) is the local-development fallback.
# Real config segment captured from the bench unit on 06.12 (CRC-verified).
_SEG0_VENDORED = os.path.join(MCP_ROOT, "evidence", "seg00_wire_capture.bin")
_SEG0_CAPTURED = os.path.join(MCP_ROOT, "captures", "cfgseg_20261206_231142",
                              "seg00.bin")
CAP_SEG0 = _SEG0_VENDORED if os.path.exists(_SEG0_VENDORED) else _SEG0_CAPTURED

# Fault table (rule #4): vendored copy first, docs mirror second.
_FAULTS_VENDORED = os.path.join(MCP_ROOT, "data", "faults.txt")
_FAULTS_MIRROR = os.path.join(REPO_ROOT, "out", "docs_mirror", "text",
                              "faults.txt")
FAULTS_TXT = (_FAULTS_VENDORED if os.path.exists(_FAULTS_VENDORED)
              else _FAULTS_MIRROR)


def seg_blob(body: bytes) -> bytes:
    """Build a valid configuration segment blob: [u32 len][body][vendor crc].

    Mirrors the wire layout verified on 06.12 (PROTOCOL_GCU.md 6.3).
    """
    from gcu_mcp import wire
    crc = wire.vendor_crc32(len(body).to_bytes(4, "little") + body)
    return len(body).to_bytes(4, "little") + body + crc.to_bytes(4, "little")
