"""Release-packaging gates (public repo readiness, 17.12).

The repo must be self-contained: a fresh clone runs the full suite and the
server starts WITHOUT the private research tree (the parent directory with
the docs mirror, the knowledge base and the captures). Two vendored
artifacts make that work:

- data/faults.txt                     - the fault-code table (mirror copy)
- evidence/seg00_wire_capture.bin     - the 803 B config-segment contract

Plus the fault-table resolution order: vendored copy first, local docs
mirror second, placeholder when neither exists (read_text_file).
"""
import os

from conftest import CAP_SEG0, FAULTS_TXT, MCP_ROOT

from gcu_mcp import faulttable, server


class TestFaultsResolution:
    def test_prefers_the_vendored_copy(self, tmp_path, monkeypatch):
        local = tmp_path / "faults.txt"
        local.write_text("x", encoding="utf-8")
        mirror = tmp_path / "mirror_faults.txt"
        mirror.write_text("y", encoding="utf-8")
        monkeypatch.setattr(server, "DATA_FAULTS_FILE", str(local))
        monkeypatch.setattr(server, "MIRROR_FAULTS_FILE", str(mirror))
        assert server.resolve_faults_file() == str(local)

    def test_falls_back_to_the_mirror(self, tmp_path, monkeypatch):
        mirror = tmp_path / "mirror_faults.txt"
        mirror.write_text("y", encoding="utf-8")
        monkeypatch.setattr(server, "DATA_FAULTS_FILE",
                            str(tmp_path / "missing.txt"))
        monkeypatch.setattr(server, "MIRROR_FAULTS_FILE", str(mirror))
        assert server.resolve_faults_file() == str(mirror)

    def test_neither_exists_degrades_to_placeholder(self, tmp_path,
                                                    monkeypatch):
        missing = str(tmp_path / "missing.txt")
        missing2 = str(tmp_path / "missing2.txt")
        monkeypatch.setattr(server, "DATA_FAULTS_FILE", missing)
        monkeypatch.setattr(server, "MIRROR_FAULTS_FILE", missing2)
        out = server.resolve_faults_file()
        assert out == missing2
        # reading it degrades to a placeholder, never raises
        text = server.read_text_file(out, "missing")
        assert "not available" in text


class TestVendoredArtifacts:
    def test_faults_table_is_vendored_and_parses(self):
        path = os.path.join(MCP_ROOT, "data", "faults.txt")
        assert os.path.exists(path), "data/faults.txt must ship with the repo"
        with open(path, encoding="utf-8") as f:
            table = faulttable.parse_fault_table(f.read())
        assert len(table) >= 50

    def test_seg0_wire_contract_is_vendored(self):
        path = os.path.join(MCP_ROOT, "evidence", "seg00_wire_capture.bin")
        assert os.path.exists(path), "the 803 B seg0 blob must ship with the repo"
        assert os.path.getsize(path) == 803

    def test_conftest_paths_resolve_in_a_fresh_clone(self):
        # conftest must prefer the vendored copies so the suite does not
        # silently skip its wire-contract tests outside the research tree
        assert os.path.exists(CAP_SEG0)
        assert os.path.exists(FAULTS_TXT)
