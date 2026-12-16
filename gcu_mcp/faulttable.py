"""Fault-code table parser for out/docs_mirror/text/faults.txt (Rule #4).

The mirror page lists every fault the firmware can raise, grouped by category:

    Category 1 — Configuration faults
    0x0003 \tInput ID duplication\tInput ID\tTwo inputs are configured ...

parse_fault_table() returns {(category, fault_id): {name, param, advice}} so
the faults tool can annotate FaultItems from the wire (faultId decimal on
the wire, hexadecimal in the docs).
"""
import re

_CAT_RE = re.compile(r"^Category\s+(\d+)\s*[—–-]")
_CODE_RE = re.compile(r"^(0x[0-9A-Fa-f]{4})\s+(.*)$")


def parse_fault_table(text: str) -> dict:
    table = {}
    current_cat = None
    for line in text.splitlines():
        stripped = line.strip()
        m = _CAT_RE.match(stripped)
        if m:
            current_cat = int(m.group(1))
            continue
        m = _CODE_RE.match(stripped)
        if m and current_cat is not None:
            code = int(m.group(1), 16)
            parts = [p.strip() for p in m.group(2).split("\t")]
            table[(current_cat, code)] = {
                "name": parts[0] if len(parts) > 0 else "",
                "param": parts[1] if len(parts) > 1 else "",
                "advice": parts[2] if len(parts) > 2 else "",
            }
    return table