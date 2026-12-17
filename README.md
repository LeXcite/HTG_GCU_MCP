# HTG GCU — MCP server for the GCU direct UART link

An MCP (Model Context Protocol) server that gives any AI client
native-program-grade control of the **GCU** — a gearbox control unit on a
6-speed dual-clutch transmission — over its direct USB serial link,
bypassing the vendor's GUI configurator.

The protocol was reverse-engineered from the vendor's web bundle and
configurator binary, then confirmed byte-for-byte on the wire: COBS
framing at 921600 8N1, a `[length][protobuf payload][CRC32]` envelope,
and protobuf `Command`/`Response` oneofs whose field numbers are the
opcodes. Every tool is pinned to wire-verified vectors; the full spec is
[`PROTOCOL_GCU.md`](PROTOCOL_GCU.md).

## The two units

| | in-car unit | bench unit |
|---|---|---|
| role | the car's gearbox control unit | test unit on the bench |
| state | working; one frequency input (FREQ2, pin A4) does not count | "dead": alive over USB, failure in the power section |
| firmware | 2.0.10 | 2.0.10 (raised from 1.0.190) |
| USB | `VID_04D8&PID_E4C1` | same VID/PID |

The policy follows the hardware: the **bench unit** is the only approved
target for state-changing operations (flash writes, erase, raw
state-changing fields) — it has nothing left to lose. The in-car unit
and any unknown identity are **read-only** unless the operator overrides
at server start (`--allow-any-unit`). Read-only tools work on any unit.

## Install

Python 3.10+ (developed and tested on 3.14). Dependencies: `mcp` (the v2
`MCPServer` API) and `pyserial`.

```
pip install -e .
```

or run from a checkout without installing:

```
python -m gcu_mcp --port COM6
```

> Run from a checkout or an **editable** install: the server serves its
> documentation resources (`gcu://protocol`, `gcu://opcodes`,
> `gcu://faults`) from paths relative to the repo root. A non-editable
> wheel install degrades those resources to placeholders (roadmap).

## MCP client configuration

Any MCP client works. Claude-style (`mcpServers`):

```json
{
  "mcpServers": {
    "gcu": {
      "command": "gcu-mcp",
      "args": ["--port", "COM6"]
    }
  }
}
```

OpenCode (V2, `mcp.servers` in `opencode.json(c)`):

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "gcu": {
        "type": "local",
        "command": ["gcu-mcp", "--port", "COM6"]
      }
    }
  }
}
```

The console script `gcu-mcp` appears after `pip install -e .`;
equivalently `python -m gcu_mcp` from the repo root — or from anywhere
with `PYTHONPATH` pointed at the repo (how the maintainer runs it
without installing). The COM number is not stable across unit reboots —
re-discover it by VID/PID (`VID_04D8`, `PID_E4C0..E4C3`) and pass it to
`port_connect(port=...)`.

The server starts **disconnected**: the agent calls `port_connect`
before any wire tool, so the port stays free for the vendor GUI or
another process (single port owner). `--auto-connect` restores the eager
behaviour.

### Lifecycle: start and stop on demand (OpenCode)

OpenCode connects a configured local server automatically when its
directory opens; a server registered in the **project** config runs only
while that project is open. Two levers, both hot — config reloads on
save, no restart needed:

- `"disabled": true` keeps the server configured without connecting:
  the process stops and the COM port frees. Flip it back to `false` and
  the server comes up in seconds, its tools included.
- `/mcps` connects/disconnects within a session without touching config.

While the process runs but the link is down it is idle by construction:
no background threads or timers (frame reads happen inside tool calls),
0 % CPU, and the COM port is held only between `port_connect` and
`port_disconnect`. The ~70 MB resident set is the Python + MCP runtime.

One app-level caveat: MCP servers registered **globally** run one
instance per open directory in the desktop app; a project-scoped server
like this one is unaffected.

### Command-line flags

| flag | effect |
|---|---|
| `--port COMx` | mandatory serial port (no silent default) |
| `--baudrate N` | link speed (default 921600) |
| `--journal PATH` | TX/RX journal (default `captures/journal_<stamp>.log`) |
| `--backup-dir PATH` | `write_config` backups (default `captures/config_backups`) |
| `--allow-destructive` | permit the erase family (fields 152/162); each call still needs `confirm=true` |
| `--allow-crash-risk` | permit the crash-risk tuner fields (120/121/123/130/132/134); each call still needs `confirm=true` |
| `--allow-any-unit` | permit state-changing operations on ANY unit, not just the bench unit |
| `--auto-connect` | open the port at startup |

## Tool catalog (22 tools, 3 resources)

| group | tools |
|---|---|
| port lifecycle | `port_connect`, `port_disconnect`, `port_status` |
| identity & health | `ping`, `info` |
| faults | `faults`, `fault_clean` |
| datalogger | `logger_start`, `logger_stop`, `logger_get` |
| configuration | `read_config`, `segments`, `decode_config`, `write_config`, `erase_config` |
| runtime tuning | `virtual_input_set`, `io_tuner_set_input_param` |
| CAN | `candump_start`, `candump_stop`, `candump_read` |
| unit control | `reset` (reboots the unit; silence is the expected outcome) |
| escape hatch | `raw_exchange` — any Command oneof field without a curated tool |

Resources: `gcu://protocol` (the spec), `gcu://opcodes` (the opcode
table), `gcu://faults` (the fault-code table).

## Policy walls (enforced in code, not by convention)

1. **Read-only by default.** State-changing tools need `confirm=true`;
   the agent cannot reach them by accident.
2. **Backup before write (rule #2).** `write_config` pre-reads the
   segment, saves a dated backup (refusing erased 8-byte blobs), writes,
   reads back, and reports.
3. **Firmware/key plane absent for good.** The blacklist
   (`resetToBootloader`, `firmwarePublicKey`, `encryptionPublicKey`,
   `aesKey`, `keyExchange`) is unreachable through any tool; flashing
   stays with the vendor's standalone loader. The transport re-scans
   every payload with a strict protobuf walker, so a malformed prefix
   cannot hide a blacklisted field.
4. **Crash-risk wall.** The tuner set-family (120/121/123/130/132/134 —
   `pidTunerStart` once crashed the bench unit) is refused without
   `--allow-crash-risk` **and** `confirm=true`. A confirmation flag the
   agent sets itself is not enough to reach a crash vector.
5. **Destructive wall.** The erase family (152/162) needs
   `--allow-destructive` **and** `confirm=true`; field 152 is pre-read
   and backed up even through `raw_exchange`.
6. **Unit-identity wall.** The USB serial is read at `port_connect`;
   state-changing operations are approved only for the bench-unit
   serial(s) (`commands.BENCH_UNIT_SERIALS`). Unknown identities are
   fail-closed.
7. **Hung-unit discipline.** A timeout means the unit may be hung:
   physical power cycle, never a retry loop. After a crash or reset the
   unit may re-enumerate on a different COM number.
8. **Journal honesty.** Every TX/RX pair is journaled to disk with
   timestamps; the journal is the evidence, the tools are the cursor.

The full behavioral contract handed to MCP clients lives in
[`gcu_mcp/server_instructions.py`](gcu_mcp/server_instructions.py).

## Documentation map

| path | what |
|---|---|
| `PROTOCOL_GCU.md` | the protocol spec: physical layer, COBS frame, CRC32, opcodes, wire logs 06.12–16.12, evidence index |
| `PLAN_AND_SECURITY.md` | architecture, tool inventory, safeguard design, roadmap waves |
| `data/` | protobuf schemas (extracted from the vendor's web bundle), opcode table, CRC32 table, vendored fault table |
| `evidence/` | Ghidra pseudocode of the vendor binaries, probe outputs, the 803 B seg0 wire-contract blob |
| `tools/` | research instruments: COBS probe + self-test, frame prober, segment scanner/decoder, raw segment writer |
| `tests/` | the suite (below) — wire vectors included |

Evidence journals, segment dumps and the engineering diary live in the
maintainer's local research tree (the repo's parent directory) and are
cited by name in `PROTOCOL_GCU.md`; they are not published. The two
artifacts the test suite needs (the fault table, the seg0 blob) are
vendored, so a fresh clone runs everything.

## Tests

```
python -m pytest tests -q    # 360 tests: wire vectors, decoders, guards, transport, packaging
python -m ruff check gcu_mcp tests
```

The wire vectors in `tests/` are the hardware contract: captured from
the real unit, they change only with a new wire capture.

## Provenance

Reverse-engineered from the vendor's artifacts — web bundle (Flutter/Dart,
sha256-pinned), configurator and datalogger binaries (decompiled with
Ghidra), documentation site (mirrored with sha256 manifests) — and
confirmed live on the wire against two physical units. Schemas and
tables in `data/` carry their extraction provenance
(`data/studio_version.json`).

## License

MIT — see [LICENSE](LICENSE).
