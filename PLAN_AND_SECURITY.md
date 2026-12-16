# MCP server plan and security

## 1. Why this is needed

Today the whole path to the unit is manual through the GUI or browser: read a config, change
a threshold, pull a log, read faults. This is slow, cannot be automated, and invites "clicked
the wrong thing". A custom client turns this into scripts and gives OpenCode direct access to
the data.

Separate value: **automatic sweeps**. TEST F and E4a in the field plan are "change threshold →
wait → pull log → count pulses". Manually this is an evening per point; via MCP — one run for
the whole sweep.

---

## 2. Architecture

```
OpenCode ──stdio──> MCP server (Python 3)
                      │
                      ├─ transport      pyserial (COMx, 921600, 8N1)
                      ├─ framing        [u32 len LE][protobuf][u32 crc32 LE]
                      ├─ protobuf       google.protobuf + .proto from data/
                      ├─ journal        full TX/RX dump to file (every command)
                      └─ tools / resources / safeguards
```

The layers are deliberately separate: transport can change (COM ↔ network bridge), framing can
be rewritten after wire confirmation, protobuf can be regenerated from the schemas.

### Dependencies

`pyserial`, `protobuf` (or `betterproto`), MCP SDK for Python. All installed from PyPI;
no network calls to the vendor and there will be none.

---

## 3. Tools

Read-only by default. Every write tool requires an explicit confirmation flag.
Final tool names have **no `gcu_` prefix** (decided 06.12 after code review:
OpenCode already namespaces tools by server name `gcu-mcp`, so the prefix was
redundant). Table below shows the shipped names.

| tool | what it does | write? |
|---|---|---|
| `port_status` / `port_connect` / `port_disconnect` | explicit link lifecycle; server starts DISCONNECTED; `port_connect(port=…)` follows COM re-enumeration after crash/reset | no (port open/close) |
| `ping` | `ping`/`pong` seq round-trip | no |
| `info` | `getDeviceId` + `getFirmwareId` + version | no |
| `read_config` | `readConfiguration` by segment, return bytes + decode | no |
| `decode_config` | `read_config` + structural protobuf dump (`configdecode.py`) | no |
| `segments` | `readConfiguration` matrix over segments 0…max (default 7) | no |
| `faults` | `faultGetFaultCount` + `faultGetFaults`, decode against docs | no |
| `fault_clean` | `faultCleanFaults` (172) — clears the runtime fault table | YES (confirm) |
| `logger_start` / `logger_stop` / `logger_get` | datalogger (pull-based); mode validated {active, passive} | start/stop change unit state |
| `virtual_input_set` | `virtualInputSet` (111) | YES (confirm) |
| `io_tuner_set_input_param` | `ioTunerSetInputParam` (200) | YES (confirm) |
| `candump_start` / `candump_stop` / `candump_read` | CAN capture: unsolicited field-17 pushes land in a ring buffer, read survives close | start/stop change unit state |
| `calibration_status` | `calibrationStatus` (161) | no |
| `reset` | `reset` (9) — unit reboots; silence/LinkGone = expected, write-timeout is NOT | YES (confirm) |
| `write_config` | `writeConfiguration` — **with confirmation and Rule-#2 backup** | YES |
| `erase_config` | `eraseConfiguration` (152) — **`--allow-destructive` + confirm + Rule-#2 pre-read backup** | YES (destructive) |
| `raw_exchange` | universal escape hatch (policy below); field 152 gets the same backup wall | depends on field |

Deferred (documented in `server.py`, not forgotten): `live` stream, `set_param`,
`write_calibration` (no verified wire format yet), mapTuner/pidTuner families
(**crash risk** — 120 crashed the unit on 07.12, PROTOCOL_GCU 6.8).

**Command policy (updated 07.12, after the bench-unit crash):**
- **Absent for good** (no flag, no confirm reaches them): `resetToBootloader`,
  `firmwarePublicKey`, `encryptionPublicKey`, `aesKey`, `keyExchange` — the firmware/
  key plane. Firmware flashing stays with the standalone loader (Rule #2).
- **Crash-risk wall** (new 07.12): the tuner set-family (120 pidTunerStart —
  CONFIRMED crash, 121/123, 130/132/134 mapTuner) is refused without
  `--allow-crash-risk` at server start AND `confirm=true` per call. The lesson:
  pidTunerStart crashed the bench unit on fw 512.256.0 (answered pid_count=0,
  vanished 35 ms later); an autonomous agent must not reach a crash vector with
  a confirmation flag it can set itself. Read-only tuner gets (122/131/133/
  135–137) are unaffected — reads never crashed anything.
- **Under gate**: `eraseConfiguration` (152), `calibrationErase` (162) — reachable
  only with `--allow-destructive` at server start AND `confirm=true` per call,
  through `raw_exchange` or the curated `erase_config` tool.
- **Unit-identity wall** (new 07.12): state-changing operations (`write_config`,
  `erase_config`, `raw_exchange` non-read-only fields) are approved ONLY for the
  bench-unit USB serial(s) (`commands.BENCH_UNIT_SERIALS` — the bench unit, nothing more to lose). The serial is read at `port_connect`
  (reported in `port_status`/`port_connect` as `unit_serial`). The in-car unit
  (any other serial) and unknown identities are READ-ONLY by default;
  `--allow-any-unit` at server start is the operator's explicit override.
  Read-only tools work on ANY unit — the in-car shakedown (wave 3) is unaffected.
- **Universal escape hatch**: `raw_exchange(field, payload_hex, confirm)` sends any
  other Command oneof field. Read-only fields (`READ_ONLY_FIELDS`) pass without
  confirm, on any unit; state-changing fields require `confirm=true` + the
  identity wall; everything is journaled.
  Field 152 is pre-read and backed up here too (Rule #2, review M4); field 162 is
  the documented exception — no read plane exists for calibration data.
- **Transport walls** (second layer, every exchange): the blacklist scan uses the
  STRICT protobuf walker (`pb.walk_pb_strict`) so a malformed prefix cannot hide a
  blacklisted field (review HIGH-2); write timeouts raise `LinkWriteTimeout`
  (distinguished from poll-timeout, review HIGH-1).

### Resources

- decoded configs (as text),
- the opcode table (`data/opcodes.md`),
- the fault-code table (vendored `data/faults.txt`).

---

## 4. Safeguards (built into the server)

1. **Read-only by default.** Any write only via an explicit call with a confirmation parameter.
2. **Backup before write** (rule #2, mechanically): before `write` the server itself does a
   `read`, saves a copy to a dated file, and checks size/checksum. Write is refused if the
   backup did not happen or came back empty (8 bytes).
3. **Command blacklist** at the code level: erase, bootloader, firmware.
4. **Single port owner:** the server blocks reopening and reports that the port is busy
   (and by whom, if known). Close the GUI/browser tab before working.
5. **Full TX/RX dump** to file: every command and reply is verifiable after the fact.
6. **Timeouts and retries** with an explicit message, not a hang.
7. **Current/power limiting** is not controlled by the server — that is rule #5 and the
   operator's responsibility: analog experiments only with KL30.

---

## 5. Work order

### Step 1 — confirm the frame on the wire (blocking for everything)

Capture one TX/RX snapshot while the GUI/browser does `readConfiguration` or `getDeviceId`.
Methods (by increasing intrusiveness):

- a tool in the browser tab (intercept `SerialPort` read/write) — the fastest;
- a driver-level sniffer — if the first does not work;
- a own client "blind" against the assumed frame shape — if the first two are unavailable.

Success criterion: we see `[u32 len][protobuf][u32 crc]` and can parse the reply.
**Until this is done, do not write the client** — everything else depends on the frame shape.

### Step 2 — assemble the `.proto`

From `data/schema_proto.txt` and `schema_configproto.txt` get working `.proto`
(stitch `Command`/`Response`/`ConfigData` and dependencies). Generate Python modules.

### Step 3 — minimal client

`pyserial` + framing + protobuf. Verify on the **bench unit**:
`getDeviceId`, `getFirmwareId`, `readConfiguration` → compare byte-for-byte with the file from
`configBackup` (its known size is 803 bytes). This is an independent check of frame and CRC.

### Step 4 — MCP wrapper

Tools and resources from section 3, safeguards from section 4. Connect to OpenCode.

### Step 5 — shakedown

First the dead unit (it is allowed for experiments), then the car — read commands only and
only on explicit request. Writing to the in-car unit — with backup and operator confirmation.

---

## 6. Risks

| risk | covered by |
|---|---|
| frame extracted statically, may not match | step 1 before code |
| CRC-32 is the wrong variant | check on a live unit in step 3 |
| port held by another process | locking + clear error |
| accidental write to the in-car unit | read-only by default + blacklist + backup |
| firmware | absent from the server code |
| analog path dead without KL30 | rule #5; MCP does not measure the input window |
| project not under git | nothing deleted; new files only added |

---

## 7. Alternatives considered and rejected

- **Stay on GUI/browser** — manual, slow, cannot be automated.
- **Automate the browser (Playwright)** — Flutter canvas, empty DOM, coordinate clicks are
  brittle. Already tried: painful.
- **Use the desktop configurator as a library** — Qt/protobuf DLLs exist, but the API is not
  public and not documented.
- **Custom client (MCP)** — full control, the blueprint is already in hand. Chosen.

---

## 8. Status (updated 07.12.2026, night)

- **Step 1 (frame on the wire) — CLOSED.** No GUI/browser capture was needed: the frame was
  reverse-engineered from the vendor's datalogger binary (REA/Ghidra) and confirmed byte-exact on the
  dead unit. Spec: `PROTOCOL_GCU.md`; evidence: `evidence\`. The assumed `[u32 len][pb][crc]`
  shape in section 2 above was replaced by the confirmed COBS frame (section 2 of that spec
  anticipated this: "framing can be rewritten after wire confirmation").
- **Step 2 (.proto assembly) — DEFERRED by decision.** The skeleton uses the hand-rolled pb
  layer (`gcu_mcp/pb.py`, vectors = wire log) + `tools/parse_seg.py` for structure dumps.
  google.protobuf codegen stays a later enhancement for full config decoding (the config-body
  schema has `type17` placeholders; 1044/pull-up field semantics are HYPOTHESIS until then).
- **Steps 3+4 (client + MCP wrapper) — SKELETON BUILT.** Package `gcu_mcp\`
  (wire/pb/commands/journal/safeguards/transport/faulttable/server/__main__), MCP SDK v2
  (`MCPServer`, stdio). 9 tools (read-only default; `write_config` behind confirm +
  mechanical backup per Rule #2), 3 resources (opcodes / faults / protocol). Blacklisted
  commands (erase/bootloader/firmware/key-exchange) absent from the code. Test suite:
  `tests\` — **140 passed** (06.12), all vectors from the 06.12 wire log.
- **Step 3 verification criterion — already met by the sweep artifacts**: `readConfiguration`
  segment 0 returns the 803 B config, sha256 `6b231b72…` matching the configBackup read-back
  history, vendor-CRC trailer verified intact (`captures\cfgseg_20261206_231142\seg00.bin`).
- **Step 5 (shakedown) — DONE for the dead unit (07.12.2026, 00:01).** The unit answered on
  its own again; through the MCP server (OpenCode server `gcu`): `ping` ok, `read_config(0)`
  byte-for-byte equal to the 06.12 capture (sha256 `6b231b72…`, CRC intact), firmware
  512.256.0, getDeviceId silent (known failure, reported as a note). Journal
  `captures\journal_20261207_000123.log`; details `BENCH_DEAD_UNIT.md` §15.4. Remaining:
  the in-car unit (read-only, explicit request only).
- **Security review (07.12, independent reviewer) — FIXED.** Three HIGH findings closed:
  (1) `pb_varint` infinite loop on negative values (reachable from tools without confirm)
  — now raises `ValueError`, plus segment/input validation in builders and tools;
  (2) `exchange()` returned the first valid frame regardless of the request — stale RX buffer
  is now drained (and journaled) before every TX, and `write_config` refuses a backup read
  whose `kind != readConfiguration`; (3) no line mutex while the SDK runs sync tools in
  threads — `GcuLink` now has an RLock, `exchange()` is atomic, and `write_config` holds
  `link.transaction()` over the whole backup→write→read-back sequence. Also fixed: `written`
  flag now requires `kind=writeConfiguration` + `result=0`; empty `data_hex` refused;
  `segments` hard cap 32 even with `force`; journal-open failure closes the port; backup
  files use µs timestamps + `O_EXCL` + `fsync`; USB-unplug during read → `LinkError` + close;
  `exchange()` refuses blacklisted oneof fields (second wall). Suite grew 140 → **158 tests,
  all pass**; live server re-verified after restart (negative segment, empty write and
  over-cap sweep all refused before the wire).
- **Code refactor (07.12, ECC code-simplifier analysis + ruff) — DONE.** No behaviour
  change; suite grew 158 → **165 tests, all pass**, `cobs_probe --selftest` PASS, live
  re-verified (ping + read_config(0) byte-identical after server restart on the new code).
  Applied: sync-write failure now `LinkError` (was `LinkTimeout`, wrong family);
  blacklist second wall scans ALL top-level fields (was first-only - a crafted
  Command{ping, erase} slipped through); `exchange()` split into `_drain_stale`/`_send`/
  `_poll_response` under the same lock; `write_config` backup step extracted to
  `_backup_segment`, dead `backup_dir` param removed, `readback_matches` renamed
  `readback_echo` + readback kind/result reported (raw-vs-blob echo is an OPEN wire
  question); `check_segment_blob` errors ("trailing bytes", "len does not fit") now
  surface in `read_config`/`segments` output; `info()` checks the firmware response kind
  (foreign frame → note); duplicate segment/input validation removed (commands.py is the
  single source); blacklist built from named constants; dead `result_top`/`FIELD_RESULT`/
  `FIELD_FAULT_CLEAN` removed; `MCPServer(version=__version__)`; faulttable parses
  indented code lines; `__main__` reuses `server.read_text_file`/`MCP_ROOT`; tests:
  shared `tests/conftest.py` (paths + `seg_blob`), `_sync` helper, `pb.*` instead of
  `commands.pb.*`; `ruff.toml` added (house style: %-formatting, broad cleanup excepts;
  `ruff check` clean). Explicitly NOT touched (per analysis): `build_server` wrappers
  (schema-driving), `cobs_encode` (byte-exact hardware contract), `main()` structure.
- **Universality wave 1 (07.12, decisions: raw_exchange + catalog; erase under gate,
  firmware never; all four planes prioritized) — DONE offline.** Shipped:
  `raw_exchange(field, payload_hex, confirm)` universal gated tool (READ_ONLY_FIELDS
  pass free, state-changing need confirm, erase family 152/162 need
  `--allow-destructive` + confirm, firmware plane 2/3/4/5/10 unreachable); policy
  split in `commands.py` (COMMAND_BLACKLIST / DESTRUCTIVE_FIELDS / READ_ONLY_FIELDS);
  `decode_config` tool + `configdecode.py` (strict recursive protobuf dump with ASCII
  inference — the AI-readable middle ground until the .proto step); server instructions
  updated. Suite 165 → **182 tests, all pass**; ruff clean.
- **Error-message visibility fix (07.12, found during the live shakedown):** the MCP
  SDK hides the text of any non-ToolError exception, so every refusal reached the
  client as a bare "Error executing tool X" - the agent could not see WHY (confirm
  needed? destructive? blacklisted?). The tool wrappers now translate the domain
  families (ValueError / GuardError / LinkError) into ToolError with the original
  reason (`_as_tool_error` in server.py); unexpected crashes stay hidden by design.
  Suite 182 → **187 tests**; live-verified through the real MCP stack.
- **Night sweep + curated-tool promotion (07.12 night, live verification).** Full
  wave-2 sweep through MCP (PROTOCOL_GCU 6.8): port lifecycle, info, faults (32
  active under the new 788 B config), segments, read/decode_config, logger cycle,
  fault_clean, virtual_input_set, io_tuner canary, candump start/stop live vectors,
  calibration_status → Idle. Promoted to curated tools: `erase_config`, `reset`,
  `candump_start/stop/read`, `calibration_status`, port lifecycle
  (`port_connect(port=…)` follows COM re-enumeration). Live findings: **pidTunerStart
  (120) CRASHES the unit** (do not resend; mapTuner family = crash-risk, not
  promoted), **getDeviceId answered once ever** (zombie state post-crash),
  COM6→COM7→COM6 instability, unit ended HUNG (physical power cycle pending).
- **Review-fix batch (07.12 night, python-reviewer, 22 findings).** All 2 HIGH +
  the agreed M/L batch fixed via TDD (`tests\test_review_fixes.py`, 35 new tests):
  LinkWriteTimeout family (reset never reports a write-timeout as a reboot);
  strict-walker blacklist wall (`pb.walk_pb_strict`); shared `_preread_and_backup`
  Rule-#2 helper (write/erase/raw-152 all report backup crc_ok + sha256; raw 152
  backs up too, malformed payload refused before the wire); late candump frames
  captured by `_drain_stale` instead of dropped (split tail kept, capped);
  `candump_read` limit validation; port re-discovery + open-race idempotency;
  pid int32 negatives; bare-result fallback boundary (unknown bytes field blocks
  it); foreign erase response not reported as ok; configdecode recursion cap;
  logger mode validated; candump_cap validation; TX-journal honesty (a frame that
  never left the host is journaled as an anomaly). Deferred as debt: type hints,
  journal flush-per-line, constant cleanup. Suite 302 → **337 tests, all pass**;
  ruff clean.
- **Not implemented yet**: curated tools for the runtime scope/calibration-write and
  mapTuner planes (mapTuner deliberately withheld — crash risk); segments 8…27
  mapping (in-car unit only); write-probe/erase-probe discriminators (blocked on
  the physical power cycle).

---

## 9. Universality roadmap (goal: full program-equivalent access, no code rewrite per task)

Goal (decision 07.12): the MCP server gives the AI direct access to the GCU with the
full functionality of the standard programs, so tomorrow's different problem needs no
new code — only new `raw_exchange` calls until a plane is promoted.

### Wave 1 — mechanism (DONE, 07.12)

- `raw_exchange` + policy split (blacklist / destructive / read-only) + `--allow-destructive`.
- `decode_config` structural dump (`configdecode.py`).

### Wave 2 — wire verification per plane (needs the bench unit; order per decision)

Method per command: builder from `data/schema_proto.txt` → FakeSerial test → live probe
on the bench unit (READ planes first; state-changing writes ONLY on the bench
unit) → response decoder → `PROTOCOL_GCU.md` entry → promote to a curated tool.

| priority | plane | fields | notes |
|---|---|---|---|
| 1 | Scope | 220 | **PROBED 07.12 — silent on the dead unit.** ch0…7 (10 s window on ch0) + exotic 63/255/1000/65535: zero frames, ping controls healthy. Request shape confirmed byte-identical to the vendor app's `sendScopeDataRequest` (Ghidra decompile, evidence #20); the GUI itself has no scope-response handler and likely never calls the sender. Firmware does not implement the plane (silent family as getDeviceId). Re-probe in-car before writing off. PROTOCOL_GCU §5.8/§6.4. |
| 2 | Runtime handles | 172, 110, 111, 200 | **PROBED 07.12 — 3 of 4 answer.** `faultClean` (172): works; cleared all 7 latched faults, none re-armed (they were stored, not live — bench unit can be reset to clean fault state anytime). `virtualInputSet` (111): works, exact echo. `ioTunerSetInputParam` (200): works with `InputSetStatus` enum; bonus read-only oracle — valid inputId range is 0…19 (sweep table PROTOCOL_GCU §6.5); caveat: `Ok` for inputs 1…16 even with garbage paramId, so Ok ≠ applied. `virtualInputOverride` (110): silent both ways, no VIs defined in config — hypotheses §5.9, re-probe in-car. PROTOCOL_GCU §6.5. **Promoted to curated tools 07.12: `fault_clean`, `virtual_input_set`, `io_tuner_set_input_param` — 21 new TDD tests (208 total, ruff clean), live-verified through the MCP stack incl. the confirm gate.** |
| 3 | CAN bus | 15, 16, 17, 20, 21, 30, 250, 251 | **start/stop PROBED 07.12 night — live vectors `08017a00`/`0801820100`, 0 frames on a quiet bus; promoted to `candump_start/stop/read`** (transport captures unsolicited field-17 pushes into a ring buffer, survives close). send/baudrate/termination/isoTp not probed (state-changing on a live bus — needs explicit user OK). |
| 4 | Tuners / calibration | 120–123, 130–137, 155, 160, 161 | **120 pidTunerStart CRASHED the unit (07.12 night)** — answered `0801c20700` then vanished; withheld from curated tools, do not resend. mapTuner 130–137: crash-risk, unverified (zombie-state timeouts inconclusive). `calibrationStatus` (161) verified → Idle, promoted. writeCalibration (155) OPEN wire format. |
| 5 | Misc | 8, 9, 16 | getModuleKey (8): **silent** (07.12 night). reset (9): verified (reboot, ~48 s). candumpStop (16): verified. |

`notSupported = 101` in the response is the probe's signal that the firmware does not
know a field — safe way to discover what this unit's firmware actually implements.
**Correction from wave 2 (07.12):** on fw 512.256.0 unknown planes answer with **silence**,
not `notSupported` (scope 220, virtualInputOverride 110, getDeviceId 50 — all silent with
ping controls healthy). Treat "no answer within timeout" as the not-implemented signal;
`notSupported` has not been observed yet.

### Wave 3 — in-car shakedown and segment names (explicit request only, read-only)

- `ping`, `info` (getDeviceId — OPEN on the dead unit), `read_config(0)` vs configBackup,
  `faults`, segment map 8…27 one at a time.
- Segment number ↔ GUI name map (Configuration / Dynamic adaptation / Valve adaptation /
  Static adaptation / Transmission configuration) — record in PROTOCOL_GCU.md.

### Wave 4 — semantic decode (optional, PLAN step 2)

`.proto` assembly from `data/schema_proto.txt` → named-field config decode replaces the
structural dump; resolves `type17` placeholders; makes 1044/pull-up semantics FACT-level
instead of HYPOTHESIS.