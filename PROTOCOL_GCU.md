# GCU protocol — transport, frame, checksum, opcodes

**Status: CONFIRMED ON THE WIRE (06.12.2026).** The frame shape below was extracted statically
from two independent client implementations (the native datalogger binary via REA/Ghidra decompile,
and the vendor's 2.0.2-50 web bundle), then verified live against the bench unit on COM6: the unit answered `Ping`, `GetFirmwareId`, `FaultGetFaultCount` and the whole
datalogger plane (`DataloggerStart`/`DataReq`/`Stop`) with frames that pass the same validation in
both directions. Capture: `captures\cobs_probe_20261206_222332.bin`,
`captures\cobs_logger_20261206_224408.bin`. Tool: `tools\cobs_probe.py` (self-test included).

Knowledge sources:

- the native datalogger program (config-2.0.1-38), decompiled with REA/Ghidra 12.1.4 —
  evidence bundle `evidence\rea_datalogger_framing.bundle`, per-function pseudocode in
  `evidence\ghidra_pseudocode\`, disassembly listing `evidence\buildcobs_listing.txt`;
- the vendor's web bundle (`main.dart.js`, local mirror; sha256 `0AF7E96F…0A059`) — COBS stack at
  lines ~19920–19962 (`dtW`/`bMh` crc32c, `dwf` encode, `dwe` decode, `dud` frame parser),
  TX writer `aH4` at ~109232, RX loop at ~109448;
- protobuf schemas `data/schema_proto.txt` / `data/schema_configproto.txt`;
- live wire responses 06.12.2026 (see §6).

---

## 1. Physical layer

| parameter | value | source |
|---|---|---|
| interface | USB CDC (virtual COM port) | `USB\VID_04D8&PID_E4C1` |
| speed | **921600** baud | native `ComPort::open` (`setBaudRate(0xE1000)`), studio, web bundle setting `serialBaudRate` |
| data / parity / stop | 8 / None / 1 | native `setDataBits(8)`, `setParity(0)`, `setStopBits(1)`; WebSerial 8N1 |
| flow control | native sets `setFlowControl(1)` (Qt enum value 1); on CDC-ACM this is normally inert | `ComPort::open` |
| port filter (native) | `0x04D8:0xE4C0..E4C3` **and** `0x0451:0xBEEF` → COBS mode; any other adapter → raw mode with 4-byte length header | `ComPort::open` branches on VID/PID |
| port filter (web) | `0x04D8:0xEEEF/0xEFF0/0xE4C0..E4C3`, `0x0451:0xBF73`, `0x1A86:0x55DB` ("Bridge" = ESP32 dongle) | bundle filter list |
| on open | host writes a single **`0x00`** byte (COBS delimiter sync for the unit's receiver) | `ComPort::open` (COBS branch) |
| write | native: one `QIODevice::write` per frame under mutex + `flush()`; studio: same, COBS-framed | `ComPort::commandSend`, bundle `aH4` |
| read | stream; frames delimited by `0x00`; studio RX buffer cap **1 MiB** then reset | `dataAvaliableCobs`, bundle RX loop |
| handshake | `Ping`/`Pong` (`pingPongHandshakeEnabled`); ping works as a standalone first command (verified 06.12) | bundle, wire |

The port is **single-threaded**: while the GUI configurator, loader, or a browser tab holds
COM, a second process gets `Access denied`. The client must account for this (locking and a
clear "port busy" error).

## 2. Frame — COBS (the GCU direct link)

Both clients (native and web studio) frame GCU traffic identically:

```
wire:   COBS_encode( header || payload ) || 0x00
header: [0] 0x02            frame type/version byte (studio parser rejects anything else;
                            native only requires != 0)
        [1] 0x00            reserved, not checked
        [2..3]  len         payload length, uint16, little-endian, <= 0x8000
        [4..7]  crcA        crc32c(payload), uint32 LE
        [8..11] crcB        crc32c(header[0..7]), uint32 LE
payload: protobuf Command (TX) / Response (RX)
```

Receiver rules (native `dataAvaliableCobs` + studio `dud`, identical):

- split the stream on `0x00`; each segment is COBS-decoded;
- decoded frame must satisfy: `size >= 12`, `size == len + 12`, `len <= 0x8000`,
  `hdr[0] != 0` (studio: `== 2`), `crc32c(hdr[0..7]) == hdr[8..11]`,
  `crc32c(payload) == hdr[4..7]`; otherwise the frame is silently dropped;
- payload = `decoded[12 .. 12+len]`.

### COBS

Standard COBS with the `0xFF` escape for 254-byte groups (verified identical in
`encodeCobs`/inline decoder decompile and bundle `dwf`/`dwe`):

- encode: code byte = distance to the next zero; `0x00` in data closes a group and starts a
  new code slot; a group of 254 data bytes gets code `0xFF` and a fresh slot; the final code
  is patched at the end. Empty input encodes to `[0x01]`.
- decode: for each code byte `c`: copy `c-1` bytes; append `0x00` **between groups only**
  (`c != 0xFF` and more bytes remain in the segment). A zero byte inside a segment or an
  overrun makes the segment invalid.

Worked example — `Command{ping: Ping{seqNo=1}}` = payload `3a 02 08 01`:

```
inner:  02 00 04 00 a0 bc 15 1f 64 3a ce b9 3a 02 08 01
wire:   02 02 02 04 0d a0 bc 15 1f 64 3a ce b9 3a 02 08 01 00
```

### Checksum — crc32c (Castagnoli)

`crc32c_init/update/final` (native `0x433e50..70`) and bundle `dtW`/`bMh` are the same:

- init `0xFFFFFFFF`, reflected polynomial `0x82F63B78`, final XOR `0xFFFFFFFF`;
- bitwise reflected form: `crc ^= byte; 8×(crc = (crc>>1) ^ (poly if crc&1))`;
- check value: `crc32c("123456789") = 0xE3069283` (verified in `tools\cobs_probe.py --selftest`).

Note: this is **not** the CRC of the vendor config files (that one is CRC-32/MPEG-2-style,
poly `0x04C11DB7`, init 0, no final XOR — table `B.bFB` in the bundle, `data\crc32_table.py`).
Two different CRCs live in the same product; do not mix them up.

### The raw path is NOT the GCU link

The bundle's other write path (`[u32 len LE][payload]`, no CRC, plus ASCII lines like
`FW_VERSION:`, `DEVICE_INFO:`, `BLE_NAME_SET:`, `TARGET_MODE:`) and the native raw mode
(4-byte length header, `ComPort::dataAvaliable`) belong to **other adapters** — the ESP32
dongle (`0x1A86:0x55DB` "Bridge") and ISO-TP/K+DCAN cables. Earlier notes that described the
web write path as raw `[len][pb][crc]` for the GCU referred to the dongle branch; the GCU
direct branch is the COBS frame above (bundle `aH4`: `if (n.c) {COBS} else {raw}`).
Consistent with the wire: the unit is silent to raw Pings and answers COBS Pings.

## 3. Payload: `Command` / `Response`

Both messages are `oneof`; field number = opcode. Full definitions — in `data/schema_proto.txt`
(~lines 412–507). Briefly:

### Command (request)

| # | field | type |
|---|---|---|
| 1 | version | uint32 |
| 2 | resetToBootloader | ResetToBootloader |
| 3 | firmwarePublicKey | BootloaderRsaPublicKey |
| 4 | encryptionPublicKey | BootloaderRsaPublicKey |
| 5 | aesKey | CommandAesKey |
| 6 | command | CommandData |
| 7 | ping | Ping |
| 8 | getModuleKey | ModulePublicKeyRequest |
| 9 | reset | Reset |
| 10 | keyExchange | KeyExchangeRequest |
| 15 | candumpStart | CandumpStartReq |
| 16 | candumpStop | CandumpStopReq |
| 20 | canSetupBaudrate | CanSetupBaudrateReq |
| 21 | canSetupTermination | CanSetupTerminationReq |
| 30 | canSendMessage | CanSendMessageReq |
| **50** | **getDeviceId** | GetDeviceId |
| **51** | **getFirmwareId** | GetFirmwareId |
| 100 | loggerStart | DataloggerStart |
| 101 | loggerStop | DataloggerStop |
| 102 | loggerGetData | DataloggerDataReq |
| 110 | virtualInputOverride | VirtualInputOverride |
| 111 | virtualInputSet | VirtualInputSet |
| 120–123 | pidTuner Start/Set/Get/Reset | PidTuner*Req |
| 130–137 | mapTuner (7 commands) | MapTuner*Req |
| **150** | **writeConfiguration** | WriteConfigurationReq |
| **151** | **readConfiguration** | ReadConfigurationReq |
| **152** | **eraseConfiguration** | EraseConfigurationReq |
| **155** | **writeCalibration** | WriteCalibrationReq |
| 160–162 | driverCalibration Start/Status/Erase | DriverCalibration*Req |
| **170** | **faultGetFaultCount** | FaultGetFaultCountReq |
| **171** | **faultGetFaults** | FaultGetFaultsReq |
| **172** | **faultCleanFaults** | FaultCleanFaultsReq |
| 200 | ioTunerSetInputParam | IoTunerSetInputParamReq |
| 220 | scopeData | ScopeDataReq |
| 250 | isoTpSendMessage | IsoTpSendMessageReq |
| 252–256 | IsoTp Enable/Disable/WriteData/ReadData/TriggerProcedure | IsoTp*Req |

`Ping{seqNo}` — seqNo is field 1 (varint). `GetDeviceId` / `GetFirmwareId` /
`FaultGetFaultCountReq` / `DataloggerStop` / `DataloggerDataReq` are **empty messages**.
The native `sendPing`/`sendGetIds` also set a `version` field (=1) on the Command; the unit
accepts commands with and without it (verified 06.12).

### Response (reply)

| # | field | note |
|---|---|---|
| 1 | version | uint32 — unit answers with `1` (seen on every response) |
| 2 | fatalError | FatalError |
| **3** | **result** | **enum CommandResult — result code of each command** |
| 4 | pong | Pong{seqNo} |
| 5 | publicKey | ModulePublicKeyResponse |
| 10 | keyExchange | KeyExchangeResponse |
| 15/16/17 | candumpStart/Stop/candump | |
| 20/21/30 | canSetupBaudrate/Termination/canSendMessage | |
| **50** | **deviceId** | DeviceId{mcuId, qspiFlashId, storageId} (all bytes) |
| **51** | **firmwareId** | FirmwareId{major_version, minor_version, build_version} |
| 100/101/102 | loggerStarted/Stopped/Data | **verified 06.12:** `DataloggerDataResp{seqNo=1 (varint, per-start counter from 0, omitted when 0), data=2 (packed varints, one per requested input, in order), timestamp=3 (varint, monotonic ~ms of uptime)}`; started/stopped are empty messages |
| 110/111 | virtualInputOverride/Set | |
| 120–123 | pidTuner | |
| 130–137 | mapTuner | |
| **150** | **writeConfiguration** | {result, segment, bytesWritten} |
| **151** | **readConfiguration** | {result, segment, data} |
| **152** | **eraseConfiguration** | {result, segment} |
| **155** | **writeCalibration** | {result, bytesWritten} |
| 160–162 | driverCalibration | |
| **170** | **faultGetFaultCount** | {activeFaultCount=1, inactiveFaultCount=2} |
| **171** | **faultGetFaults** | repeated FaultItem{type, mode, category, faultId, componentId, parameters[]} |
| **172** | **faultCleanFaults** | |
| 200 | ioTunerSetInputParam | |
| 220 | scopeData | |
| 250/251 | isoTpSendMessage / isoTpResp | |

`enum CommandResult` and `enum Result` — in `data/schema_proto.txt` (~lines 3–26).
They must be carried into the client as-is: they tell whether a command was accepted.

## 4. Useful messages for the FREQ2 task

- `ReadConfigurationReq{segment}` / `ReadConfigurationResp{result, segment, data}` — read a
  raw config segment (what Segment Reader shows; the dead unit has 803 bytes).
- `WriteConfigurationReq{segment, data}` — write a segment. **Only with backup and
  confirmation.** The segment blob format read off the wire (§6.3):
  `[u32 body_len][protobuf body][vendor CRC32 of everything before the trailer]`.
- `WriteCalibrationReq{data}` — the calibration layer of the frequency inputs
  (`FreqCalibrationData`: `offsetDac`, `offset5V`, `pullupVoltageDac`, `pullup5V`,
  `pullupPulldownSwitch`, `diagnosticsAdc`, `pullUps[]`, `pullDowns[]`).
  These are DAC offsets and pull-up keys **specifically for the frequency inputs** — the
  hardware level of FREQ.
- `FaultGetFaultCountReq/Resp`, `FaultGetFaultsReq/Resp` — fault codes (what the GUI shows;
  decoded against `data/faults.txt`.
- `DataloggerStart{frequency, inputs[], mode}/DataloggerStop/DataloggerDataReq` — the logger
  stream, **plane verified on the wire 06.12** (§6.2): start accepts `inputs` packed or unpacked
  (the GUI sends packed, `frequency` unset, mode=active); `loggerGetData` is pull-based (no
  spontaneous stream while started); `data` carries exactly one varint per requested input, in
  order (verified with 1/2/4/64-input cases — no header varint). Without KL30 the values are
  garbage (input 0 floats 1360…4008, others read 1) — normal per Rule #5.
- `GetDeviceId` / `GetFirmwareId` — identity and version.

## 5. What remains unknown / open

1. ~~Frame shape on the wire~~ — **closed 06.12** (COBS frame above, verified both directions).
2. ~~Exact CRC variant~~ — **closed 06.12**: crc32c Castagnoli for the link frame; the
   MPEG-2-style CRC belongs to vendor config files only.
3. **`GetDeviceId` (field 50) gets no answer from the dead unit** — silent as the first
   command and after other commands, while `GetFirmwareId` (51) and `FaultGetFaultCount`
   (170) answer immediately. HYPOTHESIS: `DeviceId{mcuId, qspiFlashId, storageId}` — the
   firmware blocks or fails while reading the QSPI flash / storage IDs (the unit's power
   section is dead). Verify: the same command on the in-car unit, or watch the
   native app on the bench — does its device-ID field stay empty?
4. ~~`FirmwareId` value encoding~~ — **closed 17.12** (live on the in-car unit):
   major/minor are 8.8-style pairs packed in one u16 — field 1 = `major<<8|minor`
   (512 = 0x0200 → 2.0), field 2 = `patch<<8|build` (256 = 0x0100 → 1.0), field 3
   (build) absent. The decoder now emits the vendor strings next to the raw
   values: `version` = major.minor.patch → "2.0.1" (what the studio shows),
   `version_loader` = patch and build with no separator → "2.0.10" (what the
   vendor loader prints).
5. **Handshake order** — ping alone is enough for a pong; whether `aesKey`/`keyExchange`
   gates config-plane commands is still open (for configs, judging by the GUI, it is not).
6. **`segment` values** for `ReadConfigurationReq` — **partially closed 06.12 late night**
   (§6.3): the sweep ran after the power cycle. Segments 0…7 answer (0 = the real 803 B
   Configuration, CRC-verified; 1…5, 7 = 8×`0xFF` erased flash; 6 = 8×`0x00`); segments
   8…12 get **no answer**; segment 13 **hangs the unit** (write timeout, reproduced after a
   power cycle). Bundle enum `n5` (`main.dart.js` ~19535) names 0…5. Segments 14…27 (the
   studio Segment reader lists 28) are unmapped — deliberate stop on the dead unit (hang
   risk, no MCP value); map them later on the in-car unit.
7. ~~Datalogger plane unverified~~ — **closed 06.12** (§6.2): start/data/stop all answer; data
   shape = one packed varint per requested input. Remaining minors: `timestamp` units are a
   hypothesis (monotonic, ~ms of uptime); the `frequency` field of `DataloggerStart` is never
   set by the GUI and its meaning is unverified; value scale/meaning needs KL30 + a live signal
   (Rule #3 — multimeter/scope before any volts claim).
8. **`ScopeData` (field 220) gets no answer from the dead unit** — probed 07.12 through MCP
   `raw_exchange`: channels 0…7 (10 s window on ch0, 2.5 s on the rest) plus exotic
   63/255/1000/65535 — zero frames, 0 anomalous, ping controls healthy before/after (§6.4).
   The request shape is NOT the problem: Ghidra decompile of the vendor app
   (the vendor's datalogger binary, `CommandsSender::sendScopeDataRequest(int)`) shows exactly
   `Command{version=1, oneof 220: ScopeDataReq{channel}}` — the same bytes the server sends.
   The native app has no scope-response handler symbol either, and its only reference to the
   sender is a data pointer — the standard GUI likely never calls it. Working conclusion: this
   firmware build does not implement the scope plane (silent family as getDeviceId, item 3).
   Re-probe on the in-car unit before writing the plane off for good.
 9. **`VirtualInputOverride` (field 110) gets no answer** — probed 07.12 (§6.5): both
    `{id=1, enable=true}` and `{id=1, enable=false}` silent, 0 anomalous frames, ping controls
    healthy; the sibling `VirtualInputSet` (111) answers to the same id. The segment-0 config
    parse shows no `virtual` key — the unit has no virtual inputs defined. HYPOTHESES:
    (a) the override handler is not implemented in this fw build (silent family as scope);
    (b) override requires a predefined virtual input; (c) it requires an active tuner session.
    Undecidable locally; re-probe in-car (the in-car config likely defines real VIs).
10. **`type17` encoding unknown** — the placeholder type (definition lost in the decompile)
    blocks meaningful values for `VirtualInputSet` (111), `IoTunerSetInputParam` (200),
    `FaultItem.parameters` and the logger `dataInput`/`dataOutput` fields. All wire probes so
    far omitted those fields (proto3 default). Resolve from the Studio bundle's registered
    serializers or a capture of a real value before using them.
11. **`Ok` status does not prove a write** — `IoTunerSetInputParam` (200) returns `Ok` for
    inputs 1…16 even with a garbage `paramId=0xFFFFFFFF` (§6.5): paramId validation is
    input-type dependent, and `Ok` may mean "accepted into a permissive store", not "applied".
    There is no ioTuner read plane (200 is set-only), so no readback check exists on this fw.
12. ~~Unit-side config-write semantics: replace vs append/merge~~ — **tested 07.12 late
    night (§6.7): no duplication — but writes are broken on the bench unit.** Re-upload of
    slot 0's own 803 B blob without a reset → `verifyError` (result=3, bytesWritten=803),
    slot corrupted with random byte damage (offset 120, then 792; CRC fail). Restore from
    backup: same verifyError, different corruption. Write to **erased slot 1** (via
    `raw_exchange` — the `write_config` guard refuses <16 B backups): same verifyError +
    corruption → **write path globally broken**; explicit erase (152) succeeds (result=0, slot → 0xFF) but the write still fails on the freshly erased slot → the program step specifically is broken, erase-independently; blob head
    lands at the correct offset → hardware-level, not an address bug. No append/merge observed — the "reset
    before upload, else duplication" claim is **not confirmed**. Open sub-questions:
    (a) does the write path work **with KL30 connected** (power-droop hypothesis, Rule #5)?
    (b) does it work on the in-car unit (vendor uploads clearly succeeded
    there)? (c) is this unit's QSPI flash simply degraded? Until resolved: the bench
    unit's config plane is **read-only**; slot 0 is corrupted (original preserved in
    `captures\config_backups\`).

None of these blocks the MCP client skeleton: the transport, framing, CRC, handshake, the
identity/fault plane and the datalogger plane are confirmed.

## 6. Wire log 06.12.2026 (COM6, the bench unit, fw 2.0.10, USB only, no KL30)

### 6.1 Identity / faults plane (capture `cobs_probe_20261206_222332.bin`)

| TX (Command) | payload (hex) | RX (Response) | interpretation |
|---|---|---|---|
| ping seq=1 | `3a 02 08 01` | `08 01 22 02 08 01` | version=1, pong{seqNo=1} |
| ping seq=2 (+version=1) | `08 01 3a 02 08 02` | `08 01 22 02 08 02` | version=1, pong{seqNo=2} |
| ping seq=10 | `3a 02 08 0a` | `08 01 22 02 08 0a` | version=1, pong{seqNo=10} |
| getDeviceId | `92 03 00` | — (silent, twice) | see §5.3 |
| getFirmwareId | `9a 03 00` | `08 01 9a 03 06 08 80 04 10 80 02` | firmwareId{512, 256} |
| faultGetFaultCount | `d2 0a 00` | `08 01 d2 0a 02 08 07` | **activeFaultCount=7** — matches the 7 active errors the web studio showed on 06.12 (KNOWLEDGE_BASE §5): two independent clients agree |

Captures: `captures\cobs_probe_20261206_222212.bin` (40 B, pings),
`captures\cobs_probe_20261206_222332.bin` (91 B, full set). Every RX frame passed the
native/studio validation rules (byte0=2, both CRCs, size==len+12).

### 6.2 Datalogger plane, same evening (capture `cobs_logger_20261206_224408.bin`, 280 B)

Payload shapes from the decompile of `CommandsSender::sendLoggerStart` (@0x42d460:
version=1, req=100, vector → `inputs` field 2, bool → `mode` field 3, `frequency` field 1
left unset), `sendLoggerDataRequest` (@0x42d6e0, req=102, empty) and `sendLoggerStop`
(@0x42d7c0, req=101, empty); the GUI handler `on_startLogging_clicked` (@0x418ba0) builds
`inputs = [0..N)` and mode=active.

| TX (Command) | payload (hex) | RX (Response) | interpretation |
|---|---|---|---|
| ping seq=20 | `3a 02 08 14` | `08 01 22 02 08 14` | sanity: pong{20} |
| loggerStart inputs=[0,1,2,3] packed | `08 01 a2 06 06 12 04 00 01 02 03` | `08 01 a2 06 00` | **loggerStarted{}** — accepted |
| loggerStart same, unpacked | `08 01 a2 06 08 10 00 10 01 10 02 10 03` | `08 01 a2 06 00` | unpacked encoding also accepted |
| loggerStart inputs=[0..63] packed | (71 B payload) | `08 01 a2 06 00` | accepted |
| loggerGetData #1 | `08 01 b2 06 00` | `08 01 b2 06 48 12 41 <64 varints> 18 ad d9 b5 04` | loggerData{data: [4008, 1×63], timestamp: 9268397}, seqNo absent (=0) |
| loggerGetData #2 | `08 01 b2 06 00` | `08 01 b2 06 4a 08 01 12 41 <64 varints> 18 f7 f0 b5 04` | loggerData{seqNo: 1, data: [1360, 1×63], timestamp: 9271415} |
| loggerStop | `08 01 aa 06 00` | `08 01 aa 06 00` | **loggerStopped{}** |
| final passive listen 3 s | — | silent | no spontaneous stream — pull-based plane |

Disambiguation probe (no header vs per-input values; evidence
`evidence\logger_data_shape_20261206.txt`): inputs=[7] → 1 varint `[1]`; inputs=[0] → 1
varint `[4002]`; inputs=[3,9] → `[1, 1]`. **One value per requested input, in order.**
seqNo resets on each loggerStart. Without KL30 the values are garbage (Rule #5) — the plane
mechanics, not the values, are what this session confirms.

### 6.3 ReadConfiguration plane, after the power cycle (capture dir `cfgseg_20261206_231142`, sweep log `cfgseg_sweep_20261206_231142.log`)

Sweep `tools\cfgseg_scan.py` (read-only: `ReadConfigurationReq` only, never Write/Erase),
sanity ping first, `write_timeout=2` on the port, per-segment blob saved.

| Segment | Answer | Meaning |
|---|---|---|
| 0 Configuration | **803 B**, sha256 `6b231b72…`, trailer CRC verified | the real configuration (KNOWLEDGE_BASE §3: same size the studio Segment reader showed; same `6b231b72` prefix as the configBackup read-back history) |
| 1…5, 7 | 8 B `FF FF FF FF FF FF FF FF` | erased/empty flash pages (names per bundle enum `n5`) |
| 6 | 8 B `00 ×8` | zeroed page (unnamed) |
| 8…12 | **no answer** | firmware stays silent for these numbers |
| 13 | **write timeout — unit hung** | reproduced after the power cycle; the unit went deaf again (BENCH_DEAD_UNIT §15.2/§15.3) |
| 14…27 | not scanned | deliberate stop on the dead unit |

Response semantics (proto3 default omission, consistent across all answers): segment 0 →
`result` (0=ok) and `segment` (0) both absent; segments 1…7 → `segment=N` echoed, `result`
absent (=ok). An answer is present iff field 151 carries `data`.

Segment-0 blob framing: `[u32 LE body_len = 795][protobuf body 795 B][trailer u32 LE]`,
trailer = **vendor CRC32** (poly `0x04C11DB7`, init 0, no final XOR — `data\crc32_table.py`)
over everything before it (`data[:-4]` → `0x16E48839` = trailer, MATCH). Distinct from the
link crc32c — two CRCs in one product (§2, §5.2).

Body = nested protobuf, three top-level groups (full dump:
`evidence\seg00_config_parse.txt`, decoder `tools\parse_seg.py`):

- **field 3** — input-parameter records, id 1…19 (`f1`=id, `f2`=paramId 200…236, `f3`=type,
  `f4`=group index, `f5`=alias string, `f6`=param config). id 1…12: short, config
  `{f8: 2048}`. The four type-3 records carry the interesting config:
  - id 13: cfg `{f1: 16, f2: [2200], f3: 512, f5/f8/f10/f20/f21/f23: 1024}`
  - id 14: **alias `Freq_In2`**, cfg `{f1: 60, f2: [2200], f3: 1044, …1024}`
  - id 15: cfg `{f1: 60, f2: [1000, 2200], f3: 839, …}`
  - id 16: cfg `{f1: 60, f2: [2200], f3: 512, …}`
  - id 17…19: type 9, no config.
- **field 4** — second record set, id 1…9 (paramId 238…254); id 1, 2, 9 carry a 67…70 B
  config whose `fixed64` fields decode as **doubles in volts: 0.999, 2.0, 3.3, 4.0, 5.3**
  (voltage-like table; 5.3 rhymes with the 5.31…7.19 V scope band on A4 — hypothesis).
- **field 5** — 3 records `{f1: id, f3: 1, f7: nested byte tables}` with step patterns
  (`00 02 04 06…`, `01 02 04 06 08 0a 0c`) — unknown tables, not decoded further.

Field-name hypotheses (values are FACT, semantics are HYPOTHESIS — no schema message for the
config body exists in `data\schema_proto.txt`):

- cfg `f2` = packed varints = **pull-up resistor values**: `[2200]` / `[1000, 2200]` match the
  project's known pull-up values (`enablePullups=[2200]`, the `[330]` test of 04.12).
- cfg `f3` = **threshold**: id 14 = **1044** — the very value the 15.10 vendor session left
  behind in `configBackup` (KNOWLEDGE_BASE §2/§3); id 15 = **839** — the ≤839→0 boundary of
  the 95-log analysis (KNOWLEDGE_BASE §2). Two independent coincidences; still a hypothesis
  until a write experiment or the schema confirms.
- cfg `f5/f8/f10/f20/f21/f23` = 1024 — consistent with the 1024 = 5.00 V full scale (Rule #3).

**Consequence for FREQ2 (the main thing — KNOWLEDGE_BASE §2):** the alias `Freq_In2` **is
present in the unit's live configuration** — the earlier "absent from all 111 logs" argument
was about log columns, not the config. And the unit still carries threshold 1044 with
pull-up 2200 on that input — the garbage vendor state survived into the segment the MCP
client will read.

### 6.4 Scope plane probe, 07.12 (MCP `raw_exchange`, journal `captures\journal_scopeprobe_20261207_013155.log`)

`ScopeDataReq{channel}` over field 220 — read-only, no confirm. Result: **silent on every
variant tried**; the unit is healthy throughout (ping controls answer).

| TX | RX | note |
|---|---|---|
| ping (control) | pong seq=1 | link alive before the probe |
| scopeData ch0, 10 s window | — | no answer, 0 anomalous frames |
| scopeData ch1…7, 2.5 s each | — | all silent |
| scopeData ch63/255/1000/65535 | — | all silent (channel-value hypothesis excluded) |
| ping (control, end) | pong seq=2 | unit unharmed |

Request shape verified against the vendor app decompile
(`evidence\ghidra_pseudocode\CommandsSender__sendScopeDataRequest@0x42f4b0.c`):
`Command.version=1`, oneof case `0xdc` = 220, `ScopeDataReq.channel = param` — byte-identical
to `raw_exchange(220, pb_varint_field(1, ch))`. In the vendor's datalogger binary there is no
DataLoggerApp scope-response handler symbol, and the only xref to the sender is a data pointer
(0x489d74) — the standard GUI itself likely never requests scope data.

Conclusion: the firmware does not implement the plane (silent family as getDeviceId, §5 item 3).
Field 220 stays in `READ_ONLY_FIELDS` — if a future unit answers, `raw_exchange` works with no
code change; no curated tool is warranted until a wire answer exists.

### 6.5 Runtime-handles plane probe, 07.12 (MCP `raw_exchange`, journal `captures\journal_20261207_014158.log`)

Write-plane commands 172/110/111/200 on the dead bench unit, each `confirm=true`
(user-authorized), ping controls seq 3→4 around the run — unit healthy throughout.

**`faultClean` (172) — works, and it really cleared the fault table.** Request
`08 01 e2 0a 00` (empty `FaultCleanFaultsReq`) → response `08 01 e2 0a 00` (empty
`FaultCleanFaultsResp`). Before: 7 active faults (ids 1016, 1017, 36, 131, 55, 56, 1011 —
see shakedown record in PLAN_AND_SECURITY.md); immediately after and again minutes later
(including during 37 further transactions): active=0, inactive=0. **Correction (07.12
later that night):** the same 7 faults RETURNED after the unit rebooted (spontaneously,
port death 02:11:18, and again after an explicit Reset — §6.6). They are **re-derived from
the config at boot**, not latched in NVM: faultClean clears the runtime fault table only; the
underlying config problems (missing digital-output calibration, non-monotonic map axes,
…) re-raise the identical set on every boot. A clean fault state lasts until the next
reboot; it is not a repair.

**`virtualInputSet` (111) — works.** `VirtualInputSet{virtualInputId=1}` (`08 01`) →
`08 01 fa 06 02 08 01` = field 111 LEN 2, `VirtualInputSetResp{virtualInputId=1}` — exact
echo. The `virtualInputValue` (type17) field was omitted — encoding unknown (§5 item 10).

**`virtualInputOverride` (110) — silent.** `{id=1, enable=true}` (`08 01 10 01`) and the
restore `{id=1, enable=false}` (`08 01`): no answer either time, 0 anomalous frames, ping
healthy. No `virtual` key in the segment-0 config parse — no VIs defined on this unit.
Hypotheses and re-probe plan: §5 item 9.

**`ioTunerSetInputParam` (200) — works, with structured validation; bonus: an input
enumeration oracle.** First probe `{inputId=255, paramId=0}` →
`08 01 c2 0c 05 08 ff 01 18 03` = echo + field 3 `status=3 InputIdOutOfRange` — the schema's
`InputSetStatus` enum verbatim. Then a sweep of inputId 0…31 with `paramId=0xFFFFFFFF` (a
value that can never be a known parameter, so the status classifies the input instead of
writing a real one):

| inputId | status | meaning |
|---|---|---|
| 0 | 4 InputNotFound | id in range, input not found |
| 1…16 | 0 Ok (field 3 omitted, proto3 default) | accepted — even with the garbage paramId |
| 17…19 | 1 ParamNotKnown | input exists, parameter unknown |
| 20…31 | 3 InputIdOutOfRange | the valid range ends at 19 |

Findings: (a) the valid input range on fw 512.256.0 is 0…19; (b) since there is no ioTuner
read plane (200 is set-only in the schema), this status sweep is a read-only oracle for which
inputs exist — reusable for the tuner/calibration wave; (c) caveat (§5 item 11): for inputs
1…16 the firmware returns `Ok` without validating `paramId`, so `Ok` is not proof that a
parameter exists or was applied — do not treat it as a write confirmation there.

### 6.6 Reset (field 9) probe + spontaneous reboot, 07.12 (journals `captures\journal_20261207_021457.log`, `captures\journal_20261207_021741.log`)

**Explicit Reset — the unit reboots; no answer is expected.** Request via
`raw_exchange(9, "")` = `Command{reset: Reset{}}` (index=0 is the proto3 default, empty
payload) → TX `02 02 02 04 0c 0d 8f 24 5e db 4d 5c f7 08 01 4a 01 00` (02:15:45.988).
The Response oneof has **no reset entry** — the unit simply reboots: link-closed event
29 ms later (02:15:46.017), then `ClearCommError` PermissionError(13) (port gone).
USB re-enumeration (`USB\VID_04D8&PID_E4C1`): device present again at
02:16:34.103 → **~48 s from TX to port back**. Silence + reboot is the normal behaviour
of this plane, not a failure. A curated `reset` tool is deferred until these vectors are
TDD'd (this section is the capture).

**Post-reboot state** (fresh server, journal_021741): ping OK in 56 ms (02:17:41.201→.257);
fault count **7 — the same set as before the reset** (1016, 1017, 36, 131, 55, 56, 1011).
Confirms the §6.5 correction: faults are re-derived from the config at boot; faultClean
does not persist across a reboot.

**Config survives the reset byte-identical.** Slot 0 read at 00:01:48 and 01:17:54
(pre-reset) and 02:22:57 and 02:24:09 (post-reset): the full 812 B RX frames match exactly
(payload-hex sha256 `8a006bc6…`; segment payload 803 B, sha256 `6b231b72…`). Reset does
not touch QSPI flash; the segment matrix is unchanged.

**Spontaneous reboot — the first self-recovering deaf episode.** Last healthy transaction
02:06:12 (ioTuner sweep, journal_020604); at 02:11:18 ping/faults/reset all fail with
`WriteFile`/`ClearCommError` PermissionError(13) — the device node vanished (no PnP
events in the System log for the window). By 02:14:57 a fresh handle works and faults are
7 (re-derived) → the unit rebooted by itself somewhere in 02:06:12–02:15:11, with no
power cycle. HYPOTHESIS: the 32-step ioTuner sweep crashed the unit (watchdog reboot);
alternatively a power/USB glitch. The two earlier deaf episodes needed a physical power
cycle; this one self-recovered. Operational note: PermissionError(13) "The device does not
recognize the command" = device gone — wait for re-enumeration (~1 min), reopen the
handle; do not retry in a loop.

**"Reset before upload, else duplication" — verdict on the user's claim (07.12).**
Configurator decompile (the vendor's configurator binary, class `Configuration`):
Upload = save local `<serial>-<ts>.conf` backup + `sendConfigWriteReq(segment 0)` —
**no reset inside the upload path**; the Reset menu item = `sendReset` + close COM port +
"unplug" sound. Load/Download **replace** the local input list
(`deserializeConfiguration` clears `ControllerFactory`/`IOEditor` first) — no
GUI-side accumulation path exists. Slot 0 holds 19 unique inputs (1…19, matching the
ioTuner range) after years of vendor uploads — evidence against append, but not proof:
the unit-side write semantics (replace vs merge) were never observed. Decisive test
(pending user OK): write slot 0's own 803 B blob back to slot 0 without a reset
(`write_config`, auto-backup), read back and compare — identical → replace, no
duplication; grown → duplication confirmed. §5 item 12.

### 6.7 Config-write probe (field 150): verifyError + flash corruption, 07.12 (journal `captures\journal_20261207_021741.log`)

Context: verifying the user's claim "reset before upload, else duplication" (GUI verdict in
§6.6: no accumulation on the PC side). Decisive test — write slot 0's own content back to
slot 0 **without a reset** (user-authorized; `write_config` with Rule #2 auto-backup).

**Attempt 1 (02:35:40).** Pre-read: slot 0 = 803 B, sha `6b231b72…`, vendor CRC ok. Write
TX (COBS, len=829) carries `WriteConfigurationReq` (field 150): segment 0 + 803 B data.
Response `08 01 b2 09 05 08 03 18 a3 06` = `WriteConfigurationResp{result=3 verifyError,
bytesWritten=803}` (segment omitted = 0). **Not `flashWriteError` (1) nor `flashEraseError`
(2)** — the unit's flash driver claims all 803 bytes were written, but its own verify-read
mismatched.

**Slot 0 after the write:** still 803 B (body 795) but corrupted — first byte diff vs the
original at **offset 120** (mid-record), vendor CRC fails, sha `f27731ca…`. Damage =
dropped and duplicated bytes (e.g. `88 e4 16 ff 00 02 00` inserted before the trailing
CRC), not a clean transformation.

**Attempt 2 — restore from backup (02:38:53).** Re-writing the verified backup
(`captures\config_backups\seg00_20261207_023540_106647.bin`, 803 B, sha `6b231b72…`):
**same verifyError**, slot corrupted **differently** — first diff at offset **792**, sha
`0952cb4f…`. Corruption position is random per attempt; tail signatures are similar but
the last 64 B differ.

**Attempt 3 — diagnostic on erased slot 1 (02:49:26).** `write_config` refuses slots whose
backup would be <16 B (the 8×`0xFF` erased signature), so the write went through
`raw_exchange(150, 08 01 12 a3 06 <blob>, confirm=true)` — user-authorized diagnostic.
Slot 1 before: 8 B `ff…`. The wire request is confirmed on the journal (field 150, LEN 808,
segment 1, data 803 B). Result: **same verifyError** (`08 01 b2 09 07 08 03 10 01 18 a3 06`
= result=3, segment=1, bytesWritten=803); slot 1 reads back 803 B **corrupted** (sha
`ce68e7c8…`, CRC fail). **The write path is broken globally** — not specific to the
occupied slot 0, not erase-dependent. The blob head lands at the correct offset (first
~120 B clean) → address right, content wrong → hardware-level write failure, not an
offset bug. The tail corruption signature (`88 e4 16 ff 00 02 00` before the repeated
trailing CRC) is identical across all three corrupted slots; mid-blob damage differs per
attempt.

**Attempt 4 — erase before write, the user's hypothesis (02:58:41).** The user recalled
the vendor always pressing Erase before Upload, and asked to test the algorithm
Erase → Write. `EraseConfigurationReq` (field 152, payload `08 01` = segment 1) →
response `08 01 c2 09 02 10 01` = `EraseConfigurationResp{segment=1, result=0 ok}` —
**erase works**; slot 1 reads back 8 B `0xFF` (clean erased). Then the same 803 B blob via
`WriteConfigurationReq` to the freshly erased slot → **still `verifyError`** (result=3,
bytesWritten=803), slot corrupted again (sha `891d7229…`). So the write fails even on a
fully erased slot: **the failure is in the program/write step specifically, not a missing
erase.** (Script `captures\erase_write_probe.py`, journal
`journal_eraseprobe_20261207_025841.log`; slot 0 untouched — the script stops when the
slot 1 test fails.)

**Verdict (REVISED 07.12 night — see the correction below).** (a) **No
duplication/append** — the unit does not merge writes; on this unit the
answer to "reset before upload, else duplication" is **no**. (b) Config
writes on this unit are **intermittent, not globally broken** — the
original "broken globally" verdict is superseded by the 03:25 matrix
evidence below.

**Original verdict (superseded).** ~~Config writes are broken on this unit —
globally and erase-independently: 4/4 verifyError with random flash
corruption (slot 0 ×2; slot 1 ×2, including once on a fully erased slot
right after a successful explicit erase) → the program/write step is
hardware-broken; erase works.~~

**Correction — the 03:25 matrix (journal `captures\journal_20261207_032533.log`,
full matrix read twice, byte-stable per slot).** After the four probe
attempts above, a native-tool write session (attribution: user action
outside our journals — the exact tool is unverified) left the matrix in
this state:

| slot | length | sha256 (16) | state |
|---|---|---|---|
| 0 | 788 | `faf74ae023a94fc1` | **clean, CRC ok** (double-read identical) |
| 1 | 788 | `faf74ae023a94fc1` | **clean, CRC ok** (byte-identical to slot 0) |
| 2 | 788 | `33fba50859ae91cb` | crc_bad — same head, minor damage |
| 3 | 803 | `bda9878ee6c7844e` | crc_bad — a damaged copy of the ORIGINAL 803 B config (head `1b 03`, like the pre-probe slot 0) |
| 4/5/7 | 8 | `12a3ae445661ce5d` | erased (`ff…`) |
| 6 | 788 | `b49516d34f30d157` | crc_bad — minor damage, different from slot 2 |

So the SAME 788 B payload landed **byte-clean in slots 0 and 1** and
slightly damaged in slots 2 and 6 — the write path works sometimes. The
read path is stable (two full matrix reads, byte-identical per slot), so
the damage is baked in at write time, not read-time noise. Pattern across
all observations: **803 B payload → 5/5 verifyError + corruption**
(attempts 1–4 above + the slot-3 copy); **788 B payload → clean at least
2×, damaged 2×**. Candidates: (i) KL30 power droop during program pulses —
the decisive test remains a 12 V supply with current limiting (Rule #5),
a morning physical action; (ii) QSPI cell degradation (consistent with §5
item 3); (iii) payload-size dependence — weak, confounded with (i)/(ii)
and with the number of attempts. **"The GUI showed no error" is not
evidence of a clean write** — readback + CRC is authoritative. Erase works
(Attempt 4). The original 803 B config remains preserved
(`captures\config_backups\seg00_20261207_023540_106647.bin`, sha `6b231b72…`).

**State and risk (updated 07.12 night).** Unit runtime unaffected; the new
788 B config in slot 0 raises **32 active faults** at boot (vs 7 with the
old 803 B config — §6.8), faultClean clears them until the next boot.
Slots 2/3/6 hold damaged copies; slots 4/5/7 erased — no unique data lost
(the original 803 B is in the backup + §6.3 capture). The active config
(slot 0) is clean and CRC-valid. **No further write attempts until the KL30
test** (§5 item 12).

**GUI cross-reference — the native program decompiled (REA, 07.12).** The vendor
configurator (PE x86_64, sha
`4628012e…`) was decompiled function-by-function to settle "does the native program do
something our probe does not?". It does not:

- `Configuration::on_actionEraseConfiguration_triggered` → `CommandsSender::
  sendConfigEraseReq(port, 0)` — the Erase menu item builds `Command{version=1,
  oneof=0x98(=152)}` + `EraseConfigurationReq{segment=0}`. **Segment 0 is hardcoded.**
- `Configuration::on_actionUploadConfiguration_triggered` → `serializeConfiguration()` →
  write local `<serial>-<ts>.conf` backup → `CommandsSender::sendConfigWriteReq(port, 0,
  data)` — Upload builds `Command{version=1, oneof=0x96(=150)}` +
  `WriteConfigurationReq{segment=0, data}`. **Segment 0 is hardcoded; no erase, no reset,
  no reboot inside the Upload path** (consistent with §6.6).
- `Configuration::writeConfiguration(uint result, uint bytesWritten)` is only the response
  callback ("Write configuration result = %1, %2" + sound + 3 s status timer) — not a sender.

So the GUI's Erase→Upload sequence is **byte-identical** to the wire requests the MCP probe
already sent (field 152 then field 150, segment, version=1, same `ComPort::commandSend`
transport). Running the native program against this unit would issue the same two messages
and hit the same hardware `verifyError` — there is no vendor-side step our probe misses. The
"Erase before Upload" habit is real (two separate menu actions, both targeting
segment 0), but it cannot fix the broken program step: the failure is in the unit's flash
write, not in the request sequence. Whether the GUI shows a verifyError dialog on this unit
was not observed (the unit is bench-dead; the GUI path was verified statically instead).

### 6.8 Night sweep 07.12 (MCP live verification, parts 1–3)

Journals `captures\journal_nightsweep_20261207_035554.log` (part 1),
structured reports `captures\night_sweep_report_20261207_035554.json`,
`night_sweep_report_part2*.json`, `night_sweep_report_part3*.json`.
MCP `gcu_mcp` drove every call through `GcuTools` against the bench unit,
fw 512.256.0 (reported by `info`), USB-only supply.

**Part 1 — all-green planes.** Port lifecycle (connect → ping → refuse-when-
disconnected before that) verified; `info` (fw 512.256.0); `faults` = **32
active** under the new 788 B slot-0 config (was 7 with the old 803 B — faults
are re-derived from the active config at boot, §6.7); segment matrix 0…7;
`read_config(0)` 788 B CRC ok; `decode_config` (247 lines); logger cycle
(seq 0/1, 4 B records, ts 2293020/2294073 — no KL30, counts meaningless,
Rule #5); faultClean → 0; virtualInput echo; ioTuner 255 → `InputIdOutOfRange`
(3) canary; candump start/stop live vectors `08017a00` / `0801820100`
(0 frames — quiet bus); calibrationStatus(161) → Idle(1). Silent (no answer):
getModuleKey(8), commandData(6), scope(220) — consistent with earlier probes.

**Part 1 — pidTunerStart (120) CRASHED the unit.** Wire vector answered
`08 01 c2 07 00` (field 120, inner `PidTunerStartResp{pid_count=0}`); the unit
vanished from the USB bus 35 ms later (COM6 → COM7 re-enumeration). This is
the second confirmed crash command on fw 512.256.0 after the segment-13
sweep hang (§6.3). **Do not send 120 again; the mapTuner family (130–137)
is unverified and may behave the same.**

**Part 2 — post-crash zombie state.** After re-enumeration: ping/info OK,
**getDeviceId answered for the first time ever on this unit** (mcu_id
`00 32 31 53 4c 4e 33 4a 31 37 30 34 34 30 31 33`, qspi_flash_id
`29 03 0c 14 17 11 02 01 03 22 a0 16`, storage_id `20 74 b0 00`) — the
long-standing silence (§5 item 3) broke only AFTER the crash, which feeds
the flash-subsystem hypothesis in §6.7 rather than refuting it.
getFirmwareId and the whole flash plane silent/timing out (faults,
read_config timeouts; segments no_response). mapTuner family: timeouts
(zombie state — inconclusive, not tested further per the hung-unit rule).
`reset` → LinkGone (port vanished mid-read) → re-enumerated COM7 → COM6 but
the unit did not come back within 120 s.

**Part 3 — hung unit.** Run twice (04:04, 04:08): COM6 enumerated but
`sync write failed: Write timeout - unit may be hung`. No other process
held the port (contention ruled out). Per the hung-unit rule: no retry
loop; physical USB power cycle required — **morning item for the user**.

**COM instability.** The port number is NOT stable across reboots/crashes
(observed COM6 → COM7 → COM6). Re-discover by VID `0x04D8`, PID
`0xE4C0..E4C3`; `port_connect(port=<new>)` follows it without a server
restart (07.12 review fix M8).

**Blocked pending power cycle:** write probe slot 2 ×3 (the KL30-vs-QSPI
discriminator), erase probe on an erased slot, mapTuner family, config
survival across crash+reset, unit health re-check.

### 6.9 In-car unit — the 16.12 session (COM9, fw 2.0.10)

**The write path works on the in-car unit** (§5 item 12b — answered).
`tools\cfgwrite.py` (standalone pyserial; bypasses the MCP identity wall,
`unit_serial: null`) raw-wrote two stored blobs — `WriteConfiguration` (150)
+ readback sha256 compare:

| segment | blob | result |
|---|---|---|
| 0 | 8293 B `ae001abc…` (the 12.04 backup) | `MATCH`, vendor CRC ok |
| 6 | 803 B `6b231b72…` (the 12.05 backup) | `MATCH`, vendor CRC ok |

The 12.16 corruption before the restore: `Transmission-Config.exe` has no
`SystemInput` type; its read→upload round-trip re-encoded the three
SystemInputs as `CanobjectInput` (8293 B → 8249 B). The unit read back
exactly 8249 B — `ReadConfiguration` returns the written blob length, stale
data beyond it does not leak (every config blob is `[u32 LE body
length][body][u32 LE vendor CRC32]`: seg 0 = 8285 + 8 = 8293 B, header
`5d 20 00 00`; the vendor CRC is poly 0x04C11DB7, init 0, no final XOR —
`gcu_mcp\wire.py`).

**Erase is not a prerequisite**: the device erases the whole configuration
segment as part of a write (docs mirror `software__app__connect-your-device.txt`:
"The device erases the whole configuration segment, then the application
sends the whole segment back"), and the GUI Erase menu is hardcoded to
segment 0 (§6.7). The dead unit's erase-independence verdict (§6.7 attempt 4)
stands; on the live unit no erase was needed at all.

**Reset-to-apply**: `WriteConfiguration` updates flash only; the running RAM
config stays stale until reboot. Verified: fw 24/25/26 (the three
SystemInputs, `dataloggerChannel` 24/25/26) read 0 before the reset, alive
after (~26000 / ~10240 / 2048). Reset (field 9) on the car unit: `LinkGone`
immediately, USB re-enumerated on the **same COM9** after ~60 s, config
survived byte-identical (re-verified twice). Reset is not identity-guarded
on the MCP server (confirm + connected only).

**Logger fw-id mapping (closed)**: fw 0…9 = the 10 internal channels;
fw 10…26 = config channels; the SystemInputs are fw 24/25/26. For the
0…26 range the fw id equals the config `dataloggerChannel`, so the log
column rules "fw id + 2" and "`dataloggerChannel` + 2" (§6.2 / KB §2 FACT 1)
are one rule.

**Segment matrix after the restore** (cfgseg_scan COM9, 16.12 19:48; kit copy
in the private research tree, `artifacts/golden_config/sweep_20261216/`): seg 0 = 8293
`ae001abc` ok; seg 1 = 16384 `7251e541` (data head ~492 B + 0xFF fill, crc
unverified); seg 2 = 8 B `ff…` erased; seg 3 = seg 4 = 4318 `e0e72436`;
seg 5 = 717 `b694f638`; seg 6 = 803 `6b231b72` ok; seg 7 = 2180 `c4dfdbbe`.

**×2 scaling observation**: the internal sense channels read ~2× the 12.04
good-log values for the same physical quantities (5V 5121 → 10242,
Ignition 1024 → 2048); CAN channels did not rescale (Oil/Fuel went from the
−273 "no data" sentinel to 545 — a state change, not a scale change).
Survived the seg-6 restore and two resets; the SystemInput subfields carry
no scaling/gain field (id/dataloggerChannel/pin/alias only). Operator checked
the unit on the 12 V supply 16.12: physically consistent, closed at
observation level (KB §10.5).

## 7. Evidence index

- `evidence\rea_datalogger_framing.bundle` — REA evidence export (9 records): decompiles of
  `encodeCobs`, `buildCobsFramedPacket`, `CobsFrameAssembler::append`, `crc32c_init/update/final`,
  `ComPort::open/dataAvaliable/dataAvaliableCobs/commandSend`, `CommandsSender::sendPing/
  sendGetIds/sendKeyExchange`, `IsoTpAdapter::buildUartFrame/checksumSum`.
- `evidence\rea_datalogger_logger.bundle` — REA evidence export (4 records): `sendLoggerStart`,
  `sendLoggerDataRequest`, `sendLoggerStop`, `DataLoggerApp::on_startLogging_clicked`.
- `evidence\ghidra_pseudocode\*.c` — the same decompiles, one file per function (20 files;
  the 20th, 07.12: `CommandsSender__sendScopeDataRequest@0x42f4b0.c`, §6.4).
- `evidence\buildcobs_listing.txt` — instruction listing of `buildCobsFramedPacket`
  (immediate constants `0x02`/`0x00` header bytes, trailing `0x00`).
- `tools\cobs_probe.py` — probe + self-test (crc32c check value, COBS vectors incl. 254-byte
  `0xFF` escape, frame roundtrip, protobuf builders incl. the logger payloads). `--selftest`
  must pass before any wire run; `--logger` runs the datalogger-plane scenario.
- `tools\cfgseg_scan.py` — read-only ReadConfiguration (151) segment sweep with
  `write_timeout`, per-step logging and per-segment blob saving. **Ran 06.12 late night**
  after the power cycle (§6.3); segments 0…7 captured, 13 hung the unit again. Do **not**
  sweep ≥ 8 on the dead unit.
- `tools\parse_seg.py` — offline decoder of a saved segment blob (header, nested protobuf,
  ASCII/bytes/varint heuristics). Used for the seg0 analysis above.
- `tools\cfgwrite.py` — raw segment write (150) + readback sha256 verify;
  the guaranteed restore path (16.12, §6.9). Kit wrapper (private research
  tree, not published): `artifacts/golden_config/restore_golden.py` — writes
  the golden seg 0 + seg 6, optional `--reset` with post-reset re-verify.
- `evidence\seg00_config_parse.txt` — full decode dump of segment 0 (803 B) incl. the CRC /
  pull-up varint / volt-double verification results.
- `captures\cfgseg_20261206_231142\seg00.bin…seg07.bin` + `captures\cfgseg_sweep_20261206_231142.log`
  — the sweep artifacts (§6.3).
- `evidence\logger_data_shape_20261206.txt` — logger data-shape disambiguation (one varint per
  input, no header) with the raw blobs.
- `captures\cobs_logger_20261206_224408.bin` (+`.txthex`) — datalogger-plane capture.
- `captures\journal_scopeprobe_20261207_013155.log` — scope-plane probe journal (§6.4):
  ping controls + channels 0…7 with the 10 s window, all TX/RX pairs.
- `captures\journal_20261207_014158.log` — MCP server journal: faultClean (172) round-trip +
  fault-count before/after, virtualInput 110/111 probes, ioTuner 200 probe + 32-step
  inputId sweep (§6.5), all TX/RX pairs with timestamps.
- `captures\journal_20261207_032533.log` — full slot-matrix double-read (03:25), byte-stable
  per slot; the §6.7 correction evidence (clean 788 B in slots 0/1, damaged copies in 2/6,
  corrupted-original copy in slot 3).
- `captures\journal_nightsweep_20261207_035554.log` — night sweep part 1 wire journal (§6.8):
  all-green planes, logger cycle, candump vectors, the pidTunerStart (120) crash point
  (`08 01 c2 07 00` then silence).
- `captures\night_sweep_report_20261207_035554.json` (+ `…part2*.json`, `…part3*.json`) —
  structured per-call results of the night sweep (§6.8), incl. the first-ever getDeviceId
  answer and the part-3 hung-unit records.
- the vendor's web bundle (`main.dart.js`, local mirror) lines ~19920–19962, ~109232–109266, ~109448–109452.
