# Opcodes and key messages — quick reference

Full definitions — in `schema_proto.txt` (next to this file). Only what the client needs for
the first commands, in compact form. Fields are given as in the schema (proto3).

## enum CommandResult  (the `result` field in most Response)

```
ok = 0; flashWriteError = 1; flashEraseError = 2; verifyError = 3;
certificateError = 4; commandDecodeError = 5; contentDecodeError = 6;
aesKeyError = 7; aesPublicKeyError = 8; aesPrivateKeyError = 9;
aesNotInitializedError = 10; aesDecryptError = 11;
memoryError = 50; fatalError = 100; notSupported = 101;
```

`ok = 0` — success. Everything else is an error; `notSupported = 101` means the firmware
does not know the command (important when probing unknown opcodes).

## Identity and version

```
message GetDeviceId {}                     // request, empty
message DeviceId { bytes mcuId = 1; bytes qspiFlashId = 2; bytes storageId = 3; }
message GetFirmwareId {}
message FirmwareId { uint32 major_version = 1; uint32 minor_version = 2; uint32 build_version = 3; }
```

Version format in the loader: `major.minor.patch` + build digit concatenated (`2.0.10` =
2.0.1 build 0). Web Studio shows `2.0.1` — the same field, a different display format.

## Configuration

```
message ReadConfigurationReq  { uint32 segment = 1; }
message ReadConfigurationResp { CommandResult result = 1; uint32 segment = 2; bytes data = 3; }
message WriteConfigurationReq { uint32 segment = 1; bytes data = 2; }
message WriteConfigurationResp{ CommandResult result = 1; uint32 segment = 2; uint32 bytesWritten = 3; }
message EraseConfigurationReq { uint32 segment = 1; }   // gated (flag + confirm + Rule-#2 backup)
message WriteCalibrationReq   { bytes data = 1; }
```

`segment` — memory segment number (in the GUI this is a dropdown: Configuration,
Dynamic adaptation, Valve adaptation, Static adaptation, Transmission configuration).
Map number ↔ name on a live unit (plan step 1).

## Faults (DTC)

```
message FaultGetFaultCountResp { uint32 activeFaultCount = 1; uint32 inactiveFaultCount = 2; }
message FaultItem {
  uint32 type = 1; uint32 mode = 2; uint32 category = 3;
  uint32 faultId = 4;  uint32 componentId = 5;
  repeated type17 parameters = 6;
}
message FaultGetFaultsResp { repeated FaultItem faults = 1; }
```

The `FaultItem` fields — exactly the same columns as the GUI fault table
(Type / Mode / Category / Fault ID / Component ID). **Fault ID in the UI is decimal**,
in the docs (`data/faults.txt`, mirrored from the vendor docs site) the same code is hexadecimal:
`faultId` 1013 = `0x03F5`, 8455 = `0x2107`, etc. Decode against the docs.

## Datalogger

```
message DataloggerStart {
  uint32 frequency = 1; repeated uint32 inputs = 2;
  enum DataloggerMode { active = 0; passive = 1; } DataloggerMode mode = 3;
}
message DataloggerDataResp { uint32 seqNo = 1; uint32 timestamp = 3; repeated type17 data = 2; }
```

`type17` in the schema is a placeholder for a concrete scalar type (packed/scalar) that the
dump tool did not expand. For the client this is a `repeated` numeric field; clarify against
the live stream (step 1). Log column ↔ pin binding: `dataloggerChannel + 2` (see PROTOCOL_GCU.md
section 6.2).

## Handshake

```
message Ping { uint32 seq_no = 1; }
message Pong { uint32 seq_no = 1; }
message FatalError { string message = 1; bytes details = 2; }
```

## Virtual inputs (runtime tweak without writing config)

```
message VirtualInputOverride { uint32 virtualInputId = 1; bool enableOverride = 2; }
message VirtualInputSet      { uint32 virtualInputId = 1; type17 virtualInputValue = 2; }
```

This is a way to poke an input at runtime — potentially useful for checking FREQ2 **without**
overwriting the config. Careful: it changes unit behavior.

Wire status 07.12 (bench unit, fw 512.256.0): **111 virtualInputSet ANSWERS**
(exact id echo; curated tool `virtual_input_set`, value field omitted — type17 encoding
unknown). **110 virtualInputOverride is SILENT** both ways (no VIs defined in the unit
config; hypotheses in PROTOCOL_GCU 5 item 9). See PROTOCOL_GCU 6.5.

---

## Opcode table (Command oneof)

Full table — in `PROTOCOL_GCU.md`, section 3. Key ones for us:

| opcode | command | wire status (07.12 night, fw 512.256.0) |
|---|---|---|
| 6 | commandData | **silent** (PROTOCOL_GCU 6.8) |
| 8 | getModuleKey | **silent** (PROTOCOL_GCU 6.8) |
| 9 | reset | verified: reboots, no answer, ~48 s re-enumeration, COM number may change (6.6) |
| 15 / 16 / 17 | candump plane | 15/16 start/stop verified live (`08017a00` / `0801820100`, quiet bus); 17 unsolicited pushes captured by the transport ring (6.8) |
| 50 / 51 | getDeviceId / getFirmwareId | 50 silent until the pidTunerStart crash — then ANSWERED once in the zombie state (qspiFlashId/storageId); 51 verified pre-crash, silent in zombie state (6.8) |
| 100 / 101 / 102 | loggerStart / loggerStop / loggerGetData | verified (PROTOCOL_GCU 6.2, cycle re-verified in 6.8) |
| 110 / 111 | virtualInputOverride / virtualInputSet | 110 silent; 111 verified, tool `virtual_input_set` |
| 120 | pidTunerStart | **CRASHES THE UNIT** (answered `0801c20700`, vanished 35 ms later; 6.8). Do not send again |
| 130…137 | mapTuner family | unverified — timeouts in zombie state; treat as crash-risk like 120 |
| 150 / 151 / 152 | writeConfiguration / readConfiguration / eraseConfiguration | 150/151 verified (writes INTERMITTENT — 6.7 revised); 152 erase verified + gated, Rule-#2 backup on both curated and raw paths |
| 155 | writeCalibration | not probed (no verified wire format) |
| 161 | calibrationStatus | verified: → Idle(1) (6.8) |
| 162 | calibrationErase | gated only — no read plane exists for calibration data (no backup possible) |
| 170 / 171 / 172 | faultGetFaultCount / faultGetFaults / faultCleanFaults | all verified; 172 = tool `fault_clean` (32→0 under the new 788 B config); faults re-derive at boot |
| 200 | ioTunerSetInputParam | verified; tool `io_tuner_set_input_param`; input range 0..19 |
| 220 | scopeData | silent (PROTOCOL_GCU 6.4, re-confirmed 6.8) |