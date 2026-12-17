"""Command payload builders and response decoders for the GCU link.

Field numbers from data/schema_proto.txt (Command oneof lines 412-460,
Response oneof lines 461-507). TX vectors confirmed on the wire 06.12.2026
(PROTOCOL_GCU.md sections 6.1/6.2); see tests/test_commands.py.

Blacklist (PLAN_AND_SECURITY.md section 3): the bootloader/firmware/
key-exchange commands must not exist in the server code at all - no builder
functions for them here, and COMMAND_BLACKLIST names their fields so
safeguards (and the transport's strict scan) refuse anything that tries to
synthesize them. The ERASE family (152/162) is different: gated, not absent
(--allow-destructive + confirm + Rule-#2 pre-read backup, decision 07.12).

writeCalibration (155) is deliberately NOT implemented in the skeleton:
WriteCalibrationReq{data} has no verified wire format yet (FreqCalibrationData
layout is only known from the schema dump). Add it after a wire verification.
"""
from gcu_mcp import wire
from gcu_mcp.pb import (
    pb_bytes_field,
    pb_packed_u32,
    pb_unpacked_u32,
    pb_varint_field,
    unpack_packed_u32,
    walk_pb,
)

# ---- Command / Response oneof field numbers -------------------------------
# NOTE: field 2/3 mean different things in the Command and Response oneofs
# (Command.resetToBootloader / Response.fatalError). Constants below are
# Response-side; the Command-side blacklist numbers stay literal on purpose
# so the two families are never confused.
FIELD_VERSION = 1
FIELD_RESULT = 3         # Response.result (bare CommandResult varint)
FIELD_FATAL_ERROR = 2      # Response.fatalError
FIELD_PUBLIC_KEY = 5       # Response.publicKey (getModuleKey answer)
FIELD_PONG = 4             # Response.pong
FIELD_COMMAND_DATA = 6     # Command.command (CommandData{data}); purpose unknown
FIELD_PING = 7             # Command.ping
FIELD_GET_MODULE_KEY = 8   # Command.getModuleKey (read-only per policy)
FIELD_RESET = 9            # Command.reset - unit reboot (live-verified 07.12)
FIELD_DEVICE_ID = 50
FIELD_FIRMWARE_ID = 51
FIELD_CANDUMP_START = 15   # Command.candumpStart (CAN capture plane)
FIELD_CANDUMP_STOP = 16    # Command.candumpStop
FIELD_CANDUMP = 17         # Response.candump - UNSOLICITED push frame
FIELD_CAN_SETUP_BAUD = 20  # Command.canSetupBaudrate (state-changing)
FIELD_CAN_SETUP_TERM = 21  # Command.canSetupTermination (state-changing)
FIELD_CAN_SEND = 30        # Command.canSendMessage (transmits on the bus)
FIELD_LOGGER_START = 100
FIELD_LOGGER_STOP = 101
FIELD_LOGGER_GET_DATA = 102
FIELD_VIRTUAL_INPUT_OVERRIDE = 110  # Command.virtualInputOverride (silent on unit)
FIELD_VIRTUAL_INPUT_SET = 111   # Command.virtualInputSet (wave 2, verified)
FIELD_PID_TUNER_START = 120
FIELD_PID_TUNER_SET = 121
FIELD_PID_TUNER_GET = 122
FIELD_PID_TUNER_RESET = 123
FIELD_MAP_TUNER_START = 130
FIELD_MAP_TUNER_GET_DETAILS = 131
FIELD_MAP_TUNER_SET_LABEL = 132
FIELD_MAP_TUNER_GET_LABEL = 133
FIELD_MAP_TUNER_SET_VALUE = 134
FIELD_MAP_TUNER_GET_VALUE = 135
FIELD_MAP_TUNER_GET_MAP = 136
FIELD_MAP_TUNER_GET_LAST_GET = 137
FIELD_WRITE_CONFIG = 150
FIELD_READ_CONFIG = 151
FIELD_ERASE_CONFIG = 152   # Command.eraseConfiguration - destructive family
FIELD_WRITE_CALIBRATION = 155  # not implemented: no verified wire format
FIELD_CALIBRATION_START = 160  # Command.calibrationStart (moves outputs!)
FIELD_CALIBRATION_STATUS = 161  # Command.calibrationStatus (read-only)
FIELD_CALIBRATION_ERASE = 162  # Command.calibrationErase - destructive family
FIELD_FAULT_GET_COUNT = 170
FIELD_FAULT_GET_FAULTS = 171
FIELD_FAULT_CLEAN = 172         # Command.faultCleanFaults (wave 2, verified)
FIELD_IOTUNER_SET = 200         # Command.ioTunerSetInputParamReq (wave 2, verified)
FIELD_SCOPE = 220               # Command.scopeDataReq (silent on fw 512.256.0)
FIELD_ISO_TP_SEND = 250         # Command.isoTpSendMessageReq (transmits)
FIELD_ISO_TP_RESP = 251         # Response.isoTpResp (push)

# PLAN_AND_SECURITY.md section 3 (policy updated 07.12): the firmware/
# key-exchange plane is absent from the server for good - no flag, no
# confirm reaches it. Command oneof: 2 resetToBootloader,
# 3 firmwarePublicKey, 4 encryptionPublicKey, 5 aesKey, 10 keyExchange.
COMMAND_BLACKLIST = frozenset({2, 3, 4, 5, 10})

# Erase family: reachable ONLY with --allow-destructive at server start
# AND confirm=True per call (decision 07.12: "erase under gate, firmware
# never"). 152 eraseConfiguration, 162 calibrationErase.
DESTRUCTIVE_FIELDS = frozenset({FIELD_ERASE_CONFIG, FIELD_CALIBRATION_ERASE})

# Crash-risk fields (lesson 07.12): pidTunerStart (120) CRASHED the bench
# unit on fw 512.256.0 (answered pid_count=0, unit vanished from the bus
# 35 ms later). The mapTuner family is unverified on this fw and shares
# the risk profile. These state-changing fields are unreachable without
# --allow-crash-risk at server start - confirm=true is NOT enough, an
# autonomous agent must not reach a crash vector with a flag it can set
# itself. The get family (122, 131, 133, 135-137) is read-only and stays
# ungated: reads have never crashed anything.
CRASH_RISK_FIELDS = frozenset({120, 121, 123, 130, 132, 134})

# Units whose USB serial is approved for state-changing operations (flash
# writes + raw state-changing fields). The bench unit is
# approved: even if it dies completely, nothing more can be lost. The
# in-car unit (any other serial) and unknown identities are READ-ONLY by
# default; --allow-any-unit overrides. Read-only tools work on any unit
# (in-car shakedown plan, PLAN_AND_SECURITY wave 3).
BENCH_UNIT_SERIALS = frozenset({"GCU2204187"})

# Commands that cannot change unit state: raw_exchange() lets them through
# without confirm. Everything else needs confirm=True. Being conservative
# here is the point - when in doubt a field belongs in the confirm set.
READ_ONLY_FIELDS = frozenset({
    FIELD_PING,             # 7   ping
    8,                      #     getModuleKey (read)
    FIELD_DEVICE_ID,        # 50
    FIELD_FIRMWARE_ID,      # 51
    FIELD_LOGGER_GET_DATA,  # 102 loggerGetData (pull)
    122,                    #     pidTunerGet
    131, 133, 135, 136, 137,  #   mapTuner get* family
    FIELD_READ_CONFIG,      # 151
    161,                    #     calibrationStatus
    FIELD_FAULT_GET_COUNT,  # 170
    FIELD_FAULT_GET_FAULTS, # 171
    220,                    #     scopeData
})

# enum CommandResult (data/schema_proto.txt lines 3-19)
RESULT_NAMES = {
    0: "ok", 1: "flashWriteError", 2: "flashEraseError", 3: "verifyError",
    4: "certificateError", 5: "commandDecodeError", 6: "contentDecodeError",
    7: "aesKeyError", 8: "aesPublicKeyError", 9: "aesPrivateKeyError",
    10: "aesNotInitializedError", 11: "aesDecryptError",
    50: "memoryError", 100: "fatalError", 101: "notSupported",
}

# enum IoTunerSetInputParamResp.InputSetStatus (schema_proto.txt ~line 692;
# verified on the wire 07.12: inputId=255 -> 3 InputIdOutOfRange)
IOTUNER_STATUS_NAMES = {
    0: "Ok", 1: "ParamNotKnown", 2: "InvalidInputList",
    3: "InputIdOutOfRange", 4: "InputNotFound",
}

# enum CanSetupBaudrateResp.Result / CanSetupTerminationResp.Result /
# CanSendMessageResp.Result / IsoTpSendMessageResp.Result (all Ok/Fault)
CAN_RESULT_NAMES = {0: "Ok", 1: "Fault"}

# enum MapTunerCommandResult (schema_proto.txt map_commands.proto)
MAP_RESULT_NAMES = {
    0: "mapTunerOk", 1: "mapTunerWrongValue",
    2: "mapTunerValidationError", 3: "mapTunerMapNotFound",
}

# enum DriverCalibrationStatusResp.CalibrationStatus (schema_proto.txt)
CALIBRATION_STATUS_NAMES = {
    0: "Invalid", 1: "Idle", 2: "Busy", 3: "OutputWaiting",
    4: "OutputAdaptation", 5: "ControlerWaiting", 6: "ControlerAdaptation",
    7: "DynamicAdaptationWaiting", 8: "DynamicAdaptation",
}

# Response oneof field -> kind name. NOTE: dispatch below only matches
# bytes-kind fields; the bare CommandResult (field 3, varint) is handled as
# a fallback in decode_response and is deliberately absent here.
RESPONSE_KINDS = {
    FIELD_FATAL_ERROR: "fatalError",
    FIELD_PUBLIC_KEY: "publicKey",
    FIELD_PONG: "pong",
    FIELD_CANDUMP_START: "candumpStart",
    FIELD_CANDUMP_STOP: "candumpStop",
    FIELD_CANDUMP: "candump",
    FIELD_CAN_SETUP_BAUD: "canSetupBaudrate",
    FIELD_CAN_SETUP_TERM: "canSetupTermination",
    FIELD_CAN_SEND: "canSendMessage",
    FIELD_DEVICE_ID: "deviceId",
    FIELD_FIRMWARE_ID: "firmwareId",
    FIELD_LOGGER_START: "loggerStarted",
    FIELD_LOGGER_STOP: "loggerStopped",
    FIELD_LOGGER_GET_DATA: "loggerData",
    FIELD_VIRTUAL_INPUT_OVERRIDE: "virtualInputOverride",
    FIELD_VIRTUAL_INPUT_SET: "virtualInputSet",
    FIELD_PID_TUNER_START: "pidTunerStart",
    FIELD_PID_TUNER_SET: "pidTunerSet",
    FIELD_PID_TUNER_GET: "pidTunerGet",
    # schema typo "pidTUnerReset"; the kind name here is corrected
    FIELD_PID_TUNER_RESET: "pidTunerReset",
    FIELD_MAP_TUNER_START: "mapTunerStart",
    FIELD_MAP_TUNER_GET_DETAILS: "mapTunerGetMapDetails",
    FIELD_MAP_TUNER_SET_LABEL: "mapTunerSetMapLabel",
    FIELD_MAP_TUNER_GET_LABEL: "mapTunerGetMapLabel",
    FIELD_MAP_TUNER_SET_VALUE: "mapTunerSetMapValue",
    FIELD_MAP_TUNER_GET_VALUE: "mapTunerGetMapValue",
    FIELD_MAP_TUNER_GET_MAP: "mapTunerGetMap",
    FIELD_MAP_TUNER_GET_LAST_GET: "mapTunerGetLastGetValue",
    FIELD_WRITE_CONFIG: "writeConfiguration",
    FIELD_READ_CONFIG: "readConfiguration",
    FIELD_ERASE_CONFIG: "eraseConfiguration",
    FIELD_WRITE_CALIBRATION: "writeCalibration",
    FIELD_CALIBRATION_START: "calibrationStart",
    FIELD_CALIBRATION_STATUS: "calibrationStatus",
    FIELD_CALIBRATION_ERASE: "calibrationErase",
    FIELD_FAULT_GET_COUNT: "faultGetFaultCount",
    FIELD_FAULT_GET_FAULTS: "faultGetFaults",
    FIELD_FAULT_CLEAN: "faultClean",
    FIELD_IOTUNER_SET: "ioTunerSetInputParam",
    FIELD_SCOPE: "scopeData",
    FIELD_ISO_TP_SEND: "isoTpSendMessage",
    FIELD_ISO_TP_RESP: "isoTpResp",
}


# ---- builders (all versioned: Command.version = 1, like the native app) ---

def _cmd(field: int, inner: bytes = b"") -> bytes:
    """Wrap an inner message into Command{version=1, <field>=inner}."""
    return (pb_varint_field(FIELD_VERSION, 1)
            + pb_bytes_field(field, inner))


def ping(seq: int) -> bytes:
    """Command{version=1, ping=Ping{seq_no}} - wire vector 08 01 3a 02 08 01."""
    return _cmd(FIELD_PING, pb_varint_field(1, seq))


def get_device_id() -> bytes:
    """Command{version=1, getDeviceId=GetDeviceId{}} - wire vector 08 01 92 03 00."""
    return _cmd(FIELD_DEVICE_ID)


def get_firmware_id() -> bytes:
    """Command{version=1, getFirmwareId=GetFirmwareId{}} - wire vector 08 01 9a 03 00."""
    return _cmd(FIELD_FIRMWARE_ID)


def fault_get_fault_count() -> bytes:
    """Command{version=1, faultGetFaultCount={}} - wire vector 08 01 d2 0a 00."""
    return _cmd(FIELD_FAULT_GET_COUNT)


def fault_get_faults() -> bytes:
    """Command{version=1, faultGetFaults={}} - field 171 LEN 0."""
    return _cmd(FIELD_FAULT_GET_FAULTS)


def fault_clean() -> bytes:
    """Command{version=1, faultCleanFaults={}} - wire vector 08 01 e2 0a 00
    (verified 07.12, PROTOCOL_GCU 6.5: cleared 7 latched faults, none re-armed)."""
    return _cmd(FIELD_FAULT_CLEAN)


def _check_u32(name, value):
    if not isinstance(value, int) or value < 0 or value >= 2 ** 32:
        raise ValueError("%s must be a uint32, got %r" % (name, value))


def virtual_input_set(virtual_input_id: int) -> bytes:
    """Command{version=1, virtualInputSet=VirtualInputSet{virtualInputId}}.

    Wire vector for id=1: 08 01 fa 06 02 08 01 (verified 07.12, exact echo).
    The value field (type17) is omitted - its encoding is unknown
    (PROTOCOL_GCU 5 item 10); this builder only proves the plane mechanics.
    """
    _check_u32("virtual_input_id", virtual_input_id)
    return _cmd(FIELD_VIRTUAL_INPUT_SET, pb_varint_field(1, virtual_input_id))


def io_tuner_set_input_param(input_id: int, param_id: int = 0) -> bytes:
    """Command{version=1, ioTunerSetInputParamReq={inputId, paramId}}.

    Wire vectors (verified 07.12): (255, 0) -> 08 01 c2 0c 03 08 ff 01,
    (3, 7) -> 08 01 c2 0c 04 08 03 10 07. paramId=0 is the proto3 default
    and is omitted (indistinguishable from unset on the wire). The value
    field (type17) is omitted - encoding unknown (PROTOCOL_GCU 5 item 10).
    Caveat (PROTOCOL_GCU 5 item 11): for inputs 1..16 the firmware answers
    Ok even for garbage paramIds - Ok does not prove the write was applied.
    """
    _check_u32("input_id", input_id)
    _check_u32("param_id", param_id)
    inner = pb_varint_field(1, input_id)
    if param_id:
        inner += pb_varint_field(2, param_id)
    return _cmd(FIELD_IOTUNER_SET, inner)


def reset() -> bytes:
    """Command{version=1, reset=Reset{}} - wire vector 08 01 4a 01 00.

    Live-verified 07.12 (PROTOCOL_GCU 6.6): the unit reboots (~48 s to
    re-enumerate) and does NOT answer - a LinkTimeout is the expected
    (successful) outcome. The inner byte 0x00 is kept for byte-equality
    with the native-app capture (proto3 would omit index=0, but the wire
    shows it explicit; the vector is the contract, not the schema guess).
    """
    return _cmd(FIELD_RESET, b"\x00")


def erase_config(segment: int) -> bytes:
    """Command{version=1, eraseConfiguration=EraseConfigurationReq{segment}}.

    Destructive family (152): the server gates it behind --allow-destructive
    + confirm; this builder only builds. Wire-verified 07.12
    (journal_eraseprobe_20261207_025841.log: erase segment -> result 0).
    """
    if segment < 0:
        raise ValueError("segment must be >= 0, got %d" % segment)
    return _cmd(FIELD_ERASE_CONFIG, pb_varint_field(1, segment))


def candump_start() -> bytes:
    """Command{version=1, candumpStart=CandumpStartReq{}} - field 15 LEN 0.

    Starts the CAN capture; the unit then streams Response.candump (17)
    frames, which the transport captures instead of answering requests.
    Schema-derived vector (08017a00); pin with the first live probe.
    """
    return _cmd(FIELD_CANDUMP_START)


def candump_stop() -> bytes:
    """Command{version=1, candumpStop=CandumpStopReq{}} - field 16 LEN 0."""
    return _cmd(FIELD_CANDUMP_STOP)


def logger_start(inputs, mode: int = 0, packed: bool = True, frequency=None) -> bytes:
    """Command{version=1, loggerStart=DataloggerStart{...}}.

    Wire-confirmed shapes (PROTOCOL_GCU.md 6.2): packed and unpacked inputs
    both accepted; mode active(0)/passive(1); frequency left unset by the GUI.
    """
    for v in inputs:
        if v < 0:
            raise ValueError("input ids must be >= 0, got %d" % v)
    inner = b""
    if frequency is not None:
        inner += pb_varint_field(1, frequency)
    inner += (pb_packed_u32 if packed else pb_unpacked_u32)(2, inputs)
    if mode:
        inner += pb_varint_field(3, mode)
    return _cmd(FIELD_LOGGER_START, inner)


def logger_stop() -> bytes:
    """Command{version=1, loggerStop={}} - wire vector 08 01 aa 06 00."""
    return _cmd(FIELD_LOGGER_STOP)


def logger_get_data() -> bytes:
    """Command{version=1, loggerGetData={}} - wire vector 08 01 b2 06 00."""
    return _cmd(FIELD_LOGGER_GET_DATA)


def read_config(segment: int) -> bytes:
    """Command{version=1, readConfiguration=ReadConfigurationReq{segment}}."""
    if segment < 0:
        raise ValueError("segment must be >= 0, got %d" % segment)
    return _cmd(FIELD_READ_CONFIG, pb_varint_field(1, segment))


def write_config(segment: int, data: bytes) -> bytes:
    """Command{version=1, writeConfiguration=WriteConfigurationReq{segment, data}}.

    NOTE: whether `data` is the raw body or the full segment blob (header +
    vendor CRC trailer) is NOT yet wire-verified - OPEN item. The skeleton
    passes the caller's bytes through untouched; the server requires an
    explicit confirm and a mechanical backup first (Rule #2).
    """
    if segment < 0:
        raise ValueError("segment must be >= 0, got %d" % segment)
    inner = pb_varint_field(1, segment) + pb_bytes_field(2, data)
    return _cmd(FIELD_WRITE_CONFIG, inner)


def raw_command(field: int, data: bytes) -> bytes:
    """Command{version=1, <field>: data} for the raw_exchange tool.

    `field` is a Command oneof number; `data` is the inner message bytes
    exactly as the caller built them (see data/schema_proto.txt). Field 1
    is Command.version and reserved; anything below 2 is refused.
    """
    if field < 2:
        raise ValueError("command field must be >= 2, got %d" % field)
    return _cmd(field, data)


# ---- response decoding -----------------------------------------------------

def _first_varint(fields, fnum, default=0):
    for f, kind, val in fields:
        if f == fnum and kind == "varint":
            return val
    return default


def _first_bytes(fields, fnum):
    for f, kind, val in fields:
        if f == fnum and kind == "bytes":
            return val
    return None


def _decode_fault_item(blob: bytes) -> dict:
    fields = walk_pb(blob)
    params = []
    for f, kind, val in fields:
        if f == 6:  # repeated type17 parameters - keep raw
            params.append(val.hex(" ") if kind == "bytes" else val)
    return {
        "type": _first_varint(fields, 1),
        "mode": _first_varint(fields, 2),
        "category": _first_varint(fields, 3),
        "fault_id": _first_varint(fields, 4),
        "component_id": _first_varint(fields, 5),
        "parameters": params,
    }


def _decode_kind(out: dict, name: str, blob: bytes) -> None:
    """Dispatch a Response oneof payload into `out` by kind name.

    Each handler receives the walked fields of the inner message and adds
    its keys. proto3 default omission: absent fields keep decoder defaults
    (0 / None / []) - handlers must not assume presence.
    """
    fields = walk_pb(blob)
    handler = _KIND_DECODERS.get(name)
    if handler is not None:
        handler(out, fields)
    # loggerStarted / loggerStopped carry no fields of interest


def _dec_pong(out, f):
    out["seq_no"] = _first_varint(f, 1)


def _dec_device_id(out, f):
    out["mcu_id"] = (_first_bytes(f, 1) or b"").hex(" ")
    out["qspi_flash_id"] = (_first_bytes(f, 2) or b"").hex(" ")
    out["storage_id"] = (_first_bytes(f, 3) or b"").hex(" ")


def _dec_firmware_id(out, f):
    out["major"] = _first_varint(f, 1)
    out["minor"] = _first_varint(f, 2)
    out["build"] = _first_varint(f, 3)
    # Vendor packing (PROTOCOL_GCU 5 item 4, closed 17.12 on the in-car
    # unit): major/minor are 8.8-style pairs in one u16 - field1 =
    # major<<8|minor (512 = 0x0200), field2 = patch<<8|build (256 =
    # 0x0100). The studio shows major.minor.patch -> "2.0.1"; the vendor
    # loader prints patch and build with no separator -> "2.0.10".
    major = out["major"]
    minor = out["minor"]
    out["version"] = "%d.%d.%d" % (major >> 8, major & 0xFF, minor >> 8)
    out["version_loader"] = "%d.%d.%d%d" % (major >> 8, major & 0xFF,
                                            minor >> 8, minor & 0xFF)


def _dec_logger_data(out, f):
    out["seq_no"] = _first_varint(f, 1)
    data_blob = _first_bytes(f, 2)
    out["data"] = unpack_packed_u32(data_blob) if data_blob else []
    out["timestamp"] = _first_varint(f, 3)


def _dec_read_config(out, f):
    out["result"] = _first_varint(f, 1)
    out["segment"] = _first_varint(f, 2)
    out["data"] = _first_bytes(f, 3)


def _dec_write_config(out, f):
    out["result"] = _first_varint(f, 1)
    out["segment"] = _first_varint(f, 2)
    out["bytes_written"] = _first_varint(f, 3)


def _dec_fault_count(out, f):
    out["active_fault_count"] = _first_varint(f, 1)
    out["inactive_fault_count"] = _first_varint(f, 2)


def _dec_faults(out, f):
    out["faults"] = [_decode_fault_item(v)
                     for num, kind, v in f if num == 1 and kind == "bytes"]


def _dec_fatal_error(out, f):
    msg = _first_bytes(f, 1) or b""
    out["message"] = msg.decode("utf-8", "replace")
    out["details"] = (_first_bytes(f, 2) or b"").hex(" ")


def _dec_fault_clean(out, f):
    # FaultCleanFaultsResp{} - empty by design; nothing to decode.
    pass


def _dec_virtual_input_set(out, f):
    out["virtual_input_id"] = _first_varint(f, 1)


def _dec_io_tuner_set(out, f):
    out["input_id"] = _first_varint(f, 1)
    out["param_id"] = _first_varint(f, 2)
    out["status"] = _first_varint(f, 3)
    out["status_name"] = IOTUNER_STATUS_NAMES.get(out["status"], "unknown")


# ---- decoders added 07.12 (night pass; schema-derived, see 6.8) ------------

def _dec_empty(out, f):
    # CandumpStartResp / CandumpStopResp / calibrationStart / calibrationErase
    # are empty by design; nothing to decode.
    pass


def _dec_public_key(out, f):
    # ModulePublicKeyResponse{serialNumber=1, keychain=2} (getModuleKey)
    out["serial_number"] = (_first_bytes(f, 1) or b"").hex()
    out["keychain"] = (_first_bytes(f, 2) or b"").hex()


def _dec_can_result(out, f):
    # CanSetupBaudrateResp / CanSetupTerminationResp / CanSendMessageResp:
    # {canId=1, result=2 (Ok/Fault)}
    out["can_id"] = _first_varint(f, 1)
    out["result"] = _first_varint(f, 2)
    out["result_name"] = CAN_RESULT_NAMES.get(out["result"], "unknown")


def _dec_virtual_input_override(out, f):
    out["virtual_input_id"] = _first_varint(f, 1)


def _dec_pid_start(out, f):
    out["pid_count"] = _first_varint(f, 1)


def _dec_pid_echo(out, f):
    # pidTunerSetResp / pidTunerResetResp: {pidId=1}
    out["pid_id"] = _first_varint(f, 1)


def _i32(v):
    """proto3 int32: negatives travel as 10-byte varints (64-bit two's
    complement) and surface as huge unsigneds; normalise back to a signed
    Python int (review 07.12 L11). Values below 2**63 are untouched."""
    return v - (1 << 64) if v >= (1 << 63) else v


def _dec_pid_get(out, f):
    # PidTunerGetPidResp{pidId, p, i, d, lowLimit, highLimit}; proto3 int32
    out["pid_id"] = _first_varint(f, 1)
    out["p"] = _i32(_first_varint(f, 2))
    out["i"] = _i32(_first_varint(f, 3))
    out["d"] = _i32(_first_varint(f, 4))
    out["low_limit"] = _i32(_first_varint(f, 5))
    out["high_limit"] = _i32(_first_varint(f, 6))


def _dec_map_start(out, f):
    out["map_count"] = _first_varint(f, 1)


def _dec_map_details(out, f):
    out["map_id"] = _first_varint(f, 1)
    out["size_x"] = _first_varint(f, 2)
    out["size_y"] = _first_varint(f, 3)


def _dec_map_set_label(out, f):
    out["map_id"] = _first_varint(f, 1)
    out["axis"] = _first_varint(f, 2)
    out["position"] = _first_varint(f, 3)
    out["result"] = _first_varint(f, 4)
    out["result_name"] = MAP_RESULT_NAMES.get(out["result"], "unknown")


def _dec_map_set_value(out, f):
    out["map_id"] = _first_varint(f, 1)
    out["x"] = _first_varint(f, 2)
    out["y"] = _first_varint(f, 3)
    out["result"] = _first_varint(f, 4)
    out["result_name"] = MAP_RESULT_NAMES.get(out["result"], "unknown")


def _dec_map_get_label(out, f):
    out["map_id"] = _first_varint(f, 1)
    out["axis"] = _first_varint(f, 2)
    out["position"] = _first_varint(f, 3)
    label = _first_bytes(f, 4)
    out["label_hex"] = label.hex() if label is not None else None
    out["result"] = _first_varint(f, 5)
    out["result_name"] = MAP_RESULT_NAMES.get(out["result"], "unknown")


def _dec_map_get_value(out, f):
    out["map_id"] = _first_varint(f, 1)
    out["x"] = _first_varint(f, 2)
    out["y"] = _first_varint(f, 3)
    value = _first_bytes(f, 4)
    out["value_hex"] = value.hex() if value is not None else None
    out["result"] = _first_varint(f, 5)
    out["result_name"] = MAP_RESULT_NAMES.get(out["result"], "unknown")


def _dec_map_get_map(out, f):
    # MapTunerGetMapResp{mapId, repeated type17 x/y/values}: type17 encoding
    # unknown - every occurrence is reported raw (bytes -> hex, varint -> int)
    out["map_id"] = _first_varint(f, 1)
    for name, num in (("x", 2), ("y", 3), ("values", 4)):
        out[name] = [v.hex() if kind == "bytes" else v
                     for fn, kind, v in f if fn == num]


def _dec_map_get_last_get(out, f):
    out["map_id"] = _first_varint(f, 1)
    x = _first_bytes(f, 2)
    y = _first_bytes(f, 3)
    out["x_hex"] = x.hex() if x is not None else None
    out["y_hex"] = y.hex() if y is not None else None
    for fn, kind, v in f:
        if fn == 4:
            if kind == "varint":
                out["value_raw"] = v
            elif kind == "bytes":
                out["value_hex"] = v.hex()
            break


def _dec_erase_config(out, f):
    # EraseConfigurationResp{result=1, segment=2} - note the field order is
    # swapped relative to ReadConfigurationResp (result first).
    out["result"] = _first_varint(f, 1)
    out["result_name"] = RESULT_NAMES.get(out["result"], "unknown")
    out["segment"] = _first_varint(f, 2)


def _dec_write_calibration(out, f):
    out["result"] = _first_varint(f, 1)
    out["result_name"] = RESULT_NAMES.get(out["result"], "unknown")
    out["bytes_written"] = _first_varint(f, 2)


def _dec_calibration_status(out, f):
    out["status"] = _first_varint(f, 1)
    out["status_name"] = CALIBRATION_STATUS_NAMES.get(out["status"], "unknown")


def _dec_scope(out, f):
    out["channel"] = _first_varint(f, 1)
    out["sequence_no"] = _first_varint(f, 3)
    out["timestamp"] = _first_varint(f, 4)
    data = _first_bytes(f, 2)
    out["data_hex"] = data.hex() if data is not None else ""


def _dec_iso_tp_send(out, f):
    out["target_id"] = _first_varint(f, 1)
    out["result"] = _first_varint(f, 2)
    out["result_name"] = CAN_RESULT_NAMES.get(out["result"], "unknown")


def _dec_iso_tp_resp(out, f):
    out["source_id"] = _first_varint(f, 1)
    data = _first_bytes(f, 2)
    out["data_hex"] = data.hex() if data is not None else ""


def _candump_from_fields(f) -> dict:
    """CandumpResp{canId, timestamp, msgId, isExtended, data, isFd, isBrs}."""
    data = _first_bytes(f, 5)
    return {"can_id": _first_varint(f, 1),
            "timestamp": _first_varint(f, 2),
            "msg_id": _first_varint(f, 3),
            "is_extended": bool(_first_varint(f, 4)),
            "data_hex": data.hex(" ") if data is not None else "",
            "is_fd": bool(_first_varint(f, 6)),
            "is_brs": bool(_first_varint(f, 7))}


def decode_candump(payload: bytes) -> dict:
    """Decode one captured CandumpResp inner message (candump.proto)."""
    return _candump_from_fields(walk_pb(payload))


def _dec_candump(out, f):
    out.update(_candump_from_fields(f))


_KIND_DECODERS = {
    "pong": _dec_pong,
    "publicKey": _dec_public_key,
    "candumpStart": _dec_empty,
    "candumpStop": _dec_empty,
    "candump": _dec_candump,
    "canSetupBaudrate": _dec_can_result,
    "canSetupTermination": _dec_can_result,
    "canSendMessage": _dec_can_result,
    "deviceId": _dec_device_id,
    "firmwareId": _dec_firmware_id,
    "loggerData": _dec_logger_data,
    "virtualInputOverride": _dec_virtual_input_override,
    "virtualInputSet": _dec_virtual_input_set,
    "pidTunerStart": _dec_pid_start,
    "pidTunerSet": _dec_pid_echo,
    "pidTunerGet": _dec_pid_get,
    "pidTunerReset": _dec_pid_echo,
    "mapTunerStart": _dec_map_start,
    "mapTunerGetMapDetails": _dec_map_details,
    "mapTunerSetMapLabel": _dec_map_set_label,
    "mapTunerGetMapLabel": _dec_map_get_label,
    "mapTunerSetMapValue": _dec_map_set_value,
    "mapTunerGetMapValue": _dec_map_get_value,
    "mapTunerGetMap": _dec_map_get_map,
    "mapTunerGetLastGetValue": _dec_map_get_last_get,
    "readConfiguration": _dec_read_config,
    "writeConfiguration": _dec_write_config,
    "eraseConfiguration": _dec_erase_config,
    "writeCalibration": _dec_write_calibration,
    "calibrationStart": _dec_empty,
    "calibrationStatus": _dec_calibration_status,
    "calibrationErase": _dec_empty,
    "faultGetFaultCount": _dec_fault_count,
    "faultGetFaults": _dec_faults,
    "fatalError": _dec_fatal_error,
    "faultClean": _dec_fault_clean,
    "ioTunerSetInputParam": _dec_io_tuner_set,
    "scopeData": _dec_scope,
    "isoTpSendMessage": _dec_iso_tp_send,
    "isoTpResp": _dec_iso_tp_resp,
}


def decode_response(payload: bytes) -> dict:
    """Decode a Response payload into a dict.

    Always sets 'kind' (oneof name or 'unknown') and 'version'. Kind-specific
    keys are added per RESPONSE_KINDS. Tolerant of proto3 default omission:
    absent fields take their defaults (0 / None / []).

    Fallback: a Response carrying NO bytes field at all but a varint
    field 3 is the bare CommandResult shape (the only varint-only
    Response in the schema) -> kind "result". An unrecognised bytes field
    means an unknown oneof entry - the fallback must not steal it
    (review 07.12 L12).
    """
    out = {"kind": "unknown", "version": 0}
    fields = walk_pb(payload)
    out["version"] = _first_varint(fields, FIELD_VERSION)
    saw_bytes_field = False
    for f, kind, val in fields:
        if kind != "bytes":
            continue
        saw_bytes_field = True
        name = RESPONSE_KINDS.get(f)
        if name is not None:
            out["kind"] = name
            _decode_kind(out, name, val)
            break
    else:
        if not saw_bytes_field:
            r = _first_varint(fields, FIELD_RESULT, None)
            if r is not None:
                out["kind"] = "result"
                out["result"] = r
                out["result_name"] = RESULT_NAMES.get(r, "unknown")
    return out


# ---- configuration segment blob -------------------------------------------

def check_segment_blob(data: bytes) -> dict:
    """Verify a ReadConfiguration segment blob (PROTOCOL_GCU.md 6.3).

    Layout: [u32 LE body_len][protobuf body][u32 LE vendor CRC32 of everything
    before the trailer]. Returns {'ok', 'crc_ok', 'body_len', 'declared_len',
    'error'}.
    """
    info = {"ok": False, "crc_ok": False, "body_len": None,
            "declared_len": None, "error": None}
    if len(data) < 8:
        info["error"] = "too short (%d bytes)" % len(data)
        return info
    declared = int.from_bytes(data[:4], "little")
    info["declared_len"] = declared
    body_end = 4 + declared
    if body_end + 4 > len(data):
        info["error"] = ("declared length %d does not fit blob size %d"
                         % (declared, len(data)))
        return info
    if body_end + 4 < len(data):
        info["error"] = "trailing %d bytes after trailer" % (len(data) - body_end - 4)
        return info
    info["body_len"] = declared
    trailer = int.from_bytes(data[body_end:body_end + 4], "little")
    info["crc_ok"] = wire.vendor_crc32(data[:body_end]) == trailer
    info["ok"] = info["crc_ok"]
    return info