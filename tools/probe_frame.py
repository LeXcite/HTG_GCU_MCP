"""Step-1 wire probe for the GCU frame shape (PLAN_AND_SECURITY.md, step 1).

Sends read-only commands (Ping, getDeviceId, getFirmwareId, optionally
readConfiguration) against the assumed frame shape:

    [u32 length LE][protobuf payload][u32 crc32 LE]   crc over length+payload

and logs every TX/RX byte to a capture file. Success criterion: a framed
reply parses, its CRC verifies with the table extracted from the vendor
bundle, and the protobuf payload decodes (Pong/DeviceId/FirmwareId).

Read-only by construction: this instrument contains no write, erase,
calibration, or firmware code paths at all. Intended for the dead bench
unit (see README.md rules).
"""

from __future__ import annotations

import argparse
import hashlib
import struct
import sys
import time
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "data"))
from crc32_table import crc32  # noqa: E402  (bundle-exact CRC, init 0, normal form)

BAUD = 921600
MAX_FRAME = 1_000_000

# Command oneof field numbers (data/schema_proto.txt, confirmed twice).
CMD_PING = 7
CMD_GET_DEVICE_ID = 50
CMD_GET_FIRMWARE_ID = 51
CMD_READ_CONFIGURATION = 151

# Response oneof field numbers of interest.
RESP_VERSION = 1
RESP_RESULT = 3
RESP_PONG = 4
RESP_DEVICE_ID = 50
RESP_FIRMWARE_ID = 51
RESP_READ_CONFIGURATION = 151

RESP_FIELD_NAMES = {
    RESP_VERSION: "version",
    RESP_RESULT: "result",
    RESP_PONG: "pong",
    RESP_DEVICE_ID: "deviceId",
    RESP_FIRMWARE_ID: "firmwareId",
    RESP_READ_CONFIGURATION: "readConfiguration",
}


# ---------------------------------------------------------------- protobuf ---


def enc_varint(value: int) -> bytes:
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def dec_varint(data: bytes, i: int) -> tuple[int, int]:
    shift = 0
    result = 0
    while True:
        if i >= len(data):
            raise ValueError("varint runs past end of data")
        b = data[i]
        i += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, i
        shift += 7


def tag(field_no: int, wire_type: int) -> bytes:
    return enc_varint((field_no << 3) | wire_type)


def scan_fields(data: bytes) -> list[tuple[int, int, object]]:
    """Minimal protobuf scanner: (field_no, wire_type, value)."""
    out: list[tuple[int, int, object]] = []
    i = 0
    while i < len(data):
        t, i = dec_varint(data, i)
        field_no, wt = t >> 3, t & 7
        if wt == 0:
            v, i = dec_varint(data, i)
            out.append((field_no, wt, v))
        elif wt == 2:
            ln, i = dec_varint(data, i)
            if i + ln > len(data):
                raise ValueError("length-delimited field runs past end")
            out.append((field_no, wt, data[i : i + ln]))
            i += ln
        elif wt == 5:
            out.append((field_no, wt, data[i : i + 4]))
            i += 4
        elif wt == 1:
            out.append((field_no, wt, data[i : i + 8]))
            i += 8
        else:
            raise ValueError(f"bad wire type {wt} in field {field_no}")
    return out


# ------------------------------------------------------------- commands -----


def cmd_ping(seq_no: int) -> bytes:
    ping = tag(1, 0) + enc_varint(seq_no)  # Ping{seq_no = 1}
    return tag(CMD_PING, 2) + enc_varint(len(ping)) + ping


def cmd_get_device_id() -> bytes:
    return tag(CMD_GET_DEVICE_ID, 2) + b"\x00"  # GetDeviceId{} (empty)


def cmd_get_firmware_id() -> bytes:
    return tag(CMD_GET_FIRMWARE_ID, 2) + b"\x00"  # GetFirmwareId{} (empty)


def cmd_read_configuration(segment: int) -> bytes:
    req = tag(1, 0) + enc_varint(segment)  # ReadConfigurationReq{segment = 1}
    return tag(CMD_READ_CONFIGURATION, 2) + enc_varint(len(req)) + req


# --------------------------------------------------------------- framing -----


def build_frame(payload: bytes) -> bytes:
    ln = struct.pack("<I", len(payload))
    body = ln + payload
    return body + struct.pack("<I", crc32(body))


def parse_frames(buf: bytes) -> tuple[list[dict], bytes]:
    """Strictly parse [len][payload][crc] frames; return frames + remainder.

    A frame whose CRC does not verify is still returned (crc_ok=False): the
    difference between 'wrong CRC variant' and 'wrong frame shape' is data.
    """
    frames: list[dict] = []
    while len(buf) >= 4:
        (ln,) = struct.unpack_from("<I", buf, 0)
        if ln == 0 or ln > MAX_FRAME:
            frames.append({"error": f"implausible length {ln}, resync skipped"})
            buf = buf[1:]
            continue
        if len(buf) < 4 + ln + 4:
            break
        payload = buf[4 : 4 + ln]
        (crc_recv,) = struct.unpack_from("<I", buf, 4 + ln)
        crc_calc = crc32(buf[: 4 + ln])
        frames.append(
            {
                "length": ln,
                "payload": payload,
                "crc_recv": crc_recv,
                "crc_calc": crc_calc,
                "crc_ok": crc_recv == crc_calc,
            }
        )
        buf = buf[4 + ln + 4 :]
    return frames, buf


def describe_payload(payload: bytes) -> str:
    try:
        fields = scan_fields(payload)
    except ValueError as e:
        return f"  <protobuf parse error: {e}>"
    lines = []
    for field_no, wt, v in fields:
        name = RESP_FIELD_NAMES.get(field_no, f"field{field_no}")
        if wt == 0:
            lines.append(f"  {name} (#{field_no}, varint) = {v}")
        elif wt == 2:
            assert isinstance(v, bytes)
            sub = describe_submessage(field_no, v)
            lines.append(f"  {name} (#{field_no}, bytes[{len(v)}])")
            lines.extend("    " + s for s in sub.splitlines())
        else:
            lines.append(f"  {name} (#{field_no}, wt={wt}) = {v.hex(' ')}")
    return "\n".join(lines)


def describe_submessage(field_no: int, data: bytes) -> str:
    try:
        fields = scan_fields(data)
    except ValueError:
        return f"<raw {data.hex(' ')}>"
    if field_no == RESP_PONG:
        seq = next((v for f, _, v in fields if f == 1), None)
        return f"Pong{{seq_no={seq}}}"
    if field_no == RESP_DEVICE_ID:
        parts = []
        for f, _, v in fields:
            if isinstance(v, bytes):
                parts.append({1: "mcuId", 2: "qspiFlashId", 3: "storageId"}[f] + f"={v.hex(' ')}")
        return "DeviceId{" + ", ".join(parts) + "}"
    if field_no == RESP_FIRMWARE_ID:
        parts = []
        for f, _, v in fields:
            if isinstance(v, int):
                parts.append({1: "major", 2: "minor", 3: "build"}[f] + f"={v}")
        return "FirmwareId{" + ", ".join(parts) + "}"
    if field_no == RESP_READ_CONFIGURATION:
        res = seg = None
        data_bytes = b""
        for f, wt, v in fields:
            if f == 1 and isinstance(v, int):
                res = v
            elif f == 2 and isinstance(v, int):
                seg = v
            elif f == 3 and isinstance(v, bytes):
                data_bytes = v
        return (
            f"ReadConfigurationResp{{result={res}, segment={seg}, "
            f"data={len(data_bytes)} bytes, sha256_prefix="
            f"{hashlib.sha256(data_bytes).hexdigest()[:16]}}}"
        )
    return "sub{" + ", ".join(f"{f}:{v if isinstance(v, int) else v.hex(' ')}" for f, _, v in fields) + "}"


# ----------------------------------------------------------------- session ---


class Capture:
    def __init__(self, path: Path):
        self.path = path
        self.lines: list[str] = []

    def log(self, text: str) -> None:
        stamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        line = f"[{stamp}] {text}"
        self.lines.append(line)
        print(line)

    def hexlog(self, direction: str, data: bytes, note: str = "") -> None:
        self.log(f"{direction} {len(data)} bytes {note}")
        for i in range(0, len(data), 32):
            chunk = data[i : i + 32]
            self.log(f"    {i:04d}  {chunk.hex(' ')}")

    def save(self) -> None:
        self.path.write_text("\n".join(self.lines) + "\n", encoding="utf-8")


def open_port(port_name: str):
    import serial  # imported here so --help works without pyserial

    try:
        return serial.Serial(port_name, BAUD, timeout=0.2, write_timeout=2.0)
    except serial.SerialException as e:
        msg = str(e)
        if "Access is denied" in msg or "permission" in msg.lower():
            raise SystemExit(
                f"ERROR: {port_name} is busy (another program holds it: GUI "
                f"configurator, loader, or a browser tab). Close it and retry."
            )
        raise SystemExit(f"ERROR: cannot open {port_name}: {e}")


def send_and_collect(ser, cap: Capture, payload: bytes, label: str, timeout: float):
    """Send one framed command; collect frames until timeout or a quiet gap.

    Keeps reading ~0.4 s after the first frame so multi-frame replies
    (e.g. result + payload) are not missed.
    """
    frame = build_frame(payload)
    cap.hexlog("TX", frame, f"({label})")
    ser.write(frame)
    ser.flush()
    buf = b""
    frames: list[dict] = []
    start = time.monotonic()
    last_data = start
    while True:
        now = time.monotonic()
        if now - start > timeout:
            break
        if frames and now - last_data > 0.4:
            break
        chunk = ser.read(4096)  # port timeout 0.2 s, so this polls
        if chunk:
            last_data = time.monotonic()
            buf += chunk
            cap.hexlog("RX", chunk, "(raw chunk)")
            new, buf = parse_frames(buf)
            for fr in new:
                report_frame(cap, fr)
            frames.extend(new)
    if not frames:
        cap.log(f"TIMEOUT waiting for reply to {label} ({timeout}s)")
    return frames


def report_frame(cap: Capture, fr: dict) -> None:
    if "error" in fr:
        cap.log(f"RX frame error: {fr['error']}")
        return
    mark = "CRC OK" if fr["crc_ok"] else f"CRC MISMATCH recv={fr['crc_recv']:08X} calc={fr['crc_calc']:08X}"
    cap.log(f"RX frame: length={fr['length']} {mark}")
    cap.log(describe_payload(fr["payload"]))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--port", default="COM6")
    ap.add_argument("--mode", choices=["ping", "info", "readcfg"], default="info")
    ap.add_argument("--segment", type=int, default=0, help="segment for readcfg mode")
    ap.add_argument("--timeout", type=float, default=2.0)
    ap.add_argument("--retries", type=int, default=3)
    ap.add_argument("--bad-crc", action="store_true",
                    help="after the main sequence, send a Ping with a corrupted CRC "
                         "and verify the unit stays silent (A/B CRC check)")
    ap.add_argument("--capture-dir", default=str(HERE.parent / "captures"))
    args = ap.parse_args()

    cap_dir = Path(args.capture_dir)
    cap_dir.mkdir(parents=True, exist_ok=True)
    cap_path = cap_dir / f"probe_{datetime.now():%Y%m%d_%H%M%S}.log"
    cap = Capture(cap_path)
    cap.log(f"probe_frame mode={args.mode} port={args.port} baud={BAUD} "
            f"frame=[u32 len LE][protobuf][u32 crc LE], crc table from vendor bundle")

    ser = open_port(args.port)
    try:
        cap.log(f"port open OK: {ser.portstr}")
        seq = int(time.time() * 1000) & 0x7FFFFFFF

        # --- handshake: Ping -> Pong (the app sends this first, 1000 ms timeout)
        got_pong = False
        for attempt in range(1, args.retries + 1):
            cap.log(f"--- Ping attempt {attempt}/{args.retries} seq_no={seq}")
            frames = send_and_collect(ser, cap, cmd_ping(seq), "Ping", args.timeout)
            if any(f.get("payload") and RESP_PONG in [fn for fn, _, _ in safe_scan(f["payload"])]
                   for f in frames if "payload" in f):
                got_pong = True
                break
        cap.log(f"handshake: {'PONG received' if got_pong else 'NO PONG'}")

        if args.mode == "ping":
            pass
        elif args.mode == "info":
            send_and_collect(ser, cap, cmd_get_device_id(), "getDeviceId", args.timeout)
            send_and_collect(ser, cap, cmd_get_firmware_id(), "getFirmwareId", args.timeout)
        elif args.mode == "readcfg":
            send_and_collect(ser, cap, cmd_read_configuration(args.segment),
                             f"readConfiguration segment={args.segment}", args.timeout)

        if args.bad_crc and got_pong:
            bad = bytearray(build_frame(cmd_ping(seq + 1)))
            bad[-1] ^= 0xFF  # corrupt the CRC byte
            cap.log("--- bad-CRC control: the unit must NOT answer")
            cap.hexlog("TX", bytes(bad), "(badCrcPing, CRC intentionally corrupted)")
            ser.write(bytes(bad))
            ser.flush()
            replied = False
            deadline = time.monotonic() + args.timeout
            while time.monotonic() < deadline:
                chunk = ser.read(4096)
                if chunk:
                    replied = True
                    cap.hexlog("RX", chunk, "(unexpected reply to bad-CRC frame)")
                    break
            cap.log(
                "bad-CRC control: "
                + ("unit REPLIED despite bad CRC" if replied
                   else "unit stayed SILENT -> it validates the CRC")
            )
    finally:
        ser.close()
        cap.log("port closed")
        cap.save()
        print(f"\ncapture saved: {cap_path}")


def safe_scan(payload: bytes) -> list[tuple[int, int, object]]:
    try:
        return scan_fields(payload)
    except ValueError:
        return []


if __name__ == "__main__":
    main()
