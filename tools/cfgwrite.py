"""cfgwrite.py - raw write of a configuration segment (WriteConfiguration, 150).

Sends WriteConfigurationReq{segment, data} built from a saved segment blob
(.htg / .conf as produced by the native tools' configBackup), then reads the
segment back and compares sha256 against the source file.

Why this exists: the native configurators round-trip the config through their
UI model. Transmission-Config has no SystemInput type, so every read->write
re-encodes the three SystemInput inputs (id 35/36/37, Battery Voltage /
5V Output voltage / Ignition status) as CanobjectInput and the blob mutates
(8293 B -> 8249 B). This script writes the stored blob verbatim, bypassing
that UI round-trip, so the unit gets back exactly the bytes on disk.

Safety: WriteConfiguration (150) is a state change; the dead unit needed a
KL30 retry for program reliability, the live car unit wrote fine on USB alone
(16.12). Erase (152) is never sent here. Link-only operation otherwise.

Usage:
    python -u cfgwrite.py --port COM9 --file <path> [--segment 0]
"""
import argparse
import hashlib
import os
import sys
import time

try:
    import serial
except ImportError:
    print("pyserial is required")
    sys.exit(2)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cobs_probe import (build_frame, parse_frames, walk_pb, hexs,
                        pb_varint_field, pb_bytes_field)

# enum CommandResult (data/schema_proto.txt)
RESULT = {0: "ok", 1: "flashWriteError", 2: "flashEraseError", 3: "verifyError",
          4: "certificateError", 5: "commandDecodeError", 6: "contentDecodeError",
          7: "aesKeyError", 8: "aesPublicKeyError", 9: "aesPrivateKeyError",
          10: "aesNotInitializedError", 11: "aesDecryptError",
          50: "memoryError", 100: "fatalError", 101: "notSupported"}

FIELD_WRITE_CONFIG = 150
FIELD_READ_CONFIG = 151


def write_cmd(segment: int, data: bytes) -> bytes:
    """Command{version=1, writeConfiguration=WriteConfigurationReq{segment,data}}."""
    inner = pb_varint_field(1, segment) + pb_bytes_field(2, data)
    return pb_varint_field(1, 1) + pb_bytes_field(FIELD_WRITE_CONFIG, inner)


def read_cmd(segment: int) -> bytes:
    """Command{version=1, readConfiguration=ReadConfigurationReq{segment}}."""
    inner = pb_varint_field(1, segment)
    return pb_varint_field(1, 1) + pb_bytes_field(FIELD_READ_CONFIG, inner)


def ping_payload(seq: int) -> bytes:
    inner = b"\x08" + bytes([seq])
    return b"\x3a" + bytes([len(inner)]) + inner


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--port", default="COM9")
    ap.add_argument("--file", required=True, help="segment blob (.htg/.conf)")
    ap.add_argument("--segment", type=int, default=0)
    args = ap.parse_args()

    with open(args.file, "rb") as f:
        data = f.read()
    src_sha = hashlib.sha256(data).hexdigest()
    print("source %s: %d bytes sha256=%s" % (os.path.basename(args.file),
                                              len(data), src_sha[:16]), flush=True)

    print("opening %s @ 921600 8N1" % args.port, flush=True)
    ser = serial.Serial(port=args.port, baudrate=921600, bytesize=8,
                        parity="N", stopbits=1, timeout=0.05, write_timeout=2)
    rx = bytearray()

    def tx(payload: bytes):
        ser.write(build_frame(payload))
        ser.flush()

    def pump(seconds: float):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            chunk = ser.read(4096)
            if chunk:
                rx.extend(chunk)
            else:
                time.sleep(0.01)

    def collect_frames():
        nonlocal rx
        frames, rest = parse_frames(bytes(rx))
        rx = bytearray(rest)
        return frames

    def resp_fields(payload: bytes):
        for fnum, kind, val in walk_pb(payload):
            if kind == "bytes":
                yield fnum, list(walk_pb(val))

    try:
        ser.write(b"\x00")
        ser.flush()
        tx(ping_payload(41))
        pump(1.0)
        pong = any(status == "valid" and any(f == 4 for f, _ in resp_fields(dec[12:]))
                   for status, dec in collect_frames())
        print("sanity ping: %s" % ("pong" if pong else "NO PONG - aborting"), flush=True)
        if not pong:
            return 1

        # --- write ---
        tx(write_cmd(args.segment, data))
        pump(2.0)
        wrote = False
        for status, dec in collect_frames():
            if status != "valid":
                continue
            for fnum, sub in resp_fields(dec[12:]):
                if fnum != FIELD_WRITE_CONFIG:
                    continue
                wrote = True
                result = None
                for f2, k2, v2 in sub:
                    if f2 == 1:
                        result = v2
                print("writeConfiguration: result=%s (%s)"
                      % (result, RESULT.get(result, "?%s" % result)), flush=True)
        if not wrote:
            print("writeConfiguration: NO RESPONSE", flush=True)
            return 1

        # --- read back ---
        tx(read_cmd(args.segment))
        pump(1.5)
        rb = None
        for status, dec in collect_frames():
            if status != "valid":
                continue
            for fnum, sub in resp_fields(dec[12:]):
                if fnum != FIELD_READ_CONFIG:
                    continue
                for f2, k2, v2 in sub:
                    if f2 == 3:
                        rb = v2
        if rb is None:
            print("readback: NO DATA", flush=True)
            return 1
        rb_sha = hashlib.sha256(rb).hexdigest()
        print("readback: %d bytes sha256=%s" % (len(rb), rb_sha[:16]), flush=True)
        print("MATCH" if rb == data else "MISMATCH", flush=True)
        return 0 if rb == data else 1
    except serial.SerialException as e:
        print("SERIAL ERROR: %s" % e, flush=True)
        return 1
    finally:
        ser.close()


if __name__ == "__main__":
    sys.exit(main())
