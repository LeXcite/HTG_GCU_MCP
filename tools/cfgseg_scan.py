"""cfgseg_scan.py - read-only sweep of ReadConfiguration segments (field 151).

Reads segments 0..MAXSEG from the unit one by one and reports, per segment:
CommandResult, echoed segment, data length, sha256 and a hex head. Every
non-empty data blob is saved to a stamp directory under the repo's
captures/ directory (created on demand) so the
raw segment bytes can be compared later (dead-unit "as is" capture).

Safety: ReadConfigurationReq only reads; EraseConfiguration (152) and
WriteConfiguration (150) are never sent. Link-only operation, no KL30
needed (Rule #5).

Usage:
    python -u cfgseg_scan.py [--port COM6] [--max-seg 15]
"""
import argparse
import datetime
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
                        pb_varint, pb_varint_field, pb_bytes_field)

# enum CommandResult (data/schema_proto.txt lines 3-19)
RESULT = {0: "ok", 1: "flashWriteError", 2: "flashEraseError", 3: "verifyError",
          4: "certificateError", 5: "commandDecodeError", 6: "contentDecodeError",
          7: "aesKeyError", 8: "aesPublicKeyError", 9: "aesPrivateKeyError",
          10: "aesNotInitializedError", 11: "aesDecryptError",
          50: "memoryError", 100: "fatalError", 101: "notSupported"}

# segment names from the web bundle enum n5 (main.dart.js ~19535)
SEGNAME = {0: "Configuration", 1: "Dynamic adaptation backup",
           2: "Dynamic adaptation", 3: "Valve adaptation",
           4: "Transmission configuration", 5: "Static adaptation"}


def read_cfg(seg: int) -> bytes:
    inner = pb_varint_field(1, seg)  # ReadConfigurationReq{segment}
    return pb_varint_field(1, 1) + pb_bytes_field(151, inner)


def ping_payload(seq: int) -> bytes:
    inner = b"\x08" + pb_varint(seq)
    return b"\x3a" + bytes([len(inner)]) + inner


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--port", default="COM6")
    ap.add_argument("--max-seg", type=int, default=15)
    args = ap.parse_args()

    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    cap_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "..", "captures", "cfgseg_%s" % stamp)
    cap_dir = os.path.normpath(cap_dir)
    os.makedirs(cap_dir, exist_ok=True)

    print("opening %s @ 921600 8N1 (write_timeout=2)" % args.port, flush=True)
    # write_timeout: a stalled device must raise, never block the sweep forever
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
        """Yield (field, subwalk) for top-level Response fields."""
        for fnum, kind, val in walk_pb(payload):
            if kind == "bytes":
                yield fnum, list(walk_pb(val))

    try:
        ser.write(b"\x00")
        ser.flush()

        tx(ping_payload(40))
        pump(1.0)
        pong = False
        for status, dec in collect_frames():
            if status == "valid" and any(f == 4 for f, _ in resp_fields(dec[12:])):
                pong = True
        print("sanity ping: %s" % ("pong received" if pong else "NO PONG - aborting"),
              flush=True)
        if not pong:
            return 1

        for seg in range(args.max_seg + 1):
            try:
                tx(read_cfg(seg))
            except serial.SerialException as e:
                print("seg %2d: WRITE FAILED: %s - aborting sweep" % (seg, e), flush=True)
                return 1
            pump(1.2)
            name = SEGNAME.get(seg, "?")
            answered = False
            for status, dec in collect_frames():
                if status != "valid":
                    continue
                for fnum, sub in resp_fields(dec[12:]):
                    if fnum != 151:
                        continue
                    answered = True
                    result = segment = None
                    data = None
                    for f2, k2, v2 in sub:
                        if f2 == 1:
                            result = v2
                        elif f2 == 2:
                            segment = v2
                        elif f2 == 3:
                            data = v2
                    rname = RESULT.get(result, "?%s" % result)
                    sname = SEGNAME.get(segment, "?%s" % segment)
                    if data is None:
                        print("seg %2d (%s): result=%s segment=%s data=<absent>"
                              % (seg, name, rname, segment), flush=True)
                    else:
                        path = os.path.join(cap_dir, "seg%02d.bin" % seg)
                        with open(path, "wb") as f:
                            f.write(data)
                        print("seg %2d (%s): result=%s segment=%s data=%d bytes "
                              "sha256=%s saved=%s head=%s"
                              % (seg, name, rname, segment, len(data),
                                 hashlib.sha256(data).hexdigest()[:16],
                                 os.path.basename(path), hexs(data[:24])), flush=True)
            if not answered:
                print("seg %2d (%s): NO RESPONSE" % (seg, name), flush=True)

        print("sweep done; captures in %s" % cap_dir, flush=True)
    except serial.SerialException as e:
        print("SERIAL ERROR: %s" % e, flush=True)
        return 1
    finally:
        ser.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())