"""cobs_probe.py - wire probe for the GCU direct UART link.

Framing reverse-engineered from the vendor's datalogger binary (REA/Ghidra
12.1.4 decompile of ComPort::open / buildCobsFramedPacket / dataAvaliableCobs /
encodeCobs / crc32c_*, 2026-12-06; evidence in evidence/).

ComPort::open branches on VID/PID. For 0x04D8:0xE4C0..E4C3 (the GCU) and
0x0451:0xBEEF it uses COBS framing at 921600 baud, 8N1.

TX frame (buildCobsFramedPacket @0x433a60):
    COBS( 02 00 <len u16 LE> <crc32c(payload) u32 LE>
          <crc32c(header[0..7]) u32 LE> <payload> ) 00

RX frame (CobsFrameAssembler::append + dataAvaliableCobs @0x430a80):
    stream split on 0x00; each segment COBS-decoded (copy code-1 bytes;
    insert 0x00 between groups when code != 0xFF and more bytes remain);
    decoded = 12-byte header + payload; unit discards unless
    size >= 12, size == len + 12, len <= 0x8000, hdr[0] != 0,
    crc32c(hdr[0..7]) == hdr[8..11], crc32c(payload) == hdr[4..7].

crc32c = Castagnoli: init 0xFFFFFFFF, reflected poly 0x82F63B78, final ~crc
(crc32c_init/update/final @0x433e50..70).

Usage:
    python cobs_probe.py --selftest
    python cobs_probe.py [--port COM6] [--listen 2.0] [--out DIR]
    python cobs_probe.py --logger [--port COM6] [--out DIR]

The --logger scenario probes the datalogger plane (Command fields 100/101/102).
Payload shapes come from the decompile of CommandsSender::sendLoggerStart
(@0x42d460: version=1, req=100, vector -> inputs field 2, bool -> mode field 3,
frequency field 1 left unset), sendLoggerDataRequest (@0x42d6e0: req=102, empty)
and sendLoggerStop (@0x42d7c0: req=101, empty); DataLoggerApp::
on_startLogging_clicked (@0x418ba0) builds inputs = [0..N), mode=active.
"""
import argparse
import datetime
import os
import random
import sys
import time

try:
    import serial
except ImportError:
    print("pyserial is required")
    sys.exit(2)

# ---------------------------------------------------------------- crc32c

def _make_crc_table():
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
        table.append(crc)
    return table


CRC_TABLE = _make_crc_table()


def crc32c(data: bytes, crc: int = 0xFFFFFFFF) -> int:
    for b in data:
        crc = (crc >> 8) ^ CRC_TABLE[(crc ^ b) & 0xFF]
    return crc ^ 0xFFFFFFFF


# ---------------------------------------------------------------- COBS

def cobs_encode(data: bytes) -> bytes:
    """COBS encode, faithful to encodeCobs @0x433780 (0xFF escape at 254)."""
    n = len(data)
    out = bytearray(n + n // 254 + 2)
    end = 1  # slot 0 reserved for the first code byte
    write_idx = 1
    code_slot = 0
    code = 1

    def put(i, v):
        nonlocal end
        out[i] = v
        if i + 1 > end:
            end = i + 1

    for b in data:
        if b == 0:
            put(code_slot, code)
            next_w = write_idx + 1
            code = 1
            code_slot = write_idx
            write_idx = next_w
        else:
            code = (code + 1) & 0xFF
            put(write_idx, b)
            next_w = write_idx + 1
            if code == 0xFF:
                # group reached 254 bytes: emit FF code, start a new group
                put(code_slot, 0xFF)
                next_w = write_idx + 2
                write_idx = write_idx + 1
                code = 1
                code_slot = write_idx
                write_idx = next_w
            else:
                write_idx = next_w
    put(code_slot, code)
    return bytes(out[:end])


def cobs_decode(segment: bytes):
    """COBS decode one 0x00-delimited segment; None if malformed.

    Mirrors the inline decoder in dataAvaliableCobs: implicit 0x00 is
    inserted between groups only (code != 0xFF and more bytes remain).
    """
    out = bytearray()
    i = 0
    n = len(segment)
    while i < n:
        code = segment[i]
        i += 1
        if code == 0:
            return None
        cnt = code - 1
        if i + cnt > n:
            return None
        out.extend(segment[i:i + cnt])
        i += cnt
        if code != 0xFF and i < n:
            out.append(0)
    return bytes(out)


# ---------------------------------------------------------------- frames

HEADER_MAGIC = b"\x02\x00"


def build_frame(payload: bytes) -> bytes:
    if len(payload) > 0x8000:
        raise ValueError("payload too long")
    crc_a = crc32c(payload)
    hdr8 = HEADER_MAGIC + len(payload).to_bytes(2, "little") + crc_a.to_bytes(4, "little")
    crc_b = crc32c(hdr8)
    inner = hdr8 + crc_b.to_bytes(4, "little") + payload
    return cobs_encode(inner) + b"\x00"


def parse_frames(buf: bytes):
    """Split a raw stream on 0x00, decode and validate frames.

    Returns (list of (status, decoded_or_raw), remainder).
    status: 'valid' | 'badcrc' | 'short' | 'decode_err'
    """
    frames = []
    while True:
        idx = buf.find(0)
        if idx < 0:
            break
        seg = buf[:idx]
        buf = buf[idx + 1:]
        dec = cobs_decode(seg)
        if dec is None:
            frames.append(("decode_err", seg))
            continue
        if len(dec) < 12:
            frames.append(("short", dec))
            continue
        ln = int.from_bytes(dec[2:4], "little")
        crc_a = int.from_bytes(dec[4:8], "little")
        crc_b = int.from_bytes(dec[8:12], "little")
        ok = (
            dec[0] != 0
            and ln <= 0x8000
            and len(dec) == ln + 12
            and crc32c(dec[:8]) == crc_b
            and crc32c(dec[12:12 + ln]) == crc_a
        )
        frames.append(("valid" if ok else "badcrc", dec))
    return frames, buf


# ---------------------------------------------------------------- protobuf

def pb_varint(value: int) -> bytes:
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def pb_key(field: int, wire_type: int) -> bytes:
    return pb_varint((field << 3) | wire_type)


def pb_varint_field(field: int, value: int) -> bytes:
    return pb_key(field, 0) + pb_varint(value)


def pb_bytes_field(field: int, value: bytes) -> bytes:
    return pb_key(field, 2) + pb_varint(len(value)) + value


def pb_packed_u32(field: int, values) -> bytes:
    values = list(values)
    if not values:
        return b""  # real protobuf omits empty packed fields
    inner = b"".join(pb_varint(v) for v in values)
    return pb_bytes_field(field, inner)


def pb_unpacked_u32(field: int, values) -> bytes:
    return b"".join(pb_varint_field(field, v) for v in values)


def logger_start_payload(inputs, mode: int = 0, packed: bool = True,
                         frequency=None) -> bytes:
    """Command{version=1, loggerStart=DataloggerStart{...}}.

    Native GUI (on_startLogging_clicked @0x418ba0 -> sendLoggerStart @0x42d460):
    inputs = [0..N), mode = active(0), frequency field left unset.
    """
    inner = b""
    if frequency is not None:
        inner += pb_varint_field(1, frequency)
    inner += (pb_packed_u32 if packed else pb_unpacked_u32)(2, inputs)
    if mode:
        inner += pb_varint_field(3, mode)
    return pb_varint_field(1, 1) + pb_bytes_field(100, inner)


def logger_data_req_payload() -> bytes:
    """Command{version=1, loggerGetData=DataloggerDataReq{}} (empty submessage)."""
    return pb_varint_field(1, 1) + pb_bytes_field(102, b"")


def logger_stop_payload() -> bytes:
    """Command{version=1, loggerStop=DataloggerStop{}} (empty submessage)."""
    return pb_varint_field(1, 1) + pb_bytes_field(101, b"")


def walk_pb(data: bytes):
    """Minimal protobuf walker. Returns list of (field, kind, value)."""
    fields = []
    i = 0
    n = len(data)
    while i < n:
        key = 0
        shift = 0
        while i < n:
            b = data[i]
            i += 1
            key |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                break
        fnum = key >> 3
        wt = key & 7
        try:
            if wt == 0:
                val = 0
                shift = 0
                while i < n:
                    b = data[i]
                    i += 1
                    val |= (b & 0x7F) << shift
                    shift += 7
                    if not b & 0x80:
                        break
                fields.append((fnum, "varint", val))
            elif wt == 2:
                ln = 0
                shift = 0
                while i < n:
                    b = data[i]
                    i += 1
                    ln |= (b & 0x7F) << shift
                    shift += 7
                    if not b & 0x80:
                        break
                fields.append((fnum, "bytes", data[i:i + ln]))
                i += ln
            elif wt == 5:
                fields.append((fnum, "fixed32", data[i:i + 4]))
                i += 4
            elif wt == 1:
                fields.append((fnum, "fixed64", data[i:i + 8]))
                i += 8
            else:
                fields.append((fnum, "wt%d" % wt, None))
                break
        except IndexError:
            fields.append((fnum, "truncated", None))
            break
    return fields


# ---------------------------------------------------------------- probe

def hexs(data: bytes) -> str:
    return data.hex(" ")


def run_probe(port_name: str, listen_s: float, out_dir: str) -> int:
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    cap_path = os.path.join(out_dir, "cobs_probe_%s.bin" % stamp)

    # Command payloads (protobuf, field numbers verified from the web bundle
    # enums and sendPing/sendGetIds decompiles).
    def ping_payload(seq: int) -> bytes:
        # Command{ req oneof case 7: ping = Ping{ seqNo field 1 varint } }
        inner = b"\x08" + bytes([seq]) if seq < 128 else b"\x08" + seq.to_bytes(
            (seq.bit_length() + 6) // 7, "little")
        return b"\x3a" + bytes([len(inner)]) + inner

    def ping_versioned(seq: int) -> bytes:
        # same with Command.version = 1 (field 1 varint) prefixed
        return b"\x08\x01" + ping_payload(seq)

    def getids_payload() -> bytes:
        # Command{ req oneof case 50: getDeviceId = GetDeviceId{} }
        return b"\x92\x03\x00"

    def getids_versioned() -> bytes:
        return b"\x08\x01\x92\x03\x00"

    variants = [
        ("getDeviceId as first command", getids_payload()),
        ("getFirmwareId (field 51)", b"\x9a\x03\x00"),
        ("getFirmwareId versioned", b"\x08\x01\x9a\x03\x00"),
        ("ping seq=10 sanity", ping_payload(10)),
        ("faultGetFaultCount (field 170)", b"\xd2\x0a\x00"),
        ("getDeviceId again", getids_payload()),
    ]

    print("opening %s @ %d 8N1" % (port_name, 921600))
    ser = serial.Serial(port=port_name, baudrate=921600, bytesize=8,
                        parity="N", stopbits=1, timeout=0.05)
    rx_all = bytearray()
    tx_log = []

    def pump(deadline: float):
        while time.monotonic() < deadline:
            chunk = ser.read(4096)
            if chunk:
                rx_all.extend(chunk)
                print("  RX %d bytes: %s" % (len(chunk), hexs(chunk[:256])))
            else:
                time.sleep(0.01)

    def report(tag: str):
        frames, rest = parse_frames(bytes(rx_all))
        if frames:
            print("  [%s] %d frame(s) from stream:" % (tag, len(frames)))
            for status, dec in frames:
                print("    %s: %s" % (status, hexs(dec[:160])))
                if status == "valid":
                    for fnum, kind, val in walk_pb(dec[12:]):
                        if kind == "bytes":
                            print("      field %d (%s): %s" % (fnum, kind, hexs(val[:80])))
                        else:
                            print("      field %d (%s): %r" % (fnum, kind, val))
        else:
            print("  [%s] no 0x00-delimited frames yet" % tag)

    try:
        # sync byte on open, like ComPort::open does for COBS mode
        ser.write(b"\x00")
        ser.flush()
        print("wrote sync 0x00; passive listen %.1fs" % listen_s)
        pump(time.monotonic() + listen_s)
        report("passive")

        for name, payload in variants:
            frame = build_frame(payload)
            tx_log.append((name, frame))
            print("TX %s\n   frame: %s" % (name, hexs(frame)))
            ser.write(frame)
            ser.flush()
            pump(time.monotonic() + 1.5)
            report(name)

        print("final passive listen 2.0s")
        pump(time.monotonic() + 2.0)
        report("final")

        print("total RX: %d bytes" % len(rx_all))
    finally:
        ser.close()
        with open(cap_path, "wb") as f:
            f.write(bytes(rx_all))
        with open(os.path.join(out_dir, "cobs_probe_%s.txthex" % stamp), "w",
                  encoding="utf-8", newline="\n") as f:
            f.write("port=%s listen=%.1f total_rx=%d\n" % (port_name, listen_s, len(rx_all)))
            for name, frame in tx_log:
                f.write("TX %s: %s\n" % (name, hexs(frame)))
            f.write("RX hex:\n")
            for i in range(0, len(rx_all), 32):
                f.write("%08x  %s\n" % (i, hexs(rx_all[i:i + 32])))
        print("capture saved: %s" % cap_path)
    return 0


# ---------------------------------------------------------------- logger scenario

# Response (RX) oneof field numbers -> name, for readable reports.
RESPONSE_FIELDS = {
    1: "version", 2: "fatalError", 3: "result", 4: "pong", 5: "publicKey",
    10: "keyExchange", 15: "candumpStart", 16: "candumpStop", 17: "candump",
    50: "deviceId", 51: "firmwareId", 100: "loggerStarted", 101: "loggerStopped",
    102: "loggerData", 110: "virtualInputOverride", 111: "virtualInputSet",
    150: "writeConfiguration", 151: "readConfiguration", 152: "eraseConfiguration",
    155: "writeCalibration", 170: "faultGetFaultCount", 171: "faultGetFaults",
    172: "faultCleanFaults", 200: "ioTunerSetInputParam", 220: "scopeData",
    250: "isoTpSendMessage", 251: "isoTpResp",
}

# DataloggerDataResp inner fields.
DATA_RESP_FIELDS = {1: "seqNo", 2: "data[]", 3: "timestamp"}


def describe_payload(payload: bytes, indent: str = "      ") -> None:
    """Walk a Response payload and print fields with names, 2 levels deep."""
    for fnum, kind, val in walk_pb(payload):
        name = RESPONSE_FIELDS.get(fnum, "?")
        if kind == "bytes":
            print("%sfield %d %s (%s): %s" % (indent, fnum, name, kind, hexs(val[:96])))
            if fnum == 102:  # DataloggerDataResp{seqNo=1, data=2[], timestamp=3}
                for f2, k2, v2 in walk_pb(val):
                    n2 = DATA_RESP_FIELDS.get(f2, "?")
                    if k2 == "bytes":
                        print("%s  .%d %s (%s): %s" % (indent, f2, n2, k2, hexs(v2[:96])))
                        try:
                            for f3, k3, v3 in walk_pb(v2):
                                print("%s    .%d.%d (%s): %r" % (indent, f2, f3, k3, v3))
                        except Exception:
                            pass
                    else:
                        print("%s  .%d %s (%s): %r" % (indent, f2, n2, k2, v2))
        else:
            print("%sfield %d %s (%s): %r" % (indent, fnum, name, kind, val))


def run_logger_probe(port_name: str, out_dir: str) -> int:
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    cap_path = os.path.join(out_dir, "cobs_logger_%s.bin" % stamp)

    # Scenario: sanity ping; start (packed, then unpacked fallback); poll data
    # twice; stop. Waits are generous: without KL30 the logger may stream
    # zeros (Rule #5) or stay silent - both are answers about the plane.
    steps = [
        ("ping seq=20 sanity", None, 1.5),
        ("loggerStart inputs=[0,1,2,3] packed mode=active",
         logger_start_payload([0, 1, 2, 3], mode=0, packed=True), 3.0),
        ("loggerStart inputs=[0,1,2,3] unpacked (fallback)",
         logger_start_payload([0, 1, 2, 3], mode=0, packed=False), 2.0),
        ("loggerStart inputs=[0..63] packed (GUI default width)",
         logger_start_payload(range(64), mode=0, packed=True), 2.0),
        ("loggerGetData #1", logger_data_req_payload(), 3.0),
        ("loggerGetData #2", logger_data_req_payload(), 2.0),
        ("loggerStop", logger_stop_payload(), 2.0),
        ("final passive listen (spontaneous stream?)", None, 3.0),
    ]

    def ping_payload(seq: int) -> bytes:
        inner = b"\x08" + pb_varint(seq)
        return b"\x3a" + bytes([len(inner)]) + inner

    print("opening %s @ %d 8N1" % (port_name, 921600))
    ser = serial.Serial(port=port_name, baudrate=921600, bytesize=8,
                        parity="N", stopbits=1, timeout=0.05)
    rx_all = bytearray()
    tx_log = []

    def pump(deadline: float):
        while time.monotonic() < deadline:
            chunk = ser.read(4096)
            if chunk:
                rx_all.extend(chunk)
                print("  RX %d bytes: %s" % (len(chunk), hexs(chunk[:256])))
            else:
                time.sleep(0.01)

    def report(tag: str):
        frames, rest = parse_frames(bytes(rx_all))
        if frames:
            print("  [%s] %d frame(s) from stream:" % (tag, len(frames)))
            for status, dec in frames:
                print("    %s: %s" % (status, hexs(dec[:160])))
                if status == "valid":
                    describe_payload(dec[12:])
        else:
            print("  [%s] no 0x00-delimited frames yet" % tag)

    try:
        ser.write(b"\x00")
        ser.flush()
        print("wrote sync 0x00; logger scenario")
        for name, payload, wait in steps:
            if payload is None:
                if "ping" in name:
                    payload = ping_payload(20)
                else:
                    print("== %s" % name)
                    pump(time.monotonic() + wait)
                    report(name)
                    continue
            frame = build_frame(payload)
            tx_log.append((name, frame))
            print("== TX %s\n   frame: %s" % (name, hexs(frame)))
            ser.write(frame)
            ser.flush()
            pump(time.monotonic() + wait)
            report(name)

        print("total RX: %d bytes" % len(rx_all))
    finally:
        ser.close()
        with open(cap_path, "wb") as f:
            f.write(bytes(rx_all))
        with open(os.path.join(out_dir, "cobs_logger_%s.txthex" % stamp), "w",
                  encoding="utf-8", newline="\n") as f:
            f.write("port=%s scenario=logger total_rx=%d\n" % (port_name, len(rx_all)))
            for name, frame in tx_log:
                f.write("TX %s: %s\n" % (name, hexs(frame)))
            f.write("RX hex:\n")
            for i in range(0, len(rx_all), 32):
                f.write("%08x  %s\n" % (i, hexs(rx_all[i:i + 32])))
        print("capture saved: %s" % cap_path)
    return 0


def selftest():
    fails = 0

    def check(name, got, want):
        nonlocal fails
        ok = got == want
        print("%-52s %s" % (name, "OK" if ok else "FAIL got=%r want=%r" % (got, want)))
        if not ok:
            fails += 1

    check("crc32c('123456789')", hex(crc32c(b"123456789")), "0xe3069283")
    check("cobs_encode(A 00 B)", hexs(cobs_encode(b"\x41\x00\x42")), "02 41 02 42")
    check("cobs_encode(empty)", hexs(cobs_encode(b"")), "01")
    check("cobs_encode(00)", hexs(cobs_encode(b"\x00")), "01 01")
    check("cobs_encode(00 00)", hexs(cobs_encode(b"\x00\x00")), "01 01 01")
    # 254-byte group -> FF escape + final empty-group code (as the binary does)
    big = b"\x41" * 254
    enc = cobs_encode(big)
    check("cobs_encode(254xA) len", len(enc), 256)
    check("cobs_encode(254xA) code", enc[0], 0xFF)
    check("cobs_encode(254xA) last code", enc[-1], 0x01)
    check("cobs_encode(254xA) roundtrip", cobs_decode(enc), big)
    # roundtrip on random data with zeros
    rnd = random.Random(1234)
    for trial in range(200):
        data = bytes(rnd.choice((0, rnd.randrange(1, 256))) for _ in range(rnd.randrange(0, 600)))
        if cobs_decode(cobs_encode(data)) != data:
            check("cobs roundtrip trial %d" % trial, "mismatch", "match")
            break
    else:
        check("cobs roundtrip x200 random", "match", "match")
    # frame build/parse roundtrip
    payload = b"\x3a\x02\x08\x01"
    frame = build_frame(payload)
    frames, rest = parse_frames(frame + b"\xff\xfe")
    check("frame roundtrip status", frames[0][0], "valid")
    check("frame roundtrip payload", frames[0][1][12:], payload)
    check("frame roundtrip remainder", rest, b"\xff\xfe")
    # known ping frame for the record
    print("Ping(seq=1) wire frame: %s" % hexs(frame))
    # protobuf builders: ping must reproduce the confirmed wire payload 3a 02 08 01
    check("pb ping seq=1", hexs(pb_bytes_field(7, pb_varint_field(1, 1))), "3a 02 08 01")
    # logger payloads vs hand-computed bytes
    check("pb loggerStart packed [0,1,2,3]",
          hexs(logger_start_payload([0, 1, 2, 3])), "08 01 a2 06 06 12 04 00 01 02 03")
    check("pb loggerStart unpacked [0,1]",
          hexs(logger_start_payload([0, 1], packed=False)), "08 01 a2 06 04 10 00 10 01")
    check("pb loggerStart mode=passive",
          hexs(logger_start_payload([], mode=1)), "08 01 a2 06 02 18 01")
    check("pb loggerStart frequency=100",
          hexs(logger_start_payload([], frequency=100)), "08 01 a2 06 02 08 64")
    check("pb loggerDataReq", hexs(logger_data_req_payload()), "08 01 b2 06 00")
    check("pb loggerStop", hexs(logger_stop_payload()), "08 01 aa 06 00")
    print("selftest: %s" % ("PASS" if fails == 0 else "FAIL (%d)" % fails))
    return 1 if fails else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--logger", action="store_true",
                    help="run the datalogger-plane scenario instead of the basic probe")
    ap.add_argument("--port", default="COM6")
    ap.add_argument("--listen", type=float, default=2.0)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    if args.selftest:
        sys.exit(selftest())
    out_dir = args.out or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "captures")
    out_dir = os.path.normpath(out_dir)
    os.makedirs(out_dir, exist_ok=True)
    if args.logger:
        sys.exit(run_logger_probe(args.port, out_dir))
    sys.exit(run_probe(args.port, args.listen, out_dir))


if __name__ == "__main__":
    main()
