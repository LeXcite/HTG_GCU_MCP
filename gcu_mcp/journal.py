"""Append-only TX/RX journal (PLAN_AND_SECURITY.md safeguard 5).

Every command and reply is dumped to a log file so any wire interaction is
verifiable after the fact. One line per event, ISO-8601 timestamp, hex bytes.
"""
import datetime


class Journal:
    def __init__(self, path: str):
        self.path = path
        # long-lived handle by design; closed in close() / __exit__
        self._f = open(path, "a", encoding="utf-8", newline="\n")

    def _write(self, level: str, text: str = "",
               payload: bytes | None = None) -> None:
        ts = datetime.datetime.now().isoformat(timespec="milliseconds")
        line = "%s %-5s" % (ts, level)
        if payload is not None:
            line += " len=%d %s" % (len(payload), payload.hex(" "))
        if text:
            line += (" | " if payload is not None else " ") + text
        self._f.write(line + "\n")
        self._f.flush()

    def tx(self, payload: bytes, note: str = "") -> None:
        self._write("TX", note, payload)

    def rx(self, payload: bytes, note: str = "") -> None:
        self._write("RX", note, payload)

    def anomaly(self, text: str) -> None:
        self._write("ANOM", text)

    def event(self, text: str) -> None:
        self._write("EVENT", text)

    def close(self) -> None:
        try:
            self._f.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False