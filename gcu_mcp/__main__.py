"""Entry point: python -m gcu_mcp --port COM6

Starts the MCP server on stdio. The serial link is opened LAZILY by
default: the server starts disconnected and the agent calls port_connect
(explicit port control, night task 07.12) - so the port stays free for the
native GUI or another process while the server idles. --auto-connect
restores the old eager behaviour (open at startup, exit 1 on failure).

--port is mandatory (no silent default: connecting to the wrong port is a
real risk when several devices enumerate). Single port owner rule
(PLAN_AND_SECURITY.md safeguard 4) applies at connect time: a busy port
makes port_connect fail with the transport's friendly message.
"""
import argparse
import datetime
import os
import sys

from gcu_mcp import faulttable, server, transport

MCP_ROOT = server.MCP_ROOT


def main() -> int:
    ap = argparse.ArgumentParser(prog="gcu_mcp", description=__doc__)
    ap.add_argument("--port", required=True,
                    help="serial port, e.g. COM6 (mandatory, no default)")
    ap.add_argument("--baudrate", type=int, default=transport.DEFAULT_BAUD)
    ap.add_argument("--journal", default=None,
                    help="journal file (default: captures/journal_<stamp>.log)")
    ap.add_argument("--backup-dir", default=None,
                    help="backup directory for write_config (default: "
                          "captures/config_backups)")
    ap.add_argument("--allow-destructive", action="store_true",
                    help="permit the erase-family commands (fields 152/162) "
                          "through raw_exchange and erase_config; each call "
                          "still needs confirm=true (policy decision 07.12)")
    ap.add_argument("--allow-crash-risk", action="store_true",
                    help="permit the crash-risk tuner fields (120/121/123/"
                          "130/132/134) through raw_exchange; each call "
                          "still needs confirm=true. pidTunerStart (120) "
                          "crashed the bench unit on fw 512.256.0 (07.12) - "
                          "only for deliberate probing on a bench unit")
    ap.add_argument("--allow-any-unit", action="store_true",
                    help="permit state-changing operations (write_config / "
                          "erase_config / raw_exchange non-read-only fields) "
                          "on ANY connected unit, not just the approved "
                          "bench-unit serial(s). Without this flag the "
                          "in-car unit and unknown identities are read-only")
    ap.add_argument("--auto-connect", action="store_true",
                    help="open the port at startup (old eager behaviour); "
                          "without this flag the server starts disconnected "
                          "and the agent calls port_connect")
    args = ap.parse_args()

    journal_path = args.journal
    if journal_path is None:
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        journal_path = os.path.join(MCP_ROOT, "captures",
                                    "journal_%s.log" % stamp)
    journal_path = os.path.normpath(journal_path)
    journal_dir = os.path.dirname(journal_path)
    if journal_dir:
        os.makedirs(journal_dir, exist_ok=True)

    fault_text = server.read_text_file(server.FAULTS_FILE,
                                       "fault table missing")
    fault_table = faulttable.parse_fault_table(fault_text)

    link = transport.GcuLink(args.port, baudrate=args.baudrate,
                              journal_path=journal_path)
    if args.auto_connect:
        try:
            link.open()
        except transport.LinkError as e:
            print("gcu_mcp: %s" % e, file=sys.stderr)
            return 1
        print("gcu_mcp: link open on %s, journal %s, fault table %d entries"
              % (args.port, journal_path, len(fault_table)), file=sys.stderr)
    else:
        print("gcu_mcp: starting DISCONNECTED on %s (journal %s, fault table "
              "%d entries) - call port_connect"
              % (args.port, journal_path, len(fault_table)), file=sys.stderr)

    srv = server.build_server(link, fault_table=fault_table,
                              backup_dir=args.backup_dir,
                              allow_destructive=args.allow_destructive,
                              allow_crash_risk=args.allow_crash_risk,
                              allow_any_unit=args.allow_any_unit)
    try:
        srv.run(transport="stdio")
    finally:
        link.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
