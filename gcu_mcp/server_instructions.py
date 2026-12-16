"""Server instructions returned to MCP clients (OpenCode MCP client).

Kept in a separate file so the tool descriptions in server.py can stay
terse and the behavioral contract lives in one editable place.
"""

GCU_INSTRUCTIONS = """\
GCU direct-link tools over the verified COBS/921600 8N1 protocol (spec:
gcu://protocol resource, PROTOCOL_GCU.md). The unit is a car gearbox control
unit on a serial port; only one process may hold the port at a time.

Operating rules for the agent:
1. The server starts DISCONNECTED. Call port_connect before any wire tool;
   port_status shows the state; port_disconnect frees the port for the
   native GUI or another process. Wire tools refuse with a hint while
   disconnected - that refusal is normal, not a bug.
2. Read-only by default. ping/info/faults/logger_get/read_config/segments/
   port_status/candump_read are safe. logger_start/stop and candump_start/
   stop change unit state.
3. write_config is a WRITE operation: it requires confirm=true, the server
   first reads the segment and saves a dated backup (refusing erased 8-byte
   blobs), then writes, then reads back. It ALSO requires the connected
   unit to be an approved bench unit (USB serial allowlist - see rule 14).
   Never pass confirm=true unless the user explicitly asked for this write.
4. Segments >= 8 hung the dead bench unit on 06.12. The segments tool
   max_segment=7; do not pass force=true without an explicit user request.
5. Values from logger_get are counts (1024 = 5.00 V) and are meaningless
   without KL30 (12 V) power on the sensor rail; report them as unverified.
6. The firmware/key-exchange plane (fields 2,3,4,5,10) is intentionally
   absent from this server - do not attempt to work around it. The erase
   family (fields 152/162, tool erase_config) requires the server to run
   with --allow-destructive plus confirm=true per call. calibrationStart
   (160) moves outputs: confirm and an explicit user request only.
7. reset (field 9) reboots the unit: it does NOT answer (a timeout is the
   expected outcome) and re-enumerates after ~48 s, possibly on a different
   COM number. Wait ~60 s, then port_disconnect + port_connect(port=<new>)
   and ping. Configuration survives. A WRITE timeout during reset is NOT a
   reboot (the command may never have left) - it propagates as an error.
8. If a call times out, the unit may be hung: a physical USB power cycle is
   required; do not retry in a loop.
9. raw_exchange is the universal escape hatch for commands without a curated
   tool: read-only fields need no confirm (and work on ANY unit),
   state-changing fields need confirm=true AND the unit-identity guard
   (rule 14), the erase family additionally requires the server to run
   with --allow-destructive, the crash-risk tuner family requires
   --allow-crash-risk (rule 10). Field 152 (eraseConfiguration) is pre-read
   and backed up here too (Rule #2); field 162 (calibrationErase) is the
   exception - no read plane exists for calibration data, so the gate is
   its only wall. The firmware/key-exchange plane is unreachable by design
   - do not look for a way around it.
10. Prefer curated tools when they exist (they decode and safeguard); use
    raw_exchange for planes not yet covered (CAN send, calibration) and
    report which fields you used so they can be promoted to curated tools.
    CRASH-RISK WALL: the tuner set-family (fields 120/121/123/130/132/134)
    is refused unless the server was started with --allow-crash-risk -
    confirm=true is NOT enough. pidTunerStart (120) crashed the bench unit
    on fw 512.256.0 (answered pid_count=0, unit vanished 35 ms later, 07.12
    night probe); the mapTuner family is unverified and may behave the
    same. The read-only tuner gets (122/131/133/135-137) are unaffected.
    Do not ask for the flag without an explicit user decision.
11. CAN candump: candump_start begins a capture; the unit streams frames
    into a buffer (they are never mistaken for replies). Read with
    candump_read (works even while disconnected), stop with candump_stop.
    canSendMessage (30) transmits on the bus - explicit user request only.
12. After a crash or reset the unit may re-enumerate on a DIFFERENT COM
    number (observed COM6 -> COM7 -> COM6, 07.12). Re-discover the port
    (VID 0x04D8, PID 0xE4C0..E4C3) and pass it to port_connect(port=...) -
    no server restart needed; a port number is not stable across reboots.
13. Post-crash zombie state is real (07.12 night): after the pidTunerStart
    crash the unit answered ping/info but every flash-plane command timed
    out, and a reset left it hung (sync write timeout) until a physical
    power cycle. ping OK does NOT mean the unit is healthy - verify with
    read_config before trusting a session.
14. UNIT-IDENTITY WALL (added 07.12 after the bench-unit crash): the
    server reads the USB serial at port_connect (reported in port_status /
    port_connect as unit_serial) and state-changing operations (write_config,
    erase_config, raw_exchange non-read-only fields) are APPROVED ONLY for
    the bench unit serial(s) in commands.BENCH_UNIT_SERIALS (the bench
    unit - nothing more to lose). The in-car
    unit (any other serial) and unknown identities are READ-ONLY by
    default; the operator must start the server with --allow-any-unit for
    deliberate in-car work. Read-only tools (ping/info/faults/read_config/
    segments/decode_config/logger_get/candump_read/...) work on ANY unit -
    the in-car shakedown plan is unaffected. Never suggest --allow-any-unit
    to the user; it is their explicit decision at server start.
"""
