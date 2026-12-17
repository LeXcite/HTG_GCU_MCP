"""MCP server: tools and resources over the GCU link.

PLAN_AND_SECURITY.md sections 3 (tools) and 4 (safeguards). Scope: the
read-only planes confirmed on the wire 06.12 (identity, faults, logger,
config read), the guarded write/erase tools, explicit port control
(port_connect/port_disconnect/port_status - the server starts
DISCONNECTED), the CAN candump capture plane, unit reset, and the
universal gated escape hatch raw_exchange (policy 07.12: erase family
under --allow-destructive + confirm + Rule-#2 pre-read backup;
firmware/key-exchange plane absent for good).

Deferred (documented, not forgotten):
- write_calibration: WriteCalibrationReq{data} has no verified wire
  format yet; add after a wire verification (commands.py docstring).
- curated tools for the runtime/tuner/CAN/scope planes: reachable today
  through raw_exchange, promoted to curated tools as each plane gets
  wire verification (roadmap in PLAN_AND_SECURITY.md section 9).
- .proto codegen for semantic config decoding (PLAN step 2); configdecode
  gives the structural dump until then.

Command policy lives in commands.py: COMMAND_BLACKLIST (never),
DESTRUCTIVE_FIELDS (gated), READ_ONLY_FIELDS (no confirm).
"""
import functools
import hashlib
import os

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from gcu_mcp import __version__, commands, configdecode, pb, safeguards, transport
from gcu_mcp.server_instructions import GCU_INSTRUCTIONS

HERE = os.path.dirname(os.path.abspath(__file__))
MCP_ROOT = os.path.normpath(os.path.join(HERE, ".."))
OPCODES_FILE = os.path.join(MCP_ROOT, "data", "opcodes.md")
PROTOCOL_FILE = os.path.join(MCP_ROOT, "PROTOCOL_GCU.md")
# Fault-code table (rule #4): the vendored data/faults.txt ships with the
# repo and wins; the docs mirror in the private research tree (the parent
# directory) is the fallback. read_text_file() degrades to a placeholder
# when neither exists, so a missing table never breaks the server.
DATA_FAULTS_FILE = os.path.join(MCP_ROOT, "data", "faults.txt")
MIRROR_FAULTS_FILE = os.path.normpath(
    os.path.join(MCP_ROOT, "..", "out", "docs_mirror", "text", "faults.txt"))


def resolve_faults_file():
    """First existing fault-table path: the vendored copy, else the mirror."""
    if os.path.exists(DATA_FAULTS_FILE):
        return DATA_FAULTS_FILE
    return MIRROR_FAULTS_FILE


FAULTS_FILE = resolve_faults_file()
DEFAULT_BACKUP_DIR = os.path.join(MCP_ROOT, "captures", "config_backups")

READ_ONLY = ToolAnnotations(read_only_hint=True)
DESTRUCTIVE = ToolAnnotations(destructive_hint=True)


def read_text_file(path: str, missing_note: str) -> str:
    """Read a documentation file; on OSError return a placeholder note
    instead of raising (a missing resource must not break the server)."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return "(file not available: %s - %s)" % (path, missing_note)


class GcuTools:
    """Tool implementations over a GcuLink (or any object with the same
    exchange/ping/transaction interface - tests use a scripted fake)."""

    # Hard cap for segments() even with force=True: a huge max_segment would
    # mean hours of 1.5 s exchanges in one worker thread. The confirmed map
    # is 0..12 (segment 13 confirmed hanging, BENCH_DEAD_UNIT 15.3); 32 is
    # headroom, not a promise.
    MAX_SEGMENT_CAP = 32

    # reset() expects no answer (the unit reboots); this is the deadline
    # for that silence before the tool reports the expected-reboot outcome.
    RESET_TIMEOUT = 2.0
    # candump_read() default frame cap (the buffer itself is far larger)
    CANDUMP_READ_LIMIT_DEFAULT = 256

    def __init__(self, link, fault_table=None, backup_dir=None,
                 allow_destructive=False, allow_crash_risk=False,
                 allow_any_unit=False):
        self.link = link
        self.fault_table = fault_table or {}
        self.backup_dir = backup_dir or DEFAULT_BACKUP_DIR
        # erase family (152/162) is reachable only when the operator
        # started the server with --allow-destructive (decision 07.12)
        self.allow_destructive = allow_destructive
        # crash-risk tuner fields (120/121/123/130/132/134) need this flag
        # AND confirm - pidTunerStart crashed the bench unit 07.12
        self.allow_crash_risk = allow_crash_risk
        # state-changing operations are approved for the bench unit serial
        # only; --allow-any-unit lifts that for deliberate in-car work
        self.allow_any_unit = allow_any_unit

    # ---- unit-protection guards (07.12, after the bench-unit crash) ----------

    def _assert_not_crash_risk(self, field):
        """Refuse a crash-risk field unless the server was started with
        --allow-crash-risk. confirm=true is NOT enough: an autonomous agent
        must not reach a vector that crashed the unit (pidTunerStart 120,
        fw 512.256.0, 07.12) with a flag it can set itself."""
        if field in commands.CRASH_RISK_FIELDS and not self.allow_crash_risk:
            raise safeguards.GuardError(
                "field %d is crash-risk (tuner family - pidTunerStart 120 "
                "crashed the bench unit on fw 512.256.0, 07.12): the server "
                "was started without --allow-crash-risk; confirm=true alone "
                "is not enough" % field)

    def _assert_unit_writes_allowed(self):
        """Refuse state-changing operations on a unit that is not an
        approved bench unit (USB serial allowlist, commands.BENCH_UNIT_
        SERIALS). The in-car unit and unknown identities are read-only by
        default; --allow-any-unit overrides. Read-only tools never call
        this, so the in-car shakedown (wave 3) keeps working."""
        if self.allow_any_unit:
            return
        serial = getattr(self.link, "unit_serial", None)
        if serial in commands.BENCH_UNIT_SERIALS:
            return
        if serial is None:
            raise safeguards.GuardError(
                "refusing state-changing operation: unit identity unknown "
                "(no USB serial reported at open) - cannot verify this is "
                "an approved bench unit; restart the server with "
                "--allow-any-unit if you are certain")
        raise safeguards.GuardError(
            "refusing state-changing operation on unit %s: only the bench "
            "unit(s) %s are approved for flash writes and raw "
            "state-changing fields - the in-car unit is read-only unless "
            "the server was started with --allow-any-unit"
            % (serial, ", ".join(sorted(commands.BENCH_UNIT_SERIALS))))

    # ---- connection guard (explicit port control) ----------------------------

    def _is_open(self) -> bool:
        """One semantics for link state everywhere (review 07.12 M9): a
        fake link without is_open counts as connected (legacy
        compatibility of the guard); the real GcuLink always reports."""
        return bool(getattr(self.link, "is_open", True))

    def _require_connected(self) -> None:
        """Refuse a wire call while the link is closed, with the hint that
        fixes it. Policy checks (confirm/blacklist/destructive gate) run
        BEFORE this guard in every tool, so refusals stay deterministic
        regardless of link state.
        """
        if not self._is_open():
            raise safeguards.GuardError(
                "port not connected: call port_connect first (port %s)"
                % getattr(self.link, "port", "?"))

    def port_status(self):
        """Link state; works while disconnected (no wire involved).
        unit_serial is the USB serial of the connected unit (None while
        disconnected or unreported) - the identity the state-changing
        guards check against the bench-unit allowlist."""
        return {"port": getattr(self.link, "port", None),
                "baudrate": getattr(self.link, "baudrate", None),
                "connected": self._is_open(),
                "unit_serial": getattr(self.link, "unit_serial", None),
                "journal": getattr(self.link, "journal_path", None)}

    def port_connect(self, port=None):
        """Open the serial link. Idempotent: connecting again reports
        already_connected instead of raising. A failed open (busy port,
        missing device) propagates as LinkError with the friendly message
        from the transport.

        port: optional new COM number (review 07.12 M8). The unit
        re-enumerates on a DIFFERENT port after a crash or reset (observed
        COM6 -> COM7 -> COM6 on 07.12); passing the re-discovered port
        follows it without a server restart. Refused while the link is
        open on another port - port_disconnect first.
        """
        current = getattr(self.link, "port", None)
        if port is not None and port != current:
            if self._is_open():
                raise safeguards.GuardError(
                    "port_connect(%s): the link is open on %s - call "
                    "port_disconnect first" % (port, current))
            self.link.port = port
        if self._is_open():
            return {"connected": True, "already_connected": True,
                    "port": getattr(self.link, "port", None),
                    "unit_serial": getattr(self.link, "unit_serial", None)}
        try:
            self.link.open()
        except transport.LinkError as e:
            if "already open" in str(e):
                # lost the open() race against a concurrent worker: that
                # is idempotent success, not an error (review 07.12 M9)
                return {"connected": True, "already_connected": True,
                        "port": getattr(self.link, "port", None),
                        "unit_serial": getattr(self.link, "unit_serial",
                                               None)}
            raise
        return {"connected": True, "already_connected": False,
                "port": getattr(self.link, "port", None),
                "unit_serial": getattr(self.link, "unit_serial", None),
                "note": "link open, sync byte sent; ping to verify the unit"}

    def port_disconnect(self):
        """Close the serial link, freeing the port for the native GUI or
        another process (single port owner). Idempotent."""
        was = self._is_open()
        self.link.close()
        return {"connected": False, "was_connected": was,
                "port": getattr(self.link, "port", None),
                "note": "port freed; candump buffer (if any) stays readable"}

    # ---- identity / faults -------------------------------------------------

    def ping(self):
        self._require_connected()
        seq = self.link.ping()
        # "ok" is client convenience: failures arrive as exceptions, so this
        # key is always True when the tool returns at all.
        return {"ok": True, "seq": seq}

    def info(self):
        self._require_connected()
        out = {"firmware": None, "device_id": None, "notes": []}
        try:
            fw = commands.decode_response(
                self.link.exchange(commands.get_firmware_id(),
                                   note="getFirmwareId"))
            if fw["kind"] == "firmwareId":
                out["firmware"] = {"major": fw.get("major"),
                                   "minor": fw.get("minor"),
                                   "build": fw.get("build"),
                                   "version": fw.get("version"),
                                   "version_loader": fw.get("version_loader")}
            else:
                out["notes"].append("getFirmwareId: unexpected response "
                                    "kind=%s" % fw["kind"])
        except transport.LinkWriteTimeout as e:
            out["notes"].append("getFirmwareId: %s" % e)
        except transport.LinkTimeout:
            out["notes"].append("getFirmwareId: no answer")
        except transport.LinkError as e:
            out["notes"].append("getFirmwareId: %s" % e)
        try:
            did = commands.decode_response(
                self.link.exchange(commands.get_device_id(),
                                   note="getDeviceId"))
            if did["kind"] == "deviceId":
                out["device_id"] = {"mcu_id": did.get("mcu_id"),
                                    "qspi_flash_id": did.get("qspi_flash_id"),
                                    "storage_id": did.get("storage_id")}
            else:
                out["notes"].append("getDeviceId: unexpected response kind=%s"
                                    % did["kind"])
        except transport.LinkWriteTimeout as e:
            out["notes"].append("getDeviceId: %s" % e)
        except transport.LinkTimeout:
            out["notes"].append("getDeviceId: no answer (silent on the dead "
                                "unit - PROTOCOL_GCU 5.3)")
        except transport.LinkError as e:
            out["notes"].append("getDeviceId: %s" % e)
        return out

    def faults(self):
        self._require_connected()
        cnt = commands.decode_response(
            self.link.exchange(commands.fault_get_fault_count(),
                               note="faultGetFaultCount"))
        lst = commands.decode_response(
            self.link.exchange(commands.fault_get_faults(),
                               note="faultGetFaults"))
        faults = []
        for item in lst.get("faults", []):
            entry = dict(item)
            desc = self.fault_table.get((item.get("category"),
                                         item.get("fault_id")))
            if desc:
                entry["description"] = desc["name"]
                entry["advice"] = desc.get("advice", "")
            faults.append(entry)
        return {"active_fault_count": cnt.get("active_fault_count", 0),
                "inactive_fault_count": cnt.get("inactive_fault_count", 0),
                "faults": faults}

    # ---- runtime handles (wave 2, wire-verified 07.12) -----------------------

    def fault_clean(self, confirm=False):
        safeguards.require_confirm(confirm, "fault_clean")
        safeguards.assert_not_blacklisted(commands.FIELD_FAULT_CLEAN)
        self._require_connected()
        resp = commands.decode_response(
            self.link.exchange(commands.fault_clean(), note="faultClean"))
        return {"cleared": resp.get("kind") == "faultClean",
                "kind": resp.get("kind")}

    def virtual_input_set(self, virtual_input_id, confirm=False):
        safeguards.require_confirm(confirm, "virtual_input_set")
        safeguards.assert_not_blacklisted(commands.FIELD_VIRTUAL_INPUT_SET)
        self._require_connected()
        resp = commands.decode_response(
            self.link.exchange(
                commands.virtual_input_set(virtual_input_id),
                note="virtualInputSet id=%d" % virtual_input_id))
        return {"virtual_input_id": resp.get("virtual_input_id"),
                "echo_ok": (resp.get("kind") == "virtualInputSet"
                            and resp.get("virtual_input_id") == virtual_input_id),
                "kind": resp.get("kind")}

    def io_tuner_set_input_param(self, input_id, param_id=0, confirm=False):
        safeguards.require_confirm(confirm, "io_tuner_set_input_param")
        safeguards.assert_not_blacklisted(commands.FIELD_IOTUNER_SET)
        self._require_connected()
        resp = commands.decode_response(
            self.link.exchange(
                commands.io_tuner_set_input_param(input_id, param_id),
                note="ioTunerSetInputParam input=%d param=%d" % (input_id,
                                                                 param_id)))
        status = resp.get("status")
        if status is None:
            status_name = "no status in response"
        else:
            status_name = commands.IOTUNER_STATUS_NAMES.get(status, "unknown")
        return {"input_id": resp.get("input_id", input_id),
                "param_id": resp.get("param_id", param_id),
                "status": status,
                "status_name": status_name,
                "accepted": (resp.get("kind") == "ioTunerSetInputParam"
                             and status == 0),
                "kind": resp.get("kind")}

    # ---- CAN candump plane (wave 2; schema-derived 07.12, live probe 6.8) ----

    def candump_start(self, confirm=False):
        """Start the CAN capture (field 15). The unit then streams candump
        frames, which the transport captures instead of answering requests
        (a candump frame is never mistaken for a reply)."""
        safeguards.require_confirm(confirm, "candump_start")
        safeguards.assert_not_blacklisted(commands.FIELD_CANDUMP_START)
        self._require_connected()
        resp = commands.decode_response(
            self.link.exchange(commands.candump_start(), note="candumpStart"))
        return {"started": resp.get("kind") == "candumpStart",
                "kind": resp.get("kind"),
                "note": "unit streams candump frames; read with candump_read, "
                        "stop with candump_stop"}

    def candump_stop(self, confirm=False):
        """Stop the CAN capture (field 16). Frames captured so far stay in
        the buffer until cleared."""
        safeguards.require_confirm(confirm, "candump_stop")
        safeguards.assert_not_blacklisted(commands.FIELD_CANDUMP_STOP)
        self._require_connected()
        resp = commands.decode_response(
            self.link.exchange(commands.candump_stop(), note="candumpStop"))
        return {"stopped": resp.get("kind") == "candumpStop",
                "kind": resp.get("kind")}

    def candump_read(self, limit=CANDUMP_READ_LIMIT_DEFAULT, clear=False):
        """Return captured candump frames (newest last). A local buffer read:
        no wire involved, works while the port is disconnected. `limit` caps
        the returned frames (count reports the total; limit=0 returns no
        frames); clear=True empties the buffer after reading."""
        if limit < 0:
            # frames[-limit:] with a negative limit would silently distort
            # the selection (review 07.12 M6)
            raise ValueError("limit must be >= 0, got %d" % limit)
        frames, dropped = self.link.candump_frames(clear=clear)
        shown = frames[-limit:] if limit else []
        return {"count": len(frames), "dropped": dropped, "cleared": clear,
                "frames": [commands.decode_candump(f) for f in shown]}

    # ---- unit reset (wave 2; live-verified 07.12, PROTOCOL_GCU 6.6) ----------

    def reset(self, confirm=False):
        """Reboot the unit (field 9). Wire-verified: the unit restarts
        (~48 s re-enumeration) and does NOT answer - LinkTimeout is the
        expected outcome, reported as reboot_expected instead of raising.
        Configuration survives a reset byte-identical (verified 07.12).
        After the reboot: wait ~60 s, port_disconnect + port_connect, ping.
        """
        safeguards.require_confirm(confirm, "reset")
        safeguards.assert_not_blacklisted(commands.FIELD_RESET)
        self._require_connected()
        try:
            resp = commands.decode_response(
                self.link.exchange(commands.reset(),
                                   note="reset (unit reboots, no answer "
                                        "expected)",
                                   timeout=self.RESET_TIMEOUT))
        except transport.LinkWriteTimeout:
            # review 07.12 HIGH-1: the WRITE itself failed - the command
            # may never have reached the unit, so claiming a reboot here
            # would be a false success. Propagate.
            raise
        except (transport.LinkTimeout, transport.LinkGone) as e:
            # both families are the expected reboot outcome: silence while
            # polling, or the unit vanishing from the USB bus mid-read
            return {"sent": True, "reboot_expected": True,
                    "silence": type(e).__name__,
                    "note": "no answer / port gone - expected: the unit "
                            "reboots (~48 s re-enumeration, PROTOCOL_GCU "
                            "6.6). Wait ~60 s, then port_disconnect + "
                            "port_connect (pass the re-discovered port if "
                            "the COM number changed) and ping."}
        return {"sent": True, "reboot_expected": True, "response": resp,
                "note": "unit answered instead of staying silent; see "
                        "response, then port_disconnect + port_connect"}

    # ---- Rule #2 pre-read/backup (shared by every destructive path) ----------

    def _preread_and_backup(self, segment, allow_erased, note):
        """Rule #2, mechanical, for destructive operations (review 07.12
        M3): read the segment, verify it is a real readConfiguration blob,
        save the pre-op copy, report its integrity.

        allow_erased=True tolerates the 8x0xFF erased signature (erasing an
        already-erased segment needs no backup); allow_erased=False refuses
        it (write_backup would reject an 8-byte blob anyway). A CRC-bad
        blob is still backed up - preserving the damage is the point - but
        crc_ok=False is reported. Must run inside link.transaction().
        Returns a dict of backup_* keys for the caller's result.
        """
        cur = commands.decode_response(
            self.link.exchange(commands.read_config(segment), note=note))
        if cur.get("kind") != "readConfiguration":
            raise safeguards.GuardError(
                "aborted: pre-read returned kind=%s, not readConfiguration - "
                "cannot verify what we are about to destroy (Rule #2)"
                % cur.get("kind"))
        data = cur.get("data")
        if data is None:
            raise safeguards.GuardError(
                "aborted: pre-read returned no data (Rule #2)")
        if data == safeguards.ERASED_BLOB:
            if not allow_erased:
                raise safeguards.GuardError(
                    "aborted: the segment is an 8-byte erased blob - not a "
                    "backup of anything (Rule #2)")
            return {"backup": None,
                    "backup_note": ("segment already erased (8 x 0xFF); "
                                    "nothing to back up"),
                    "backup_crc_ok": None, "backup_sha256": None}
        chk = commands.check_segment_blob(data)
        path = safeguards.write_backup(self.backup_dir, segment, data)
        return {"backup": path, "backup_note": None,
                "backup_crc_ok": chk["crc_ok"],
                "backup_sha256": hashlib.sha256(data).hexdigest()}

    # ---- configuration erase (destructive family, gated) ----------------------

    def erase_config(self, segment, confirm=False):
        """EraseConfiguration (field 152): ERASE a configuration segment.

        Gates: --allow-destructive at server start AND confirm=True (policy
        07.12), same as raw_exchange for the erase family. Rule #2 spirit:
        the segment is pre-read inside one transaction; a real blob is backed
        up before erasing, an already-erased 8x0xFF segment needs no backup,
        and a failed or foreign pre-read aborts the erase. After erasing, the
        segment is read back and the erased state reported.
        """
        if segment < 0:
            raise ValueError("segment must be >= 0, got %d" % segment)
        if not self.allow_destructive:
            raise safeguards.GuardError(
                "erase_config is destructive (erase family): the server was "
                "started without --allow-destructive")
        safeguards.require_confirm(confirm, "erase_config")
        safeguards.assert_not_blacklisted(commands.FIELD_ERASE_CONFIG)
        self._require_connected()
        self._assert_unit_writes_allowed()
        with self.link.transaction():
            try:
                backup_info = self._preread_and_backup(
                    segment, allow_erased=True,
                    note="erase pre-read segment=%d" % segment)
            except transport.LinkWriteTimeout as e:
                raise safeguards.GuardError(
                    "erase aborted: pre-read write failed (%s) - cannot "
                    "verify what is being erased (Rule #2)" % e) from e
            except transport.LinkTimeout as e:
                raise safeguards.GuardError(
                    "erase aborted: pre-read got no answer (%s) - cannot "
                    "verify what is being erased (Rule #2)" % e) from e
            resp = commands.decode_response(
                self.link.exchange(commands.erase_config(segment),
                                   note="eraseConfiguration segment=%d"
                                        % segment))
            rb = commands.decode_response(
                self.link.exchange(commands.read_config(segment),
                                   note="erase readback segment=%d" % segment))
        # a foreign response kind carries no trustworthy result (review
        # 07.12 L13): report the kind instead of a defaulted "ok"
        kind_ok = resp.get("kind") == "eraseConfiguration"
        result = resp.get("result", 0) if kind_ok else None
        result_name = (commands.RESULT_NAMES.get(result, "unknown") if kind_ok
                       else "no eraseConfiguration response (kind=%s)"
                            % resp.get("kind"))
        rb_data = rb.get("data")
        out = {"segment": segment,
               "result": result,
               "result_name": result_name,
               "erased": bool(kind_ok and result == 0),
               "readback_length": len(rb_data) if rb_data is not None else 0,
               "readback_all_ff": (rb_data is not None
                                   and all(b == 0xFF for b in rb_data))}
        out.update(backup_info)
        return out

    # ---- datalogger ---------------------------------------------------------

    def logger_start(self, inputs, mode="active"):
        # commands.logger_start validates the ids (single source of truth)
        inputs = list(inputs)
        if mode not in ("active", "passive"):
            # review 07.12 L17: silently coercing an unknown mode to
            # active would log the wrong thing without saying so
            raise ValueError(
                "mode must be 'active' or 'passive', got %r" % (mode,))
        mode_val = 1 if mode == "passive" else 0
        self._require_connected()
        commands.decode_response(
            self.link.exchange(commands.logger_start(inputs, mode=mode_val),
                               note="loggerStart inputs=%s mode=%s"
                                    % (list(inputs), mode)))
        return {"started": True, "inputs": list(inputs), "mode": mode}

    def logger_stop(self):
        self._require_connected()
        commands.decode_response(
            self.link.exchange(commands.logger_stop(), note="loggerStop"))
        return {"stopped": True}

    def logger_get(self):
        self._require_connected()
        out = commands.decode_response(
            self.link.exchange(commands.logger_get_data(), note="loggerGetData"))
        return {"seq_no": out.get("seq_no", 0),
                "data": out.get("data", []),
                "timestamp": out.get("timestamp", 0)}

    # ---- configuration plane -------------------------------------------------

    def read_config(self, segment=0):
        self._require_connected()
        resp = commands.decode_response(
            self.link.exchange(commands.read_config(segment),
                               note="readConfiguration segment=%d" % segment))
        data = resp.get("data")
        if data is None:
            return {"segment": segment, "result": resp.get("result", 0),
                    "length": 0, "error": "no data in response"}
        chk = commands.check_segment_blob(data)
        out = {"segment": segment, "result": resp.get("result", 0),
               "length": len(data),
               "sha256": hashlib.sha256(data).hexdigest(),
               "crc_ok": chk["crc_ok"], "body_len": chk["body_len"],
               "head_hex": data[:32].hex(" "), "data_hex": data.hex(" ")}
        if chk["error"]:
            # e.g. "declared length does not fit" / "trailing bytes" - the
            # blob is structurally wrong, crc_ok alone would not say why
            out["error"] = chk["error"]
        return out

    def segments(self, max_segment=7, force=False):
        if max_segment < 0:
            raise ValueError("max_segment must be >= 0, got %d" % max_segment)
        if max_segment > self.MAX_SEGMENT_CAP:
            raise ValueError(
                "max_segment %d exceeds the hard cap %d"
                % (max_segment, self.MAX_SEGMENT_CAP))
        if max_segment > 7 and not force:
            raise ValueError(
                "segment 13 is a confirmed hang point on the dead unit "
                "(BENCH_DEAD_UNIT 15.3); sweeping >= 8 is refused as a "
                "precaution - pass force=True to override")
        self._require_connected()
        entries = []
        for seg in range(max_segment + 1):
            entry = {"segment": seg}
            try:
                resp = commands.decode_response(
                    self.link.exchange(commands.read_config(seg),
                                       note="readConfiguration segment=%d" % seg,
                                       timeout=1.5))
                data = resp.get("data")
                if data is None:
                    entry.update(status="no_data",
                                 result=resp.get("result", 0))
                else:
                    chk = commands.check_segment_blob(data)
                    entry.update(
                        status="ok" if chk["ok"] else "crc_bad",
                        length=len(data),
                        sha256=hashlib.sha256(data).hexdigest()[:16],
                        head_hex=data[:8].hex(" "))
                    if chk["error"]:
                        entry["error"] = chk["error"]
            except transport.LinkWriteTimeout as e:
                entry.update(status="error", error=str(e))
            except transport.LinkTimeout:
                entry.update(status="no_response")
            except transport.LinkError as e:
                entry.update(status="error", error=str(e))
            entries.append(entry)
        return {"segments": entries,
                "warning": "segment 13 is a confirmed hang point on the dead "
                           "unit; sweeping >= 8 without force is refused"}

    def write_config(self, segment, data_hex, confirm=False):
        safeguards.require_confirm(confirm, "write_config")
        safeguards.assert_not_blacklisted(commands.FIELD_WRITE_CONFIG)
        self._require_connected()
        # identity guard AFTER the connection guard: the serial is only
        # known once the link is open; disconnected -> the port_connect
        # hint is the actionable refusal
        self._assert_unit_writes_allowed()
        # commands.write_config validates the segment (single source)
        data = bytes.fromhex(data_hex)
        if not data:
            raise safeguards.GuardError(
                "write refused: empty data - nothing to write")
        # One lock for the whole backup-read -> write -> read-back sequence:
        # a concurrent tool call must not interleave with it (HIGH-3).
        with self.link.transaction():
            backup_info = self._preread_and_backup(
                segment, allow_erased=False,
                note="backup read segment=%d" % segment)
            resp = commands.decode_response(
                self.link.exchange(commands.write_config(segment, data),
                                   note="writeConfiguration segment=%d bytes=%d"
                                        % (segment, len(data))))
            rb = commands.decode_response(
                self.link.exchange(commands.read_config(segment),
                                   note="readback segment=%d" % segment))
        written = (resp.get("kind") == "writeConfiguration"
                   and resp.get("result", 0) == 0)
        # readback_echo compares the read-back BLOB with the raw bytes we
        # sent - they are only equal if the unit echoes the payload verbatim
        # (raw-vs-blob on the wire is an OPEN question, commands.write_config
        # docstring), so this is an observation, not a guarantee. kind/result
        # of the read-back are reported so a foreign frame is visible.
        out = {"written": written,
               "result": resp.get("result", 0),
               "result_name": commands.RESULT_NAMES.get(resp.get("result", 0),
                                                        "unknown"),
               "readback_echo": rb.get("data") == data,
               "readback_kind": rb.get("kind"),
               "readback_result": rb.get("result")}
        out.update(backup_info)
        return out

    # ---- universal access (gated) -------------------------------------------

    def raw_exchange(self, field, payload_hex, confirm=False):
        """Send any Command oneof field; the universal escape hatch.

        Policy (PLAN_AND_SECURITY.md section 3, decisions 07.12):
        - COMMAND_BLACKLIST (firmware/key-exchange plane): never reachable;
        - CRASH_RISK_FIELDS (tuner set-family, 120/121/123/130/132/134):
          needs --allow-crash-risk at server start AND confirm=True - the
          bench-unit crash lesson (pidTunerStart 120), confirm alone is
          NOT enough;
        - DESTRUCTIVE_FIELDS (erase family): needs --allow-destructive at
          server start AND confirm=True;
        - state-changing fields: confirm=True AND the unit-identity guard
          (bench-unit serial allowlist; --allow-any-unit overrides);
        - READ_ONLY_FIELDS: pass without confirm, on ANY unit (the in-car
          read-only shakedown keeps working).
        The transport adds a second wall: it refuses blacklisted fields on
        every exchange, curated or not (strict scan, review HIGH-2).

        Erase-family Rule #2 (review 07.12 M4): field 152 is pre-read and
        backed up here too - the escape hatch must not be an easier way to
        destroy a segment than the curated erase_config tool. Field 162
        (calibrationErase) is the documented exception: the firmware
        exposes no read plane for calibration data, so no backup is
        possible; the gate (flag + confirm) is its only wall.
        """
        if field < 2:
            raise ValueError("command field must be >= 2, got %d" % field)
        safeguards.assert_not_blacklisted(field)
        self._assert_not_crash_risk(field)
        if field in commands.DESTRUCTIVE_FIELDS:
            if not self.allow_destructive:
                raise safeguards.GuardError(
                    "field %d is destructive (erase family): the server was "
                    "started without --allow-destructive" % field)
            safeguards.require_confirm(
                confirm, "raw_exchange field %d (destructive)" % field)
        elif field not in commands.READ_ONLY_FIELDS:
            safeguards.require_confirm(
                confirm, "raw_exchange field %d (state-changing)" % field)
        self._require_connected()
        if field not in commands.READ_ONLY_FIELDS:
            # identity guard AFTER the connection guard (the serial is only
            # known once the link is open; disconnected -> the port_connect
            # hint is the actionable refusal). Read-only fields pass on ANY
            # unit - the in-car shakedown (wave 3) keeps working.
            self._assert_unit_writes_allowed()
        data = bytes.fromhex(payload_hex)
        if field == commands.FIELD_ERASE_CONFIG:
            # Rule #2 wall for the raw erase path: validate the payload,
            # extract the target segment (proto3 default 0 when omitted),
            # pre-read + back it up, then send the user's bytes verbatim.
            try:
                pb.walk_pb_strict(data)
            except ValueError as e:
                raise safeguards.GuardError(
                    "raw_exchange(152) refused: malformed "
                    "EraseConfigurationReq (%s)" % e)
            segment = 0
            for fnum, kind, val in pb.walk_pb_strict(data):
                if fnum == 1 and kind == "varint":
                    segment = val
            with self.link.transaction():
                backup_info = self._preread_and_backup(
                    segment, allow_erased=True,
                    note="raw erase pre-read segment=%d" % segment)
                resp_payload = self.link.exchange(
                    commands.raw_command(field, data),
                    note="raw_exchange field=%d bytes=%d (segment %d, "
                         "pre-backed-up)" % (field, len(data), segment))
            out = commands.decode_response(resp_payload)
            out["raw_hex"] = resp_payload.hex(" ")
            out.update(backup_info)
            return out
        resp_payload = self.link.exchange(
            commands.raw_command(field, data),
            note="raw_exchange field=%d bytes=%d" % (field, len(data)))
        out = commands.decode_response(resp_payload)
        out["raw_hex"] = resp_payload.hex(" ")
        return out

    def decode_config(self, segment=0):
        """read_config + structural protobuf dump of the segment body.

        Structural means field numbers, varints and ASCII inference - the
        AI-readable middle ground between raw hex and the semantic .proto
        decode that waits for PLAN step 2.
        """
        self._require_connected()
        resp = commands.decode_response(
            self.link.exchange(commands.read_config(segment),
                               note="decode_config segment=%d" % segment))
        data = resp.get("data")
        if data is None:
            return {"segment": segment, "length": 0,
                    "error": "no data in response"}
        try:
            dump = configdecode.dump_segment(data).splitlines()
        except ValueError as e:
            dump = ["(dump refused: %s)" % e]
        return {"segment": segment,
                "length": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "crc_ok": commands.check_segment_blob(data)["crc_ok"],
                "dump": dump}


def _as_tool_error(fn):
    """Translate expected failure families at the MCP boundary.

    The MCP SDK hides the text of any exception that is not a ToolError
    (it logs it as a crash and shows the client only "Error executing
    tool X"), which would blind the agent to why a call was refused.
    The domain families - ValueError (caller input), GuardError (safety
    refusal), LinkError/LinkTimeout (transport) - are deliberate outcomes
    whose reason must reach the caller. Anything else is a real bug and
    stays hidden on the server.
    """
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except (ValueError, safeguards.GuardError, transport.LinkError) as exc:
            raise ToolError(str(exc)) from exc
    return wrapper


def build_server(link, fault_table=None, backup_dir=None,
                 allow_destructive=False, allow_crash_risk=False,
                 allow_any_unit=False) -> MCPServer:
    """Create the MCPServer with all tools and resources registered."""
    tools = GcuTools(link, fault_table=fault_table, backup_dir=backup_dir,
                     allow_destructive=allow_destructive,
                     allow_crash_risk=allow_crash_risk,
                     allow_any_unit=allow_any_unit)
    srv = MCPServer(
        name="gcu-mcp",
        version=__version__,
        instructions=GCU_INSTRUCTIONS,
    )

    @srv.tool(name="ping", description="Ping the unit; returns the echoed seq.",
              annotations=READ_ONLY)
    @_as_tool_error
    def ping():
        return tools.ping()

    @srv.tool(name="info",
              description="GetFirmwareId + GetDeviceId (deviceId may be "
                          "silent on the dead unit; reported as a note).",
              annotations=READ_ONLY)
    @_as_tool_error
    def info():
        return tools.info()

    @srv.tool(name="faults",
              description="FaultGetFaultCount + FaultGetFaults; fault items "
                          "annotated from the docs mirror table.",
              annotations=READ_ONLY)
    @_as_tool_error
    def faults():
        return tools.faults()

    @srv.tool(name="fault_clean",
              description="FaultCleanFaults - clear the unit's latched fault "
                          "memory (wire-verified 07.12: cleared 7 stored "
                          "faults, none re-armed). Requires confirm=True. "
                          "Does not touch configuration; verify with faults "
                          "afterwards.",
              annotations=ToolAnnotations(idempotent_hint=True))
    @_as_tool_error
    def fault_clean(confirm: bool = False):
        return tools.fault_clean(confirm)

    @srv.tool(name="logger_start",
              description="Start the datalogger. inputs: list of input ids "
                          "(GUI default [0..N)); mode: 'active' or 'passive'. "
                          "Changes unit state; pull-based plane - poll with "
                          "logger_get.",
              annotations=ToolAnnotations(idempotent_hint=False))
    @_as_tool_error
    def logger_start(inputs: list, mode: str = "active"):
        return tools.logger_start(inputs, mode)

    @srv.tool(name="logger_stop", description="Stop the datalogger.",
              annotations=ToolAnnotations(idempotent_hint=False))
    @_as_tool_error
    def logger_stop():
        return tools.logger_stop()

    @srv.tool(name="logger_get",
              description="Poll one logger data frame (pull-based plane): "
                          "seq_no, data (one varint per requested input, in "
                          "order), timestamp. Without KL30 values are "
                          "garbage (Rule #5).",
              annotations=READ_ONLY)
    @_as_tool_error
    def logger_get():
        return tools.logger_get()

    @srv.tool(name="read_config",
              description="ReadConfiguration by segment; returns length, "
                          "sha256, vendor-CRC check and hex. Segment 0 = "
                          "Configuration (PROTOCOL_GCU 6.3).",
              annotations=READ_ONLY)
    @_as_tool_error
    def read_config(segment: int = 0):
        return tools.read_config(segment)

    @srv.tool(name="segments",
              description="ReadConfiguration matrix over segments 0..max "
                          "(default 7). Segments >= 8 hung the dead unit - "
                          "force=True to override.",
              annotations=READ_ONLY)
    @_as_tool_error
    def segments(max_segment: int = 7, force: bool = False):
        return tools.segments(max_segment, force)

    @srv.tool(name="write_config",
              description="WriteConfiguration - WRITE OPERATION. Requires "
                          "confirm=True; the server reads the segment first "
                          "and saves a dated backup (Rule #2), refusing "
                          "erased/empty blobs. data_hex = raw bytes to write.",
              annotations=DESTRUCTIVE)
    @_as_tool_error
    def write_config(segment: int, data_hex: str, confirm: bool = False):
        return tools.write_config(segment, data_hex, confirm)

    @srv.tool(name="virtual_input_set",
              description="VirtualInputSet - set a virtual input (wire-verified "
                          "07.12: exact id echo). Requires confirm=True. The "
                          "value field is omitted - type17 encoding unknown "
                          "(PROTOCOL_GCU 5.10); plane mechanics only.",
              annotations=ToolAnnotations(idempotent_hint=False))
    @_as_tool_error
    def virtual_input_set(virtual_input_id: int, confirm: bool = False):
        return tools.virtual_input_set(virtual_input_id, confirm)

    @srv.tool(name="io_tuner_set_input_param",
              description="IoTunerSetInputParam - set one io-tuner input "
                          "parameter (wire-verified 07.12; InputSetStatus "
                          "enum decoded). Requires confirm=True. Value field "
                          "omitted (type17 unknown, PROTOCOL_GCU 5.10). "
                          "Caveat: for inputs 1..16 the firmware answers Ok "
                          "even for garbage paramIds - accepted=True does "
                          "not prove the write was applied (PROTOCOL_GCU "
                          "5.11). Valid inputId range on fw 512.256.0: 0..19.",
              annotations=ToolAnnotations(idempotent_hint=False))
    @_as_tool_error
    def io_tuner_set_input_param(input_id: int, param_id: int = 0,
                                 confirm: bool = False):
        return tools.io_tuner_set_input_param(input_id, param_id, confirm)

    @srv.tool(name="port_connect",
              description="Open the serial link. The server starts DISCONNECTED "
                          "by default (the port stays free for the native GUI "
                          "or another process); call this before any wire tool. "
                          "Idempotent: connecting again reports "
                          "already_connected. port: optional NEW COM number - "
                          "the unit re-enumerates on a different port after a "
                          "crash or reset (observed COM6->COM7->COM6); pass "
                          "the re-discovered port to follow it (refused while "
                          "open on another port - port_disconnect first). A "
                          "busy/missing port fails with the transport's "
                          "friendly message.",
              annotations=ToolAnnotations(idempotent_hint=True))
    @_as_tool_error
    def port_connect(port: str | None = None):
        return tools.port_connect(port)

    @srv.tool(name="port_disconnect",
              description="Close the serial link, freeing the port for other "
                          "owners (native GUI, another process). Idempotent. "
                          "The candump buffer (if any) stays readable.",
              annotations=ToolAnnotations(idempotent_hint=True))
    @_as_tool_error
    def port_disconnect():
        return tools.port_disconnect()

    @srv.tool(name="port_status",
              description="Link state: port, baudrate, connected flag, journal "
                          "path. Works while disconnected.",
              annotations=READ_ONLY)
    @_as_tool_error
    def port_status():
        return tools.port_status()

    @srv.tool(name="candump_start",
              description="CandumpStart (field 15) - begin the CAN capture; the "
                          "unit then streams candump frames. Requires "
                          "confirm=True. Captured frames are routed to the "
                          "buffer (never mistaken for replies); read them with "
                          "candump_read, stop with candump_stop.",
              annotations=ToolAnnotations(idempotent_hint=False))
    @_as_tool_error
    def candump_start(confirm: bool = False):
        return tools.candump_start(confirm)

    @srv.tool(name="candump_stop",
              description="CandumpStop (field 16) - stop the CAN capture. "
                          "Requires confirm=True. Captured frames stay in the "
                          "buffer until cleared.",
              annotations=ToolAnnotations(idempotent_hint=False))
    @_as_tool_error
    def candump_stop(confirm: bool = False):
        return tools.candump_stop(confirm)

    @srv.tool(name="candump_read",
              description="Return captured candump frames (newest last): "
                          "can_id, timestamp, msg_id, is_extended/is_fd/is_brs, "
                          "data hex. Local buffer read - no wire, works while "
                          "disconnected. limit (default 256) caps the returned "
                          "frames; count reports the total; dropped counts "
                          "ring-buffer overflows; clear=True empties the "
                          "buffer after reading.",
              annotations=READ_ONLY)
    @_as_tool_error
    def candump_read(limit: int = 256, clear: bool = False):
        return tools.candump_read(limit, clear)

    @srv.tool(name="reset",
              description="Reset (field 9) - REBOOT the unit. Requires "
                          "confirm=True. Wire-verified 07.12 (PROTOCOL_GCU "
                          "6.6): the unit restarts (~48 s re-enumeration) and "
                          "does NOT answer - a timeout is the expected "
                          "outcome (reported as reboot_expected). Configuration "
                          "survives byte-identical. After the reboot: wait "
                          "~60 s, then port_disconnect + port_connect, ping.",
              annotations=DESTRUCTIVE)
    @_as_tool_error
    def reset(confirm: bool = False):
        return tools.reset(confirm)

    @srv.tool(name="erase_config",
              description="EraseConfiguration (field 152) - ERASE a "
                          "configuration segment. Destructive family: needs "
                          "the server started with --allow-destructive AND "
                          "confirm=True. Rule #2 spirit: pre-reads the segment "
                          "and backs it up first (an already-erased 8x0xFF "
                          "segment needs no backup; a failed pre-read aborts), "
                          "then erases and reads back. Wire-verified 07.12 "
                          "(journal_eraseprobe).",
              annotations=DESTRUCTIVE)
    @_as_tool_error
    def erase_config(segment: int, confirm: bool = False):
        return tools.erase_config(segment, confirm)

    @srv.tool(name="raw_exchange",
              description="Universal access: send ANY Command oneof field "
                          "(field number + inner payload hex; see "
                          "gcu://opcodes and data/schema_proto.txt). "
                          "Read-only fields (ping, ids, logger_get, "
                          "read_config, faults, scope...) pass without "
                          "confirm; state-changing fields need confirm=true; "
                          "erase family additionally needs the server to run "
                          "with --allow-destructive. Field 152 "
                          "(eraseConfiguration) is pre-read and backed up "
                          "here too (Rule #2); field 162 (calibrationErase) "
                          "is the exception - the firmware has no read plane "
                          "for calibration data, so its gate (flag+confirm) "
                          "is the only wall. The firmware/key-exchange "
                          "plane is unreachable by design.")
    @_as_tool_error
    def raw_exchange(field: int, payload_hex: str = "", confirm: bool = False):
        return tools.raw_exchange(field, payload_hex, confirm)

    @srv.tool(name="decode_config",
              description="read_config + structural protobuf dump of the "
                          "segment body: field numbers, varints, ASCII "
                          "inference (e.g. \"14: str(8) 'Freq_In2'\"). "
                          "Semantic named-field decode waits for the .proto "
                          "step.",
              annotations=READ_ONLY)
    @_as_tool_error
    def decode_config(segment: int = 0):
        return tools.decode_config(segment)

    @srv.resource("gcu://opcodes", name="Opcode table",
                  description="Command/Response opcode quick reference "
                              "(data/opcodes.md)", mime_type="text/markdown")
    def res_opcodes():
        return read_text_file(OPCODES_FILE, "data/opcodes.md missing")

    @srv.resource("gcu://faults", name="Fault code table",
                  description="Fault codes from the local docs mirror "
                              "(out/docs_mirror/text/faults.txt, Rule #4)",
                  mime_type="text/plain")
    def res_faults():
        return read_text_file(FAULTS_FILE, "fault table missing")

    @srv.resource("gcu://protocol", name="GCU protocol spec",
                  description="PROTOCOL_GCU.md - the confirmed wire spec",
                  mime_type="text/markdown")
    def res_protocol():
        return read_text_file(PROTOCOL_FILE, "PROTOCOL_GCU.md missing")

    return srv