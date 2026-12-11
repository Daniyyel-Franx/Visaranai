"""Linux auditd events to OCSF parser.

Target schemas:
- EXECVE / SYSCALL execve -> OCSF Process Activity (class_uid 1007) via ocsf.build_process_activity()
- File watch / PATH rule -> OCSF File Activity (class_uid 1001) via ocsf.build_file_activity()

Supports both structured JSON records and raw `/var/log/audit/audit.log` lines
grouped by `msg=audit(timestamp:serial)`.
"""
from __future__ import annotations

import json
import re
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Literal

from .. import ocsf


class AuditdParseError(ValueError):
    """Raised when an auditd record is malformed, truncated, or missing required fields."""
    pass


@dataclass
class AuditdGroupResult:
    status: Literal["parsed", "ignored", "rejected"]
    event: dict[str, Any] | None = None
    reason: str = ""
    raw_lines: list[str] | None = None
    serial: str = ""


_AUDITD_MSG_RE = re.compile(r"msg=audit\((\d+(?:\.\d+)?):(\d+)\)")
_AUDITD_KV_RE = re.compile(r'([A-Za-z0-9_.-]+)=(?:"([^"]*)"|(\S+))')
_HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")

_UNSET_IDS = {"4294967295", "-1", "unset", ""}
_HEX_STRING_FIELDS_BY_TYPE = {
    "EXECVE": {"a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10", "a11", "a12", "a13", "a14", "a15"},
    "PROCTITLE": {"proctitle"},
    "PATH": {"name"},
    "CWD": {"cwd"},
    "SYSCALL": {"comm", "exe", "tty", "key"},
}
# Numeric-looking fields in SYSCALL/PATH that happen to be even-length hex digits must not be ASCII-decoded
_NON_EXEC_IGNORED_TYPES = {
    "EOE",
    "BPRM_FCAPS",
    "USER_ACCT",
    "USER_START",
    "USER_END",
    "USER_AUTH",
    "USER_LOGIN",
    "USER_CMD",
    "CRED_ACQ",
    "CRED_DISP",
    "CRED_REFR",
    "SERVICE_START",
    "SERVICE_STOP",
    "CRYPTO_KEY_USER",
    "CRYPTO_SESSION",
    "CONFIG_CHANGE",
    "LOGIN",
    "DAEMON_START",
    "DAEMON_END",
    "SYSTEM_BOOT",
    "SYSTEM_SHUTDOWN",
    "PROCTITLE",
}


def _decode_auditd_hex(val: str, *, allow_nul: bool = False) -> str:
    """Decode an auditd hex-encoded string if valid UTF-8, else return original."""
    if not val or len(val) % 2 != 0 or not _HEX_RE.match(val):
        return val
    try:
        raw_bytes = bytes.fromhex(val)
        if allow_nul:
            parts = [p.decode("utf-8", errors="replace") for p in raw_bytes.split(b"\x00") if p]
            return " ".join(parts)
        decoded = raw_bytes.decode("utf-8")
        if all(32 <= ord(ch) < 127 or ch in ("\t",) for ch in decoded):
            return decoded
    except Exception:
        pass
    return val


def parse_auditd_kv_line(line: str) -> dict[str, Any]:
    """Parse a single raw `/var/log/audit/audit.log` line into a structured dict.

    Preserves quoted strings verbatim and decodes hex-encoded string values for
    known text fields (EXECVE arguments, PROCTITLE, PATH name, CWD, SYSCALL comm/exe).
    """
    if not isinstance(line, str) or not line.strip():
        raise AuditdParseError("Empty auditd line")

    raw = line.strip()
    m_msg = _AUDITD_MSG_RE.search(raw)
    if not m_msg:
        raise AuditdParseError(f"Auditd line missing msg=audit(ts:serial): '{raw}'")

    ts_epoch, serial = m_msg.group(1), m_msg.group(2)
    rec: dict[str, Any] = {
        "_raw": raw,
        "time": ts_epoch,
        "serial": serial,
    }

    # Determine record type first so hex decoding knows which fields are string vs register
    rec_type = ""
    for k, v_quoted, v_unquoted in _AUDITD_KV_RE.findall(raw):
        if k == "type":
            rec_type = (v_quoted if v_quoted != "" else v_unquoted).upper()
            break
    if not rec_type:
        raise AuditdParseError(f"Auditd line missing 'type=' field: '{raw}'")
    rec["type"] = rec_type

    hex_fields = _HEX_STRING_FIELDS_BY_TYPE.get(rec_type, set())
    for k, v_quoted, v_unquoted in _AUDITD_KV_RE.findall(raw):
        if k in ("type", "msg"):
            continue
        if v_quoted != "" or f'{k}=""' in raw:
            rec[k] = v_quoted
            continue
        val = v_unquoted.rstrip(":")
        if k in hex_fields or (rec_type == "EXECVE" and re.match(r"^a\d+$", k)):
            val = _decode_auditd_hex(val, allow_nul=(k == "proctitle"))
        rec[k] = val

    return rec


def group_auditd_lines(lines: list[str]) -> list[tuple[str, list[dict[str, Any]], list[str]]]:
    """Group raw auditd log lines by (node, audit_timestamp, serial) preserving order.

    Returns a list of (group_key, parsed_records, raw_lines_or_errors).
    """
    groups: OrderedDict[tuple[str, str, str], dict[str, Any]] = OrderedDict()
    errors: list[tuple[str, list[dict[str, Any]], list[str]]] = []

    for idx, line in enumerate(lines, start=1):
        s = line.strip()
        if not s:
            continue
        try:
            rec = parse_auditd_kv_line(s)
        except AuditdParseError as e:
            errors.append((f"line:{idx}", [{"_error": str(e), "_line": idx}], [s]))
            continue

        node = str(rec.get("node") or "")
        gkey = (node, str(rec["time"]), str(rec["serial"]))
        if gkey not in groups:
            groups[gkey] = {"records": [], "raw_lines": []}
        groups[gkey]["records"].append(rec)
        groups[gkey]["raw_lines"].append(s)

    out: list[tuple[str, list[dict[str, Any]], list[str]]] = []
    for (node, ts, serial), bundle in groups.items():
        label = f"{node}:{ts}:{serial}" if node else f"{ts}:{serial}"
        out.append((label, bundle["records"], bundle["raw_lines"]))
    out.extend(errors)
    return out


def _resolve_auditd_user(rec: dict[str, Any]) -> str | None:
    """Resolve acting user from explicit user, auid (unless unset 4294967295), or uid/euid."""
    for field in ("user", "auid", "uid", "euid", "comm_user"):
        val = rec.get(field)
        if val is None:
            continue
        s = str(val).strip()
        if s in _UNSET_IDS:
            continue
        return s
    return None


def _resolve_path_with_cwd(path_val: str, cwd: str) -> str:
    if not path_val:
        return ""
    if path_val.startswith("/") or not cwd:
        return path_val
    return f"{cwd.rstrip('/')}/{path_val.lstrip('./')}" if path_val.startswith("./") else f"{cwd.rstrip('/')}/{path_val}"


def _extract_execve_args(rec: dict[str, Any]) -> list[str]:
    args: list[str] = []
    if "argc" in rec:
        try:
            argc = int(rec["argc"])
            if argc < 1:
                raise AuditdParseError(f"Invalid argc: {argc}")
            for i in range(argc):
                key = f"a{i}"
                if key not in rec:
                    raise AuditdParseError(f"Missing argument '{key}' for argc={argc}")
                args.append(_clean_arg(rec[key]))
        except ValueError as e:
            raise AuditdParseError(f"Invalid argc value '{rec['argc']}': {e}") from e
    else:
        i = 0
        while f"a{i}" in rec:
            args.append(_clean_arg(rec[f"a{i}"]))
            i += 1
    return args


def _extract_process_name(path_or_exe: str) -> str:
    """Extract executable name from path."""
    if not path_or_exe:
        return ""
    clean = path_or_exe.strip().strip('"').strip("'")
    return clean.replace("\\", "/").split("/")[-1]


def _normalize_auditd_timestamp(ts: Any) -> str:
    """Normalize auditd timestamp (epoch, msg=audit(epoch:serial), or ISO) to ISO-8601 UTC string."""
    if ts is None:
        raise AuditdParseError("Missing timestamp")

    if isinstance(ts, (int, float)):
        try:
            return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat()
        except Exception as e:
            raise AuditdParseError(f"Invalid numeric epoch timestamp '{ts}': {e}") from e

    s = str(ts).strip()
    if not s:
        raise AuditdParseError("Empty timestamp")

    # Match audit(1705284000.123:456)
    m = re.search(r"audit\((\d+(?:\.\d+)?)(?::\d+)?\)", s)
    if m:
        epoch_str = m.group(1)
        try:
            return datetime.fromtimestamp(float(epoch_str), tz=timezone.utc).isoformat()
        except Exception as e:
            raise AuditdParseError(f"Invalid audit epoch timestamp '{epoch_str}': {e}") from e

    # Raw epoch string e.g. "1705284000.123"
    try:
        val = float(s)
        return datetime.fromtimestamp(val, tz=timezone.utc).isoformat()
    except ValueError:
        pass

    # Try ISO parsing
    try:
        if " " in s and "T" not in s:
            dt = datetime.fromisoformat(s.replace(" ", "T"))
        elif s.endswith("Z"):
            dt = datetime.fromisoformat(s[:-1] + "+00:00")
        else:
            dt = datetime.fromisoformat(s)

        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.isoformat()
    except Exception as e:
        raise AuditdParseError(f"Invalid timestamp format '{s}': {e}") from e


def _clean_arg(val: Any) -> str:
    """Unquote or clean an argument string from auditd execve."""
    if val is None:
        return ""
    s = str(val).strip()
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        s = s[1:-1]
    return s


def parse_execve(
    record: dict[str, Any] | str,
    *,
    site_id: str = "site-unknown",
    scenario_id: str = "",
    event_id: str | None = None,
    severity_id: int = 3,
    **ext_kwargs: Any,
) -> dict[str, Any]:
    """Parse an auditd EXECVE record into an OCSF Process Activity event.

    Reconstructs cmd_line from a0..aN in order.
    """
    if record is None:
        raise AuditdParseError("Auditd record cannot be None")

    site_id = (site_id or "").strip() or "site-unknown"

    if isinstance(record, str):
        s = record.strip()
        if not s:
            raise AuditdParseError("Auditd record string is empty")
        try:
            record = json.loads(s)
        except json.JSONDecodeError as e:
            raise AuditdParseError(f"Malformed JSON auditd record: {e}") from e

    if not isinstance(record, dict) or not record:
        raise AuditdParseError("Auditd record must be a non-empty dictionary")

    # Reconstruct command line from a0..aN in order
    args = _extract_execve_args(record)

    if args:
        cmd_line = " ".join(args)
    elif "cmd_line" in record:
        cmd_line = str(record["cmd_line"]).strip()
    elif "command_line" in record:
        cmd_line = str(record["command_line"]).strip()
    elif "exe" in record:
        cmd_line = str(record["exe"]).strip()
    else:
        raise AuditdParseError("Missing executable arguments (a0..aN or cmd_line) in execve record")

    # Executable path
    exe = record.get("exe") or (args[0] if args else None)
    if not exe or not str(exe).strip():
        raise AuditdParseError("Missing 'exe' or 'a0' in execve record")
    exe = str(exe).strip()
    process_name = _extract_process_name(exe)
    if not process_name:
        raise AuditdParseError("Could not extract valid process name from exe")

    # User identification (handles unset auid=4294967295)
    user = _resolve_auditd_user(record)
    if user is None:
        raise AuditdParseError("Missing user/auid/uid in execve record")

    # Timestamp
    raw_time = (
        record.get("time")
        or record.get("epoch")
        or record.get("timestamp")
        or record.get("msg")
    )
    if raw_time is None or (isinstance(raw_time, str) and not raw_time.strip()):
        raise AuditdParseError("Missing timestamp in execve record")
    normalized_time = _normalize_auditd_timestamp(raw_time)

    # Host
    host = record.get("host") or record.get("node") or record.get("hostname") or "unknown-host"
    host = str(host).strip()

    # Parent process name
    parent_name = str(record.get("parent_name") or record.get("comm") or "")
    if parent_name == process_name:
        parent_name = ""

    # Event ID
    if not event_id:
        if "event_id" in record and record["event_id"]:
            event_id = str(record["event_id"]).strip()
        elif "serial" in record and record["serial"]:
            event_id = f"AUDITD-{record['serial']}"
        elif "id" in record and record["id"]:
            event_id = f"AUDITD-{record['id']}"
        else:
            raise AuditdParseError("Missing event identifier (event_id, serial, or id) in execve record")

    ev = ocsf.build_process_activity(
        event_id=event_id,
        time=normalized_time,
        user=user,
        host=host,
        process_name=process_name,
        cmd_line=cmd_line,
        parent_name=parent_name,
        site_id=site_id,
        scenario_id=scenario_id,
        severity_id=severity_id,
        **ext_kwargs,
    )

    ev["process"]["file"] = {
        "path": exe,
        "name": process_name,
    }
    ev["actor"] = {
        "user": {"name": user, "type": "User"},
        "process": {"name": parent_name} if parent_name else {},
    }

    return ev


def parse_file_watch(
    record: dict[str, Any] | str,
    *,
    site_id: str = "site-unknown",
    scenario_id: str = "",
    event_id: str | None = None,
    severity_id: int | None = None,
    **ext_kwargs: Any,
) -> dict[str, Any]:
    """Parse an auditd watch rule event into an OCSF File Activity event."""
    if record is None:
        raise AuditdParseError("Auditd record cannot be None")

    site_id = (site_id or "").strip() or "site-unknown"

    if isinstance(record, str):
        s = record.strip()
        if not s:
            raise AuditdParseError("Auditd record string is empty")
        try:
            record = json.loads(s)
        except json.JSONDecodeError as e:
            raise AuditdParseError(f"Malformed JSON auditd record: {e}") from e

    if not isinstance(record, dict) or not record:
        raise AuditdParseError("Auditd record must be a non-empty dictionary")

    # File path
    file_path = record.get("path") or record.get("name") or record.get("file_path")
    if not file_path or not str(file_path).strip():
        raise AuditdParseError("Missing required file 'path' or 'name' in file watch record")
    file_path = str(file_path).strip()
    file_name = file_path.replace("\\", "/").split("/")[-1]
    if not file_name:
        raise AuditdParseError("Invalid file path in file watch record")

    # User
    user = _resolve_auditd_user(record)
    if user is None:
        raise AuditdParseError("Missing required user/auid/uid in file watch record")

    # Host
    host = record.get("host") or record.get("node") or record.get("hostname") or "unknown-host"
    host = str(host).strip()

    # Key / Canary / Severity
    key = str(record.get("key") or "")
    is_canary = (key == "canary" or record.get("is_canary", False) or "canary" in file_path.lower())

    if severity_id is None:
        severity_id = 4 if key in ("cred_access", "persistence") or is_canary else 3

    # Timestamp
    raw_time = (
        record.get("time")
        or record.get("epoch")
        or record.get("timestamp")
        or record.get("msg")
    )
    if raw_time is None or (isinstance(raw_time, str) and not raw_time.strip()):
        raise AuditdParseError("Missing timestamp in file watch record")
    normalized_time = _normalize_auditd_timestamp(raw_time)

    # Event ID
    if not event_id:
        if "event_id" in record and record["event_id"]:
            event_id = str(record["event_id"]).strip()
        elif "serial" in record and record["serial"]:
            event_id = f"AUDITD-WATCH-{record['serial']}"
        elif "id" in record and record["id"]:
            event_id = f"AUDITD-WATCH-{record['id']}"
        elif "pid" in record and raw_time:
            event_id = f"AUDITD-WATCH-{record['pid']}"
        else:
            raise AuditdParseError("Missing event identifier (event_id or serial) in file watch record")

    ev = ocsf.build_file_activity(
        event_id=event_id,
        time=normalized_time,
        user=user,
        host=host,
        file_path=file_path,
        file_name=file_name,
        is_canary=is_canary,
        site_id=site_id,
        scenario_id=scenario_id,
        severity_id=severity_id,
        **ext_kwargs,
    )

    # Reflect syscall failure (e.g. EACCES) when success="no"
    if str(record.get("success", "")).strip().lower() in ("no", "false", "0"):
        ev["status_id"] = 2

    # Enrich with process that touched the file if available
    exe = record.get("exe")
    if exe:
        ev["process"] = {
            "name": _extract_process_name(str(exe)),
            "file": {"path": str(exe)},
        }

    return ev


def _select_primary_path(paths: list[dict[str, Any]], cwd: str) -> str:
    """Pick the most informative target file path from grouped PATH records."""
    # Prefer NORMAL / CREATE / DELETE items over PARENT directory entries
    preferred_types = ("NORMAL", "CREATE", "DELETE")
    for nt in preferred_types:
        for p in reversed(paths):
            if str(p.get("nametype") or "").upper() == nt and p.get("name"):
                return _resolve_path_with_cwd(str(p["name"]).strip(), cwd)
    for p in paths:
        if p.get("name"):
            return _resolve_path_with_cwd(str(p["name"]).strip(), cwd)
    return ""


def parse_auditd_group(
    records: list[dict[str, Any]],
    *,
    raw_lines: list[str] | None = None,
    site_id: str = "site-unknown",
    scenario_id: str = "",
    target_kind: str = "auto",
) -> AuditdGroupResult:
    """Parse a grouped set of auditd records sharing one `msg=audit(ts:serial)` into an OCSF event.

    Distinguishes Process Activity (EXECVE / execve syscall) from File Activity (PATH file access),
    preserves all PATH entries, CWD, PROCTITLE, SYSCALL context, and raw lines under unmapped["auditd"].
    """
    if not records:
        return AuditdGroupResult(status="rejected", reason="Empty auditd group", raw_lines=raw_lines)

    site_id = (site_id or "").strip() or "site-unknown"

    if "_error" in records[0]:
        return AuditdGroupResult(
            status="rejected",
            reason=records[0]["_error"],
            raw_lines=raw_lines,
        )

    by_type: dict[str, list[dict[str, Any]]] = {}
    for rec in records:
        rtype = str(rec.get("type") or "").upper()
        if rtype == "EOE":
            continue
        by_type.setdefault(rtype, []).append(rec)

    if not by_type:
        return AuditdGroupResult(
            status="ignored",
            reason="recognised_unsupported:EOE_only",
            raw_lines=raw_lines,
        )

    # Check if group only contains recognised non-process/non-file records
    if set(by_type.keys()).issubset(_NON_EXEC_IGNORED_TYPES):
        return AuditdGroupResult(
            status="ignored",
            reason=f"recognised_unsupported:{','.join(sorted(by_type.keys()))}",
            raw_lines=raw_lines,
        )

    syscall_rec = by_type.get("SYSCALL", [{}])[0]
    execve_rec = by_type.get("EXECVE", [{}])[0]
    cwd_rec = by_type.get("CWD", [{}])[0]
    proctitle_rec = by_type.get("PROCTITLE", [{}])[0]
    path_recs = by_type.get("PATH", [])

    serial = str(
        syscall_rec.get("serial")
        or execve_rec.get("serial")
        or (path_recs[0].get("serial") if path_recs else "")
        or records[0].get("serial")
        or ""
    )
    raw_time = (
        syscall_rec.get("time")
        or execve_rec.get("time")
        or (path_recs[0].get("time") if path_recs else None)
        or records[0].get("time")
    )
    cwd = str(cwd_rec.get("cwd") or "").strip()
    proctitle = str(proctitle_rec.get("proctitle") or "").strip()
    host = str(
        syscall_rec.get("node")
        or execve_rec.get("node")
        or records[0].get("node")
        or "unknown-host"
    ).strip()

    paths_meta = [
        {
            k: v
            for k, v in p.items()
            if k in ("item", "name", "nametype", "inode", "dev", "mode", "ouid", "ogid")
        }
        for p in path_recs
    ]
    for pm in paths_meta:
        if pm.get("name"):
            pm["resolved_path"] = _resolve_path_with_cwd(str(pm["name"]).strip(), cwd)

    is_execve = bool(execve_rec) or str(syscall_rec.get("syscall") or "") in ("59", "322", "execve", "execveat")

    if target_kind == "auditd_execve" and not is_execve:
        return AuditdGroupResult(
            status="ignored",
            reason="non_execve_auditd_group",
            raw_lines=raw_lines,
            serial=serial,
        )
    if target_kind == "auditd_file" and (is_execve or not path_recs):
        return AuditdGroupResult(
            status="ignored",
            reason="non_file_watch_auditd_group",
            raw_lines=raw_lines,
            serial=serial,
        )

    auditd_meta = {
        "serial": serial,
        "audit_timestamp": str(raw_time or ""),
        "record_types": sorted(by_type.keys()),
        "syscall": syscall_rec.get("syscall"),
        "success": syscall_rec.get("success"),
        "exit": syscall_rec.get("exit"),
        "pid": syscall_rec.get("pid"),
        "ppid": syscall_rec.get("ppid"),
        "auid": syscall_rec.get("auid"),
        "uid": syscall_rec.get("uid"),
        "euid": syscall_rec.get("euid"),
        "comm": syscall_rec.get("comm"),
        "exe": syscall_rec.get("exe"),
        "key": syscall_rec.get("key"),
        "tty": syscall_rec.get("tty"),
        "ses": syscall_rec.get("ses"),
        "cwd": cwd or None,
        "proctitle": proctitle or None,
        "paths": paths_meta,
        "raw_lines": list(raw_lines or []),
    }

    if is_execve:
        if not syscall_rec and "exe" not in execve_rec:
            return AuditdGroupResult(
                status="rejected",
                reason=f"Incomplete auditd group ({serial}): EXECVE record missing SYSCALL context (user/exe)",
                raw_lines=raw_lines,
                serial=serial,
            )
        combined = dict(syscall_rec)
        combined.update({k: v for k, v in execve_rec.items() if k != "type"})
        combined["host"] = host
        combined["serial"] = serial
        combined["time"] = raw_time
        if not combined.get("cmd_line") and "argc" not in combined and "a0" not in combined and proctitle:
            combined["cmd_line"] = proctitle

        try:
            ev = parse_execve(
                combined,
                site_id=site_id,
                scenario_id=scenario_id,
                event_id=f"AUDITD-{raw_time}-{serial}" if raw_time and serial else None,
            )
            ev["unmapped"]["auditd"] = auditd_meta
            return AuditdGroupResult(status="parsed", event=ev, raw_lines=raw_lines, serial=serial)
        except AuditdParseError as e:
            return AuditdGroupResult(
                status="rejected",
                reason=f"Incomplete or malformed auditd EXECVE group ({serial}): {e}",
                raw_lines=raw_lines,
                serial=serial,
            )

    # File Activity branch: SYSCALL + PATH (and optional CWD) without EXECVE
    if path_recs:
        if not syscall_rec and not _resolve_auditd_user(path_recs[0]):
            return AuditdGroupResult(
                status="rejected",
                reason=f"Incomplete auditd group ({serial}): PATH record missing SYSCALL user/process context",
                raw_lines=raw_lines,
                serial=serial,
            )
        primary_path = _select_primary_path(path_recs, cwd)
        combined = dict(syscall_rec)
        combined["path"] = primary_path
        combined["host"] = host
        combined["serial"] = serial
        combined["time"] = raw_time

        try:
            ev = parse_file_watch(
                combined,
                site_id=site_id,
                scenario_id=scenario_id,
                event_id=f"AUDITD-WATCH-{raw_time}-{serial}" if raw_time and serial else None,
            )
            ev["unmapped"]["auditd"] = auditd_meta
            return AuditdGroupResult(status="parsed", event=ev, raw_lines=raw_lines, serial=serial)
        except AuditdParseError as e:
            return AuditdGroupResult(
                status="rejected",
                reason=f"Incomplete or malformed auditd file group ({serial}): {e}",
                raw_lines=raw_lines,
                serial=serial,
            )

    return AuditdGroupResult(
        status="rejected",
        reason=f"Incomplete auditd group ({serial}): SYSCALL without EXECVE or PATH records",
        raw_lines=raw_lines,
        serial=serial,
    )


def classify_and_parse_auditd_lines(
    lines: list[str],
    *,
    site_id: str = "site-unknown",
    scenario_id: str = "",
    target_kind: str = "auto",
) -> list[AuditdGroupResult]:
    """Group raw auditd log lines by audit serial and parse each group."""
    results: list[AuditdGroupResult] = []
    for _label, recs, raw_lines in group_auditd_lines(lines):
        results.append(
            parse_auditd_group(
                recs,
                raw_lines=raw_lines,
                site_id=site_id,
                scenario_id=scenario_id,
                target_kind=target_kind,
            )
        )
    return results
