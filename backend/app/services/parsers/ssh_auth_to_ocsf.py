"""OpenSSH / Linux auth.log syslog lines to OCSF parser."""
from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Literal

from .. import ocsf


class SshAuthParseError(ValueError):
    """Raised when an auth log line cannot be parsed or is malformed."""
    pass


@dataclass
class AuthLogLineResult:
    status: Literal["parsed", "ignored", "rejected"]
    event: dict[str, Any] | None = None
    reason: str = ""
    raw_line: str = ""


# Matches both RFC 3164 (Jan 15 02:00:20) and RFC 5424 / Ubuntu rsyslog ISO-8601
_SYSLOG_PREFIX_RE = re.compile(
    r"^(?:(?P<ts_iso>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)|"
    r"(?P<ts_bsd>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))\s+"
    r"(?:(?P<host>[a-zA-Z0-9._-]+)\s+)?"
    r"(?:(?P<program>[a-zA-Z0-9_./@-]+?)(?:\[(?P<pid>\d+)\])?:\s+)?"
)

_SSH_AUTH_RE = re.compile(
    r"(?P<action>Accepted|Failed)\s+"
    r"(?P<auth_method>[a-zA-Z0-9_-]+(?:\/[a-zA-Z0-9_-]+)?)\s+for\s+"
    r"(?P<invalid>invalid user\s+)?(?P<user>\S+)\s+from\s+"
    r"(?P<ip>\S+)"
    r"(?:\s+port\s+(?P<port>\d+))?"
    r"(?:\s+ssh2)?"
)

_SUDO_CMD_RE = re.compile(
    r"^(?P<invoker>\S+)\s*:\s*"
    r"(?:TTY=(?P<tty>[^;]+?)\s*;\s*)?"
    r"(?:PWD=(?P<pwd>[^;]+?)\s*;\s*)?"
    r"USER=(?P<target_user>[^;]+?)\s*;\s*"
    r"COMMAND=(?P<command>.+)$"
)

_PAM_SESSION_RE = re.compile(
    r"pam_unix\((?P<service>[^:]+):session\):\s+"
    r"session\s+(?P<state>opened|closed)\s+for\s+user\s+"
    r"(?P<user>[^\s(]+)(?:\(uid=(?P<uid>\d+)\))?"
)

# Recognised sshd lifecycle / non-auth messages that should be ignored cleanly, not rejected
_SSHD_IGNORED_PREFIXES = (
    "Connection from ",
    "Connection closed ",
    "Connection reset ",
    "Disconnected from ",
    "Received disconnect from ",
    "Did not receive identification string from ",
    "Invalid user ",
    "Unable to negotiate ",
    "banner exchange:",
    "Timeout before authentication ",
    "Server listening on ",
    "Accepted none ",
)

_IGNORED_PROGRAMS = {
    "systemd",
    "systemd-logind",
    "dbus-daemon",
    "dbus",
    "cron",
    "CRON",
    "kernel",
    "polkitd",
    "pkexec",
    "gdm",
    "gdm-session-worker",
    "lightdm",
    "rsyslogd",
    "NetworkManager",
    "dhclient",
    "snapd",
    "packagekitd",
    "gnome-keyring-daemon",
    "gnome-session",
    "su",
    "login",
    "sshd-session",
}


def _stable_id(prefix: str, *parts: str) -> str:
    blob = "|".join(parts)
    return f"{prefix}-" + hashlib.sha256(blob.encode("utf-8")).hexdigest()[:12].upper()


def _parse_timestamp(
    raw_iso: str | None,
    raw_bsd: str | None,
    collection_year: int | None = None,
) -> str:
    """Parse extracted syslog timestamp into standard ISO-8601 UTC."""
    if raw_iso:
        s = raw_iso.strip()
        try:
            if " " in s and "T" not in s:
                dt = datetime.fromisoformat(s.replace(" ", "T"))
            elif s.endswith("Z"):
                dt = datetime.fromisoformat(s[:-1] + "+00:00")
            else:
                dt = datetime.fromisoformat(s)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            else:
                dt = dt.astimezone(timezone.utc)
            return dt.isoformat()
        except Exception as e:
            raise SshAuthParseError(f"Invalid ISO timestamp '{s}': {e}") from e

    if raw_bsd:
        if collection_year is None:
            raise SshAuthParseError(
                "BSD syslog timestamp lacks year; supply collection_year in request metadata or use ISO-8601 timestamps"
            )
        if not (1970 <= int(collection_year) <= 2100):
            raise SshAuthParseError(f"Invalid collection_year '{collection_year}'")
        s = re.sub(r"\s+", " ", raw_bsd.strip())
        try:
            dt = datetime.strptime(f"{int(collection_year)} {s}", "%Y %b %d %H:%M:%S")
        except ValueError as e:
            raise SshAuthParseError(f"Invalid BSD timestamp '{raw_bsd}': {e}") from e
        dt = dt.replace(tzinfo=timezone.utc)
        return dt.isoformat()

    raise SshAuthParseError("Missing timestamp in auth log line")


def _validate_ip(raw_ip: str) -> str:
    try:
        return str(ipaddress.ip_address(raw_ip.strip()))
    except ValueError as e:
        raise SshAuthParseError(f"Invalid source IP address '{raw_ip}': {e}") from e


def _build_ssh_auth_event(
    *,
    auth_m: re.Match[str],
    parsed_time: str,
    dst_host: str,
    parsed_pid: str | None,
    raw_line: str,
    site_id: str,
    scenario_id: str,
    event_id: str | None,
    severity_id: int | None,
    ext_kwargs: dict[str, Any],
) -> dict[str, Any]:
    action = auth_m.group("action")
    user = auth_m.group("user")
    src_ip = _validate_ip(auth_m.group("ip"))
    port_str = auth_m.group("port")
    if port_str is not None:
        port = int(port_str)
        if not (0 <= port <= 65535):
            raise SshAuthParseError(f"Source port out of range: {port}")
    else:
        port = None
    auth_method = auth_m.group("auth_method") or "password"
    invalid_user = bool(auth_m.group("invalid"))
    success = action == "Accepted"

    sev = severity_id if severity_id is not None else (2 if success else 3)
    eid = event_id or _stable_id("SSH", parsed_time, dst_host, parsed_pid or "", raw_line)

    ev = ocsf.build_authentication(
        event_id=eid,
        time=parsed_time,
        user=user,
        src_ip=src_ip,
        src_host=src_ip,
        dst_host=dst_host,
        success=success,
        auth_protocol="ssh",
        site_id=site_id,
        scenario_id=scenario_id,
        severity_id=sev,
        **ext_kwargs,
    )

    if port is not None:
        ev["src_endpoint"]["port"] = port
    ev["auth_method"] = auth_method
    ev["unmapped"]["ssh_auth"] = {
        "action": action,
        "auth_method": auth_method,
        "invalid_user": invalid_user,
        "src_ip": src_ip,
        "src_port": port,
        "dst_host": dst_host,
        "pid": int(parsed_pid) if parsed_pid else None,
        "raw_line": raw_line,
    }
    return ev


def _build_sudo_event(
    *,
    sudo_m: re.Match[str],
    parsed_time: str,
    host: str,
    parsed_pid: str | None,
    raw_line: str,
    site_id: str,
    scenario_id: str,
    event_id: str | None,
    severity_id: int | None,
    ext_kwargs: dict[str, Any],
) -> dict[str, Any]:
    invoker = sudo_m.group("invoker").strip()
    tty = (sudo_m.group("tty") or "").strip()
    pwd = (sudo_m.group("pwd") or "").strip()
    target_user = sudo_m.group("target_user").strip()
    command = sudo_m.group("command").strip()
    if not command:
        raise SshAuthParseError("sudo log entry missing COMMAND value")

    cmd_line = f"sudo {command}" if target_user == "root" else f"sudo -u {target_user} {command}"
    sev = severity_id if severity_id is not None else 2
    eid = event_id or _stable_id("SUDO", parsed_time, host, parsed_pid or "", raw_line)

    ev = ocsf.build_process_activity(
        event_id=eid,
        time=parsed_time,
        user=invoker,
        host=host,
        process_name="sudo",
        cmd_line=cmd_line,
        parent_name="",
        site_id=site_id,
        scenario_id=scenario_id,
        severity_id=sev,
        **ext_kwargs,
    )
    ev["process"]["file"] = {"path": "/usr/bin/sudo", "name": "sudo"}
    ev["unmapped"]["sudo"] = {
        "invoking_user": invoker,
        "target_user": target_user,
        "tty": tty or None,
        "pwd": pwd or None,
        "command": command,
        "pid": int(parsed_pid) if parsed_pid else None,
        "raw_line": raw_line,
        "file_access_verified": False,
    }
    return ev


def _build_pam_session_event(
    *,
    pam_m: re.Match[str],
    parsed_time: str,
    host: str,
    program: str,
    parsed_pid: str | None,
    raw_line: str,
    site_id: str,
    scenario_id: str,
    event_id: str | None,
    severity_id: int | None,
    ext_kwargs: dict[str, Any],
) -> dict[str, Any]:
    service = pam_m.group("service").strip()
    state = pam_m.group("state").strip()
    user = pam_m.group("user").strip()
    uid = pam_m.group("uid")

    sev = severity_id if severity_id is not None else 1
    eid = event_id or _stable_id("PAM", parsed_time, host, parsed_pid or "", raw_line)

    ev = ocsf.build_authentication(
        event_id=eid,
        time=parsed_time,
        user=user,
        src_ip="",
        src_host=host,
        dst_host=host,
        success=True,
        auth_protocol=f"pam:{service}",
        site_id=site_id,
        scenario_id=scenario_id,
        severity_id=sev,
        **ext_kwargs,
    )
    if state == "closed":
        ev["activity_id"] = 2
        ev["type_uid"] = ocsf.CLASS_AUTHENTICATION * 100 + 2
        ev["status_id"] = 1
        ev["is_success"] = True
        ev["message"] = f"PAM session closed for {user} ({service})"
    else:
        ev["message"] = f"PAM session opened for {user} ({service})"

    ev["unmapped"]["pam"] = {
        "service": service,
        "state": state,
        "uid": uid,
        "program": program,
        "pid": int(parsed_pid) if parsed_pid else None,
        "raw_line": raw_line,
    }
    return ev


def classify_and_parse_auth_log_line(
    line: str,
    *,
    site_id: str = "site-unknown",
    scenario_id: str = "",
    event_id: str | None = None,
    time: str | None = None,
    host: str | None = None,
    severity_id: int | None = None,
    collection_year: int | None = None,
    **ext_kwargs: Any,
) -> AuthLogLineResult:
    """Classify and parse a syslog/auth.log line into parsed, ignored, or rejected."""
    if line is None:
        return AuthLogLineResult(status="rejected", reason="Auth log line cannot be None")
    if not isinstance(line, str):
        return AuthLogLineResult(
            status="rejected",
            reason=f"Auth log line must be a string, got {type(line).__name__}",
        )

    raw_line = line.strip()
    if not raw_line:
        return AuthLogLineResult(status="ignored", reason="empty_line", raw_line="")

    site_id = (site_id or "").strip() or "site-unknown"

    prefix_m = _SYSLOG_PREFIX_RE.match(raw_line)
    parsed_time = time
    parsed_host = host
    program = ""
    parsed_pid = None
    remainder = raw_line

    if prefix_m:
        if not parsed_time:
            try:
                parsed_time = _parse_timestamp(
                    prefix_m.group("ts_iso"),
                    prefix_m.group("ts_bsd"),
                    collection_year=collection_year,
                )
            except SshAuthParseError as e:
                return AuthLogLineResult(status="rejected", reason=str(e), raw_line=raw_line)
        if not parsed_host and prefix_m.group("host"):
            parsed_host = prefix_m.group("host")
        program = (prefix_m.group("program") or "").strip()
        parsed_pid = prefix_m.group("pid")
        remainder = raw_line[prefix_m.end():]

    if not parsed_time:
        return AuthLogLineResult(
            status="rejected",
            reason="Missing timestamp in auth log line and no time override provided",
            raw_line=raw_line,
        )

    dst_host = parsed_host or "unknown-host"
    prog_lower = program.lower()

    # 1. Supported SSH authentication (Accepted / Failed)
    if not program or prog_lower.startswith("sshd"):
        auth_m = _SSH_AUTH_RE.search(remainder)
        if auth_m:
            try:
                ev = _build_ssh_auth_event(
                    auth_m=auth_m,
                    parsed_time=parsed_time,
                    dst_host=dst_host,
                    parsed_pid=parsed_pid,
                    raw_line=raw_line,
                    site_id=site_id,
                    scenario_id=scenario_id,
                    event_id=event_id,
                    severity_id=severity_id,
                    ext_kwargs=ext_kwargs,
                )
                return AuthLogLineResult(status="parsed", event=ev, raw_line=raw_line)
            except SshAuthParseError as e:
                return AuthLogLineResult(status="rejected", reason=str(e), raw_line=raw_line)

        if remainder.startswith(("Accepted ", "Failed ")):
            return AuthLogLineResult(
                status="rejected",
                reason=f"Malformed SSH authentication line: '{raw_line}'",
                raw_line=raw_line,
            )

    # 2. Typed sudo command invocation -> Process Activity (1007)
    if prog_lower == "sudo":
        sudo_m = _SUDO_CMD_RE.match(remainder)
        if sudo_m:
            try:
                ev = _build_sudo_event(
                    sudo_m=sudo_m,
                    parsed_time=parsed_time,
                    host=dst_host,
                    parsed_pid=parsed_pid,
                    raw_line=raw_line,
                    site_id=site_id,
                    scenario_id=scenario_id,
                    event_id=event_id,
                    severity_id=severity_id,
                    ext_kwargs=ext_kwargs,
                )
                return AuthLogLineResult(status="parsed", event=ev, raw_line=raw_line)
            except SshAuthParseError as e:
                return AuthLogLineResult(status="rejected", reason=str(e), raw_line=raw_line)
        if "COMMAND=" in remainder:
            return AuthLogLineResult(
                status="rejected",
                reason=f"Malformed sudo command line: '{raw_line}'",
                raw_line=raw_line,
            )

    # 3. Typed PAM session opened/closed -> Authentication/Session (3002)
    pam_m = _PAM_SESSION_RE.search(remainder)
    if pam_m:
        ev = _build_pam_session_event(
            pam_m=pam_m,
            parsed_time=parsed_time,
            host=dst_host,
            program=program or "pam_unix",
            parsed_pid=parsed_pid,
            raw_line=raw_line,
            site_id=site_id,
            scenario_id=scenario_id,
            event_id=event_id,
            severity_id=severity_id,
            ext_kwargs=ext_kwargs,
        )
        return AuthLogLineResult(status="parsed", event=ev, raw_line=raw_line)

    # 4. Recognised non-target syslog messages -> ignored cleanly
    if prog_lower.startswith("sshd") and any(remainder.startswith(p) for p in _SSHD_IGNORED_PREFIXES):
        return AuthLogLineResult(
            status="ignored",
            reason="recognised_unsupported:sshd_lifecycle",
            raw_line=raw_line,
        )

    if "pam_unix(" in remainder or "pam_systemd(" in remainder:
        return AuthLogLineResult(
            status="ignored",
            reason="recognised_unsupported:pam_other",
            raw_line=raw_line,
        )

    if prog_lower == "sudo":
        return AuthLogLineResult(
            status="ignored",
            reason="recognised_unsupported:sudo_non_command",
            raw_line=raw_line,
        )

    if program in _IGNORED_PROGRAMS or prog_lower in {p.lower() for p in _IGNORED_PROGRAMS} or prog_lower.startswith(("gnome-", "systemd-")):
        return AuthLogLineResult(
            status="ignored",
            reason=f"recognised_unsupported:{program or 'syslog'}",
            raw_line=raw_line,
        )

    if prefix_m and program:
        return AuthLogLineResult(
            status="ignored",
            reason=f"recognised_unsupported:{program}",
            raw_line=raw_line,
        )

    return AuthLogLineResult(
        status="rejected",
        reason=f"Line does not contain a recognized SSH auth event: '{line}'",
        raw_line=raw_line,
    )


def parse_auth_log_line(
    line: str,
    *,
    site_id: str = "site-unknown",
    scenario_id: str = "",
    event_id: str | None = None,
    time: str | None = None,
    host: str | None = None,
    severity_id: int | None = None,
    collection_year: int | None = None,
    **ext_kwargs: Any,
) -> dict[str, Any]:
    """Parse a raw sshd syslog line into an OCSF Authentication event (class_uid 3002).

    Raises SshAuthParseError if the line is not a valid SSH Accepted/Failed auth event.
    """
    if line is None:
        raise SshAuthParseError("Auth log line cannot be None")
    if not isinstance(line, str):
        raise SshAuthParseError(f"Auth log line must be a string, got {type(line).__name__}")
    raw_line = line.strip()
    if not raw_line:
        raise SshAuthParseError("Auth log line is empty")

    site_id = (site_id or "").strip() or "site-unknown"

    prefix_m = _SYSLOG_PREFIX_RE.match(raw_line)
    parsed_time = time
    parsed_host = host
    parsed_pid = None
    remainder = raw_line

    if prefix_m:
        if not parsed_time:
            parsed_time = _parse_timestamp(
                prefix_m.group("ts_iso"),
                prefix_m.group("ts_bsd"),
                collection_year=collection_year,
            )
        if not parsed_host and prefix_m.group("host"):
            parsed_host = prefix_m.group("host")
        parsed_pid = prefix_m.group("pid")
        remainder = raw_line[prefix_m.end():]

    auth_m = _SSH_AUTH_RE.search(remainder)
    if not auth_m:
        raise SshAuthParseError(f"Line does not contain a recognized SSH auth event: '{line}'")

    if not parsed_time:
        raise SshAuthParseError("Missing timestamp in auth log line and no time override provided")

    return _build_ssh_auth_event(
        auth_m=auth_m,
        parsed_time=parsed_time,
        dst_host=parsed_host or "unknown-host",
        parsed_pid=parsed_pid,
        raw_line=raw_line,
        site_id=site_id,
        scenario_id=scenario_id,
        event_id=event_id,
        severity_id=severity_id,
        ext_kwargs=ext_kwargs,
    )
