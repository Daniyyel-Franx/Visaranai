"""Zeek conn.log TSV rows to OCSF Network Activity (class_uid 4001) parser."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Literal

from .. import ocsf


class ZeekParseError(ValueError):
    """Raised when a Zeek record is malformed, truncated, or missing required fields."""
    pass


@dataclass
class ZeekRowResult:
    status: Literal["parsed", "ignored", "rejected"]
    line_number: int
    event: dict[str, Any] | None = None
    reason: str = ""
    raw_line: str = ""


_ZEEK_HEX_ESCAPE_RE = re.compile(r"\\x([0-9A-Fa-f]{2})")


def _unescape_zeek_str(val: str) -> str:
    """Decode Zeek \\xHH escapes (e.g. \\x09 -> tab)."""
    if "\\" not in val:
        return val
    return _ZEEK_HEX_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), val)


def _decode_zeek_separator(raw_sep: str) -> str:
    if raw_sep.startswith("\\x") and len(raw_sep) == 4:
        return chr(int(raw_sep[2:], 16))
    return _unescape_zeek_str(raw_sep)


def _normalize_zeek_value(
    val: Any,
    *,
    unset_field: str = "-",
    empty_field: str = "(empty)",
    field_type: str = "",
    set_separator: str = ",",
) -> Any:
    """Normalize Zeek unset markers ('-') to None and empty markers to '' or []."""
    if val is None or val == unset_field:
        return None
    if isinstance(val, str):
        s = _unescape_zeek_str(val)
        if s == unset_field or s.strip() == unset_field:
            return None
        if s == empty_field:
            if field_type.startswith(("set[", "vector[")):
                return []
            return ""
        if field_type.startswith(("set[", "vector[")):
            return [item for item in s.split(set_separator) if item != ""]
        return s.strip() if s.strip() != unset_field else None
    return val


def _normalize_zeek_timestamp(ts: Any) -> str:
    """Normalize Zeek timestamp (epoch float or ISO string) to ISO-8601 UTC."""
    if ts is None or ts == "-":
        raise ZeekParseError("Missing timestamp in Zeek record")

    if isinstance(ts, (int, float)):
        try:
            return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat()
        except Exception as e:
            raise ZeekParseError(f"Invalid epoch timestamp '{ts}': {e}") from e

    s = str(ts).strip()
    if not s or s == "-":
        raise ZeekParseError("Missing or empty timestamp in Zeek record")

    try:
        val = float(s)
        return datetime.fromtimestamp(val, tz=timezone.utc).isoformat()
    except ValueError:
        pass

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
        raise ZeekParseError(f"Invalid timestamp format '{s}': {e}") from e


import ipaddress


def _validate_zeek_ip(raw: str, label: str) -> str:
    s = str(raw).strip()
    try:
        return str(ipaddress.ip_address(s))
    except ValueError as e:
        raise ZeekParseError(f"Invalid {label} IP '{s}' in Zeek record: {e}") from e


def parse_conn_log(
    record: dict[str, Any] | str,
    *,
    site_id: str = "site-unknown",
    scenario_id: str = "",
    event_id: str | None = None,
    severity_id: int = 2,
    unset_field: str = "-",
    empty_field: str = "(empty)",
    set_separator: str = ",",
    types_map: dict[str, str] | None = None,
    zeek_meta: dict[str, Any] | None = None,
    **ext_kwargs: Any,
) -> dict[str, Any]:
    """Parse a Zeek conn.log TSV row dictionary into an OCSF Network Activity event (class_uid 4001).

    Converts Zeek unset markers ('-' or custom #unset_field) to None across all fields.
    """
    if record is None:
        raise ZeekParseError("Zeek record cannot be None")

    site_id = (site_id or "").strip() or "site-unknown"

    if isinstance(record, str):
        s = record.strip()
        if not s:
            raise ZeekParseError("Zeek record string is empty")
        try:
            record = json.loads(s)
        except json.JSONDecodeError as e:
            raise ZeekParseError(f"Malformed JSON Zeek record: {e}") from e

    if not isinstance(record, dict) or not record:
        raise ZeekParseError("Zeek record must be a non-empty dictionary")

    # Normalize all unset/empty fields using Zeek directives
    tmap = types_map or {}
    norm: dict[str, Any] = {
        k: _normalize_zeek_value(
            v,
            unset_field=unset_field,
            empty_field=empty_field,
            field_type=tmap.get(k, ""),
            set_separator=set_separator,
        )
        for k, v in record.items()
    }

    # Timestamp
    raw_ts = norm.get("ts") or norm.get("time") or norm.get("timestamp")
    if raw_ts is None:
        raise ZeekParseError("Missing required timestamp ('ts') in Zeek record")
    normalized_time = _normalize_zeek_timestamp(raw_ts)

    # Source IP
    raw_src_ip = norm.get("id.orig_h") or norm.get("src_ip") or norm.get("orig_h")
    if not raw_src_ip or not str(raw_src_ip).strip():
        raise ZeekParseError("Missing required source IP ('id.orig_h') in Zeek record")
    src_ip = _validate_zeek_ip(str(raw_src_ip), "source")

    # Destination IP
    raw_dst_ip = norm.get("id.resp_h") or norm.get("dst_ip") or norm.get("resp_h")
    if not raw_dst_ip or not str(raw_dst_ip).strip():
        raise ZeekParseError("Missing required destination IP ('id.resp_h') in Zeek record")
    dst_ip = _validate_zeek_ip(str(raw_dst_ip), "destination")

    # Destination Port
    raw_dst_port = norm.get("id.resp_p") if "id.resp_p" in norm else (norm.get("dst_port") or norm.get("resp_p"))
    if raw_dst_port is None:
        raise ZeekParseError("Missing required destination port ('id.resp_p') in Zeek record")
    try:
        dst_port = int(raw_dst_port)
        if not (0 <= dst_port <= 65535):
            raise ZeekParseError(f"Destination port out of range [0, 65535]: {dst_port}")
    except (ValueError, TypeError) as e:
        raise ZeekParseError(f"Invalid destination port value '{raw_dst_port}': {e}") from e

    # Source Port
    raw_src_port = norm.get("id.orig_p") if "id.orig_p" in norm else (norm.get("src_port") or norm.get("orig_p"))
    src_port: int | None = None
    if raw_src_port is not None:
        try:
            src_port = int(raw_src_port)
            if not (0 <= src_port <= 65535):
                raise ZeekParseError(f"Source port out of range [0, 65535]: {src_port}")
        except (ValueError, TypeError) as e:
            raise ZeekParseError(f"Invalid source port value '{raw_src_port}': {e}") from e

    # Protocol
    proto = str(norm.get("proto") or "tcp").lower()

    # Duration
    raw_dur = norm.get("duration")
    duration_ms: int | None = None
    if raw_dur is not None:
        try:
            duration_ms = int(float(raw_dur) * 1000)
        except (ValueError, TypeError) as e:
            raise ZeekParseError(f"Invalid duration value '{raw_dur}': {e}") from e

    # Bytes (note: check `is not None` so 0 is preserved, not treated as falsy)
    raw_orig_bytes = norm.get("orig_bytes") if norm.get("orig_bytes") is not None else norm.get("orig_ip_bytes")
    bytes_out: int | None = None
    if raw_orig_bytes is not None:
        try:
            bytes_out = int(raw_orig_bytes)
        except (ValueError, TypeError) as e:
            raise ZeekParseError(f"Invalid orig_bytes value '{raw_orig_bytes}': {e}") from e

    raw_resp_bytes = norm.get("resp_bytes") if norm.get("resp_bytes") is not None else norm.get("resp_ip_bytes")
    bytes_in: int | None = None
    if raw_resp_bytes is not None:
        try:
            bytes_in = int(raw_resp_bytes)
        except (ValueError, TypeError) as e:
            raise ZeekParseError(f"Invalid resp_bytes value '{raw_resp_bytes}': {e}") from e

    # Event ID
    if not event_id:
        uid = norm.get("uid")
        if uid:
            event_id = f"ZEEK-{uid}"
        else:
            event_id = f"ZEEK-{src_ip}-{dst_ip}-{dst_port}-{normalized_time}"

    # Build base OCSF network activity event
    ev = ocsf.build_network_activity(
        event_id=event_id,
        time=normalized_time,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol=proto,
        bytes_out=bytes_out if bytes_out is not None else 0,
        bytes_in=bytes_in if bytes_in is not None else 0,
        duration_ms=duration_ms if duration_ms is not None else 0,
        url=str(norm.get("url") or ""),
        site_id=site_id,
        scenario_id=scenario_id,
        severity_id=severity_id,
        **ext_kwargs,
    )

    # Reflect None explicitly in traffic when Zeek marker was '-'
    ev["traffic"] = {
        "bytes_out": bytes_out,
        "bytes_in": bytes_in,
        "duration_ms": duration_ms,
    }

    if src_port is not None:
        ev["src_endpoint"]["port"] = src_port

    service = norm.get("service")
    if service is not None:
        ev["connection_info"]["service"] = service

    conn_state = norm.get("conn_state")
    if conn_state is not None:
        ev["connection_info"]["state"] = conn_state

    # Store normalized Zeek raw record (all unset values are None)
    ev["unmapped"]["zeek"] = norm
    if zeek_meta:
        ev["unmapped"]["zeek_meta"] = dict(zeek_meta)

    return ev


def classify_and_parse_zeek_tsv(
    text: str,
    *,
    site_id: str = "site-unknown",
    scenario_id: str = "",
) -> list[ZeekRowResult]:
    """Parse a full Zeek TSV log (with #separator, #set_separator, #empty_field,
    #unset_field, #path, #open, #fields, #types, #close headers) into per-row results.
    """
    separator = "\t"
    set_separator = ","
    empty_field = "(empty)"
    unset_field = "-"
    log_path = ""
    open_time = ""
    fields: list[str] = []
    types: list[str] = []
    results: list[ZeekRowResult] = []

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.rstrip("\r\n")
        if not line.strip():
            continue

        if line.startswith("#separator"):
            # Zeek format: "#separator \x09" (single space after #separator)
            rest = line[len("#separator"):]
            raw_sep = rest[1:] if rest.startswith(" ") else rest.strip()
            separator = _decode_zeek_separator(raw_sep)
            continue
        if line.startswith("#set_separator"):
            set_separator = line.split(None, 1)[1].strip() if len(line.split(None, 1)) > 1 else ","
            continue
        if line.startswith("#empty_field"):
            empty_field = line.split(None, 1)[1].strip() if len(line.split(None, 1)) > 1 else "(empty)"
            continue
        if line.startswith("#unset_field"):
            unset_field = line.split(None, 1)[1].strip() if len(line.split(None, 1)) > 1 else "-"
            continue
        if line.startswith("#path"):
            log_path = line.split(None, 1)[1].strip() if len(line.split(None, 1)) > 1 else ""
            if log_path and log_path != "conn":
                results.append(
                    ZeekRowResult(
                        status="rejected",
                        line_number=line_no,
                        reason=f"Unsupported Zeek log path '{log_path}'; expected 'conn'",
                        raw_line=line,
                    )
                )
                return results
            continue
        if line.startswith("#open"):
            open_time = line.split(None, 1)[1].strip() if len(line.split(None, 1)) > 1 else ""
            continue
        if line.startswith("#fields"):
            fields = line.split(separator)[1:] if separator in line else line.split()[1:]
            continue
        if line.startswith("#types"):
            types = line.split(separator)[1:] if separator in line else line.split()[1:]
            continue
        if line.startswith("#close") or line.startswith("#"):
            continue

        if not fields:
            # Allow JSONL fallback ONLY if line is valid JSON object
            stripped = line.strip()
            if stripped.startswith("{"):
                try:
                    obj = json.loads(stripped)
                    ev = parse_conn_log(obj, site_id=site_id, scenario_id=scenario_id)
                    results.append(ZeekRowResult(status="parsed", line_number=line_no, event=ev, raw_line=line))
                except (json.JSONDecodeError, ZeekParseError) as e:
                    results.append(ZeekRowResult(status="rejected", line_number=line_no, reason=f"Line {line_no}: {e}", raw_line=line))
            else:
                results.append(
                    ZeekRowResult(
                        status="rejected",
                        line_number=line_no,
                        reason=f"Line {line_no}: Zeek TSV data row encountered before #fields header",
                        raw_line=line,
                    )
                )
            continue

        parts = line.split(separator)
        if len(parts) != len(fields):
            results.append(
                ZeekRowResult(
                    status="rejected",
                    line_number=line_no,
                    reason=f"Line {line_no}: expected {len(fields)} columns from #fields, got {len(parts)}",
                    raw_line=line,
                )
            )
            continue

        row_dict = dict(zip(fields, parts))
        types_map = dict(zip(fields, types)) if len(types) == len(fields) else {}
        meta = {
            "path": log_path or "conn",
            "open": open_time or None,
            "separator": repr(separator),
            "set_separator": set_separator,
            "empty_field": empty_field,
            "unset_field": unset_field,
            "fields": fields,
            "types": types,
        }
        try:
            ev = parse_conn_log(
                row_dict,
                site_id=site_id,
                scenario_id=scenario_id,
                unset_field=unset_field,
                empty_field=empty_field,
                set_separator=set_separator,
                types_map=types_map,
                zeek_meta=meta,
            )
            results.append(ZeekRowResult(status="parsed", line_number=line_no, event=ev, raw_line=line))
        except ZeekParseError as e:
            results.append(ZeekRowResult(status="rejected", line_number=line_no, reason=f"Line {line_no}: {e}", raw_line=line))

    return results
