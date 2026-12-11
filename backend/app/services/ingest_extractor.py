"""Format-aware extraction and classification layer for forensic log ingestion.

Separates raw file/text extraction from source-specific OCSF parsing and tracks:
- total_examined
- parsed_events
- ignored_records (valid non-target records, preserved for later inspection)
- rejected_errors (malformed/unsupported target records)
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from .parsers.auditd_to_ocsf import (
    AuditdParseError,
    classify_and_parse_auditd_lines,
    parse_execve,
    parse_file_watch,
)
from .parsers.ssh_auth_to_ocsf import (
    SshAuthParseError,
    classify_and_parse_auth_log_line,
)
from .parsers.sysmon_to_ocsf import (
    SysmonParseError,
    extract_xml_events,
    parse_sysmon_eid1,
)
from .parsers.zeek_to_ocsf import (
    ZeekParseError,
    classify_and_parse_zeek_tsv,
    parse_conn_log,
)

MAX_UPLOAD_BYTES = 20 * 1024 * 1024  # 20 MB bounded upload limit
EVTX_MAGIC = b"ElfFile\x00"


@dataclass
class ExtractionResult:
    total_examined: int = 0
    parsed_events: list[dict[str, Any]] = field(default_factory=list)
    ignored_records: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


PCAP_MAGIC_HEADERS = (
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",  # pcapng
)


def _decode_utf8_strict(content: bytes) -> str:
    if content.startswith(EVTX_MAGIC):
        raise ValueError(
            "Uploaded file is a binary Windows EVTX log (ElfFile header); binary EVTX upload is not currently supported — export events as Sysmon XML."
        )
    if any(content.startswith(m) for m in PCAP_MAGIC_HEADERS):
        raise ValueError(
            "Uploaded file is a binary PCAP/PCAPNG packet capture; raw PCAP upload is not supported — generate Zeek conn.log TSV first."
        )
    try:
        return content.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        raise ValueError(f"File is not valid UTF-8 text: {e}") from e


def _looks_like_json_array_or_obj(text: str) -> bool:
    s = text.lstrip()
    return s.startswith("{") or s.startswith("[")


def _extract_auditd_from_dict(record: dict[str, Any]) -> dict[str, Any]:
    out = dict(record)
    if "serial" not in out and "event_id" not in out:
        m = re.search(r"audit\((\d+(?:\.\d+)?):(\d+)\)", str(out.get("msg", "")))
        if m:
            out["time"] = out.get("time") or m.group(1)
            out["serial"] = m.group(2)
    return out


def extract_and_parse_records(
    records: list[Any],
    *,
    source_type: str,
    site_id: str = "site-unknown",
    collection_year: int | None = None,
) -> ExtractionResult:
    """Parse pre-split records (from /api/ingest/raw) into ExtractionResult."""
    res = ExtractionResult()
    site = (site_id or "").strip() or "site-unknown"

    # Special case: raw auditd lines passed as list of strings
    if source_type in ("auditd", "auditd_execve", "execve", "auditd_file", "file_watch"):
        if records and all(isinstance(r, str) and not r.strip().startswith("{") for r in records):
            target_kind = (
                "auditd_execve" if source_type in ("auditd_execve", "execve")
                else "auditd_file" if source_type in ("auditd_file", "file_watch")
                else "auto"
            )
            grouped = classify_and_parse_auditd_lines(
                [str(r) for r in records],
                site_id=site,
                scenario_id="",
                target_kind=target_kind,
            )
            res.total_examined = len(grouped)
            for idx, g in enumerate(grouped):
                if g.status == "parsed" and g.event is not None:
                    res.parsed_events.append(g.event)
                elif g.status == "ignored":
                    res.ignored_records.append({
                        "line_number": None,
                        "reason": g.reason,
                        "raw": "\n".join(g.raw_lines or [])[:500],
                    })
                else:
                    res.errors.append(f"Group {idx}: {g.reason}")
            return res

    # Special case: Sysmon XML string passed to /api/ingest/raw might be <Events>...</Events>
    if source_type in ("sysmon", "sysmon_eid1"):
        for idx, rec in enumerate(records):
            if isinstance(rec, str) and rec.lstrip("\ufeff").lstrip().startswith("<"):
                try:
                    elems = extract_xml_events(rec)
                except SysmonParseError as e:
                    res.total_examined += 1
                    res.errors.append(f"Record {idx}: {e}")
                    continue
                for elem_idx, elem in enumerate(elems):
                    res.total_examined += 1
                    try:
                        res.parsed_events.append(parse_sysmon_eid1(elem, site_id=site))
                    except Exception as e:
                        res.errors.append(f"Record {idx}.{elem_idx}: {e}")
                continue
            res.total_examined += 1
            try:
                res.parsed_events.append(parse_sysmon_eid1(rec, site_id=site))
            except Exception as e:
                res.errors.append(f"Record {idx}: {e}")
        return res

    for idx, rec in enumerate(records):
        res.total_examined += 1
        try:
            if source_type in ("ssh_auth", "auth_log", "auth"):
                if isinstance(rec, dict):
                    if set(rec.keys()) == {"line"} and isinstance(rec.get("line"), str):
                        line = rec["line"]
                    else:
                        raise SshAuthParseError(
                            "ssh_auth expects raw syslog strings, not pre-normalized JSON objects"
                        )
                elif isinstance(rec, str):
                    line = rec
                else:
                    raise SshAuthParseError(f"ssh_auth record must be a string, got {type(rec).__name__}")

                parsed_res = classify_and_parse_auth_log_line(
                    line,
                    site_id=site,
                    scenario_id="",
                    collection_year=collection_year,
                )
                if parsed_res.status == "parsed" and parsed_res.event is not None:
                    res.parsed_events.append(parsed_res.event)
                elif parsed_res.status == "ignored":
                    res.ignored_records.append({
                        "line_number": idx + 1,
                        "reason": parsed_res.reason,
                        "raw": parsed_res.raw_line[:500],
                    })
                else:
                    res.errors.append(f"Record {idx}: {parsed_res.reason}")

            elif source_type in ("auditd_execve", "execve"):
                norm_rec = _extract_auditd_from_dict(rec) if isinstance(rec, dict) else rec
                res.parsed_events.append(parse_execve(norm_rec, site_id=site))

            elif source_type in ("auditd_file", "file_watch"):
                norm_rec = _extract_auditd_from_dict(rec) if isinstance(rec, dict) else rec
                res.parsed_events.append(parse_file_watch(norm_rec, site_id=site))

            elif source_type == "auditd":
                if isinstance(rec, dict):
                    norm_rec = _extract_auditd_from_dict(rec)
                    rtype = str(norm_rec.get("type") or "").upper()
                    if rtype == "EXECVE" or "a0" in norm_rec or "argc" in norm_rec:
                        res.parsed_events.append(parse_execve(norm_rec, site_id=site))
                    else:
                        res.parsed_events.append(parse_file_watch(norm_rec, site_id=site))
                else:
                    raise AuditdParseError("auditd JSON record must be an object or raw auditd log line")

            elif source_type in ("zeek", "zeek_conn", "conn_log"):
                res.parsed_events.append(parse_conn_log(rec, site_id=site))

            else:
                raise ValueError(f"Unsupported source_type: '{source_type}'")
        except Exception as e:
            res.errors.append(f"Record {idx}: {e}")

    return res


def extract_and_parse_file_bytes(
    content: bytes,
    *,
    filename: str = "",
    source_type: str,
    site_id: str = "site-unknown",
    collection_year: int | None = None,
) -> ExtractionResult:
    """Format-aware extraction and parsing for uploaded forensic log files."""
    site = (site_id or "").strip() or "site-unknown"
    text = _decode_utf8_strict(content)
    if not text.strip():
        return ExtractionResult(total_examined=0, errors=["Uploaded file is empty"])

    fname_lower = (filename or "").lower()

    # 1. Sysmon XML / JSONL
    if source_type in ("sysmon", "sysmon_eid1"):
        stripped = text.lstrip()
        if stripped.startswith("<") or fname_lower.endswith(".xml"):
            res = ExtractionResult()
            try:
                elems = extract_xml_events(text)
            except SysmonParseError as e:
                res.total_examined = 1
                res.errors.append(f"XML document error: {e}")
                return res

            for idx, elem in enumerate(elems):
                res.total_examined += 1
                try:
                    res.parsed_events.append(parse_sysmon_eid1(elem, site_id=site))
                except SysmonParseError as e:
                    res.errors.append(f"Event {idx}: {e}")
            return res

        # JSON array or JSONL
        if stripped.startswith("["):
            try:
                arr = json.loads(stripped)
                if not isinstance(arr, list):
                    raise ValueError("Expected JSON array")
                return extract_and_parse_records(arr, source_type=source_type, site_id=site)
            except Exception as e:
                return ExtractionResult(total_examined=1, errors=[f"Malformed Sysmon JSON array: {e}"])

        records: list[Any] = []
        for line in text.splitlines():
            s = line.strip()
            if not s:
                continue
            try:
                records.append(json.loads(s))
            except json.JSONDecodeError:
                records.append(s)
        return extract_and_parse_records(records, source_type=source_type, site_id=site)

    # 2. Zeek conn.log (TSV with headers or JSONL)
    if source_type in ("zeek", "zeek_conn", "conn_log"):
        stripped = text.lstrip()
        if stripped.startswith("["):
            try:
                arr = json.loads(stripped)
                if not isinstance(arr, list):
                    raise ValueError("Expected JSON array")
                return extract_and_parse_records(arr, source_type=source_type, site_id=site)
            except Exception as e:
                return ExtractionResult(total_examined=1, errors=[f"Malformed Zeek JSON array: {e}"])

        has_tsv_directives = any(
            l.lstrip().startswith(("#separator", "#fields", "#path", "#types", "#unset_field"))
            for l in text.splitlines()[:25]
        )
        if has_tsv_directives or ("\t" in text and not stripped.startswith("{")):
            rows = classify_and_parse_zeek_tsv(text, site_id=site)
            res = ExtractionResult(total_examined=len(rows))
            for r in rows:
                if r.status == "parsed" and r.event is not None:
                    res.parsed_events.append(r.event)
                elif r.status == "ignored":
                    res.ignored_records.append({
                        "line_number": r.line_number,
                        "reason": r.reason,
                        "raw": r.raw_line[:500],
                    })
                else:
                    res.errors.append(r.reason)
            return res

        records = []
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            try:
                records.append(json.loads(s))
            except json.JSONDecodeError:
                records.append(s)
        return extract_and_parse_records(records, source_type=source_type, site_id=site)

    # 3. Linux SSH / auth.log
    if source_type in ("ssh_auth", "auth_log", "auth"):
        stripped = text.lstrip()
        if stripped.startswith("[") or stripped.startswith("{"):
            return ExtractionResult(
                total_examined=1,
                errors=["ssh_auth expects raw syslog lines, not JSON objects/arrays"],
            )
        res = ExtractionResult()
        for line_no, raw_line in enumerate(text.splitlines(), start=1):
            if not raw_line.strip():
                continue
            res.total_examined += 1
            parsed_res = classify_and_parse_auth_log_line(
                raw_line,
                site_id=site,
                scenario_id="",
                collection_year=collection_year,
            )
            if parsed_res.status == "parsed" and parsed_res.event is not None:
                res.parsed_events.append(parsed_res.event)
            elif parsed_res.status == "ignored":
                res.ignored_records.append({
                    "line_number": line_no,
                    "reason": parsed_res.reason,
                    "raw": parsed_res.raw_line[:500],
                })
            else:
                res.errors.append(f"Line {line_no}: {parsed_res.reason}")
        return res

    # 4. Linux auditd (grouped raw log lines or JSON/JSONL)
    if source_type in ("auditd", "auditd_execve", "execve", "auditd_file", "file_watch"):
        stripped = text.lstrip()
        if stripped.startswith("["):
            try:
                arr = json.loads(stripped)
                if not isinstance(arr, list):
                    raise ValueError("Expected JSON array")
                return extract_and_parse_records(arr, source_type=source_type, site_id=site)
            except Exception as e:
                return ExtractionResult(total_examined=1, errors=[f"Malformed auditd JSON array: {e}"])

        nonempty = [l for l in text.splitlines() if l.strip()]
        if nonempty and all(l.lstrip().startswith("{") for l in nonempty):
            records = []
            for line_no, l in enumerate(nonempty, start=1):
                try:
                    records.append(json.loads(l))
                except json.JSONDecodeError as e:
                    return ExtractionResult(total_examined=len(nonempty), errors=[f"Line {line_no}: Malformed JSON: {e}"])
            return extract_and_parse_records(records, source_type=source_type, site_id=site)

        target_kind = (
            "auditd_execve" if source_type in ("auditd_execve", "execve")
            else "auditd_file" if source_type in ("auditd_file", "file_watch")
            else "auto"
        )
        grouped = classify_and_parse_auditd_lines(nonempty, site_id=site, target_kind=target_kind)
        res = ExtractionResult(total_examined=len(grouped))
        for idx, g in enumerate(grouped):
            if g.status == "parsed" and g.event is not None:
                res.parsed_events.append(g.event)
            elif g.status == "ignored":
                res.ignored_records.append({
                    "line_number": None,
                    "reason": g.reason,
                    "raw": "\n".join(g.raw_lines or [])[:500],
                })
            else:
                res.errors.append(f"Group {idx} ({g.serial or 'unknown'}): {g.reason}")
        return res

    raise ValueError(f"Unsupported source_type: '{source_type}'")
