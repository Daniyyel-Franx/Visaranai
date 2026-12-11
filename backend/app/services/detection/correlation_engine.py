"""Deterministic multi-event correlation analytics engine.

Clearly separated from single-event Sigma rules (`sigma_engine.py`).
Every finding emitted by this module carries `detection_source = "custom_correlation"`
and cites the exact `evidence_event_ids` used in the correlation window.
"""
from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .. import feature_engine


@dataclass
class CorrelationHit:
    rule_id: str
    title: str
    severity: str
    attack_techniques: list[dict[str, str]]
    evidence_event_ids: list[str]
    evidence: dict[str, Any] = field(default_factory=dict)
    detection_source: str = "custom_correlation"
    anchor_event_id: str = ""


def _parse_iso_ts(raw: Any) -> float | None:
    if not raw or not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


def _is_ssh_auth_event(ev: dict[str, Any]) -> bool:
    if ev.get("event_class") != "authentication":
        return False
    proto = ev.get("auth_protocol")
    # Scenario builders and SSH parser use "ssh" (or omit auth_protocol on legacy events).
    # Exclude PAM sessions ("pam:...") and Windows Security ("windows_...").
    return proto in (None, "", "ssh")


def correlate_ssh_brute_force(
    events: list[dict[str, Any]],
    *,
    window_seconds: float = 300.0,
    min_failures: int = 2,
) -> list[CorrelationHit]:
    """Correlate SSH failed authentication bursts followed by success for the same
    (src_ip, dst_host) within `window_seconds`.

    Emits T1110.001 (Password Guessing) and T1021.004 (Remote Services: SSH)
    citing ALL failed and successful event IDs in the correlated sequence.
    """
    ssh_events = [e for e in events if _is_ssh_auth_event(e)]
    by_pair: dict[tuple[str, str], list[tuple[float, str, dict[str, Any]]]] = {}

    for ev in ssh_events:
        src = ev.get("source") or ev.get("src_endpoint") or {}
        dst = ev.get("destination") or ev.get("dst_endpoint") or {}
        src_ip = str(src.get("ip") or "").strip()
        dst_host = str(dst.get("hostname") or dst.get("ip") or "").strip()
        if not src_ip or not dst_host:
            continue
        ts = _parse_iso_ts(ev.get("event_time") or ev.get("time"))
        if ts is None:
            continue
        eid = str(ev.get("event_id") or "").strip()
        if not eid:
            continue
        by_pair.setdefault((src_ip, dst_host), []).append((ts, eid, ev))

    hits: list[CorrelationHit] = []
    for (src_ip, dst_host), seq in sorted(by_pair.items()):
        # Deduplicate by event_id within sequence
        seen_ids: set[str] = set()
        dedup_seq: list[tuple[float, str, dict[str, Any]]] = []
        for item in sorted(seq, key=lambda x: (x[0], x[1])):
            if item[1] not in seen_ids:
                seen_ids.add(item[1])
                dedup_seq.append(item)
        recent_failures: list[tuple[float, dict[str, Any]]] = []

        for ts, _eid, ev in dedup_seq:
            status_id = int(ev.get("status_id", 1))
            if status_id == 2:
                recent_failures.append((ts, ev))
            elif status_id == 1:
                valid_failures = [
                    f_ev for f_ts, f_ev in recent_failures if 0 <= (ts - f_ts) <= window_seconds
                ]
                if len(valid_failures) >= min_failures:
                    ev_ids = [f["event_id"] for f in valid_failures] + [ev["event_id"]]
                    users = sorted({(x.get("user") or {}).get("name", "") for x in valid_failures + [ev]} - {""})
                    hits.append(
                        CorrelationHit(
                            rule_id="CORR-SSH-BRUTE",
                            title=f"SSH brute-force followed by login ({src_ip} -> {dst_host})",
                            severity="high",
                            attack_techniques=[
                                {
                                    "id": "T1110.001",
                                    "name": "Brute Force: Password Guessing",
                                    "tactic": "Credential Access",
                                },
                                {
                                    "id": "T1021.004",
                                    "name": "Remote Services: SSH",
                                    "tactic": "Lateral Movement",
                                },
                            ],
                            evidence_event_ids=ev_ids,
                            evidence={
                                "src_ip": src_ip,
                                "dst_host": dst_host,
                                "failed_count": len(valid_failures),
                                "users_targeted": users,
                                "window_seconds": window_seconds,
                            },
                            anchor_event_id=ev["event_id"],
                        )
                    )
                recent_failures.clear()

    return hits


def _dedup_events_by_id(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate events by non-empty event_id while preserving order."""
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for ev in events:
        eid = str(ev.get("event_id") or "").strip()
        if not eid:
            continue
        if eid in seen:
            continue
        seen.add(eid)
        out.append(ev)
    return out


def correlate_ssh_unusual_source(
    events: list[dict[str, Any]],
    *,
    window_seconds: float = 300.0,
) -> list[CorrelationHit]:
    """Correlate accepted SSH logins with Zeek conn.log port 22 flows when user has a known baseline and source IP deviates."""
    deduped = _dedup_events_by_id(events)
    ssh_successes = [
        e for e in deduped
        if _is_ssh_auth_event(e) and int(e.get("status_id", 1)) == 1
    ]
    zeek_ssh = [
        e for e in deduped
        if e.get("event_class") == "network_activity"
        and int((e.get("destination") or e.get("dst_endpoint") or {}).get("port") or 0) == 22
    ]
    if not ssh_successes or not zeek_ssh:
        return []

    hits: list[CorrelationHit] = []
    for auth_ev in ssh_successes:
        auth_ts = _parse_iso_ts(auth_ev.get("event_time") or auth_ev.get("time"))
        if auth_ts is None:
            continue
        src_ip = str((auth_ev.get("source") or auth_ev.get("src_endpoint") or {}).get("ip") or "").strip()
        user = str((auth_ev.get("user") or {}).get("name") or "").strip()
        dst_host = str((auth_ev.get("destination") or auth_ev.get("dst_endpoint") or {}).get("hostname") or "").strip()
        if not src_ip:
            continue
        known = feature_engine.KNOWN_SOURCE_HOSTS.get(user)
        # Only flag unusual source when an explicit baseline exists for the user
        if not known or src_ip in known:
            continue

        matched_flows = []
        for net_ev in zeek_ssh:
            net_ts = _parse_iso_ts(net_ev.get("event_time") or net_ev.get("time"))
            net_src = str((net_ev.get("source") or net_ev.get("src_endpoint") or {}).get("ip") or "").strip()
            if net_ts is not None and net_src == src_ip and abs(auth_ts - net_ts) <= window_seconds:
                matched_flows.append(net_ev)

        if matched_flows:
            ev_ids = [auth_ev["event_id"]] + [f["event_id"] for f in matched_flows]
            hits.append(
                CorrelationHit(
                    rule_id="CORR-SSH-UNUSUAL-SRC",
                    title=f"SSH login corroborated with Zeek flow from unusual source {src_ip}",
                    severity="medium",
                    attack_techniques=[
                        {
                            "id": "T1021.004",
                            "name": "Remote Services: SSH",
                            "tactic": "Lateral Movement",
                        }
                    ],
                    evidence_event_ids=ev_ids,
                    evidence={
                        "src_ip": src_ip,
                        "dst_host": dst_host,
                        "user": user,
                        "zeek_flow_count": len(matched_flows),
                    },
                    anchor_event_id=auth_ev["event_id"],
                )
            )
    return hits


def correlate_zeek_network_scan(
    events: list[dict[str, Any]],
    *,
    window_seconds: float = 60.0,
    min_targets: int = 5,
) -> list[CorrelationHit]:
    """Detect port/host scanning over Zeek conn.log (S0/REJ/RSTO short failed probes)."""
    net_events = [e for e in _dedup_events_by_id(events) if e.get("event_class") == "network_activity"]
    by_src: dict[str, list[tuple[float, str, int, str]]] = {}

    for ev in net_events:
        src_ip = str((ev.get("source") or ev.get("src_endpoint") or {}).get("ip") or "").strip()
        dst = ev.get("destination") or ev.get("dst_endpoint") or {}
        dst_ip = str(dst.get("ip") or "").strip()
        dst_port = dst.get("port")
        ts = _parse_iso_ts(ev.get("event_time") or ev.get("time"))
        eid = str(ev.get("event_id") or "").strip()
        if not src_ip or not dst_ip or dst_port is None or ts is None or not eid:
            continue

        conn_state = str(
            (ev.get("connection_info") or {}).get("state")
            or ((ev.get("unmapped") or {}).get("zeek") or {}).get("conn_state")
            or ""
        ).upper()
        dur_ms = (ev.get("traffic") or {}).get("duration_ms")
        if conn_state not in ("S0", "REJ", "RSTO", "RSTOS0"):
            continue
        if dur_ms is not None and dur_ms > 1000:
            continue

        by_src.setdefault(src_ip, []).append((ts, dst_ip, int(dst_port), eid))

    hits: list[CorrelationHit] = []
    for src_ip, probes in sorted(by_src.items()):
        probes.sort(key=lambda x: (x[0], x[3]))
        # Sliding window
        left = 0
        best_window: list[tuple[float, str, int, str]] = []
        for right in range(len(probes)):
            while probes[right][0] - probes[left][0] > window_seconds:
                left += 1
            window = probes[left : right + 1]
            distinct_targets = {(p[1], p[2]) for p in window}
            if len(distinct_targets) >= min_targets and len(window) > len(best_window):
                best_window = list(window)

        if best_window:
            distinct_ips = sorted({p[1] for p in best_window})
            distinct_ports = sorted({p[2] for p in best_window})
            techs = [
                {
                    "id": "T1046",
                    "name": "Network Service Discovery",
                    "tactic": "Discovery",
                }
            ]
            if len(distinct_ips) >= 3:
                techs.append(
                    {
                        "id": "T1018",
                        "name": "Remote System Discovery",
                        "tactic": "Discovery",
                    }
                )
            hits.append(
                CorrelationHit(
                    rule_id="CORR-ZEEK-SCAN",
                    title=f"Network scan detected from {src_ip}",
                    severity="medium",
                    attack_techniques=techs,
                    evidence_event_ids=[p[3] for p in best_window],
                    evidence={
                        "src_ip": src_ip,
                        "distinct_target_ips": distinct_ips,
                        "distinct_ports": distinct_ports[:25],
                        "probe_count": len(best_window),
                    },
                    anchor_event_id=best_window[0][3],
                )
            )
    return hits


def correlate_zeek_beaconing(
    events: list[dict[str, Any]],
    *,
    min_flows: int = 4,
    max_cv: float = 0.25,
    min_mean_delta_s: float = 1.0,
) -> list[CorrelationHit]:
    """Detect low-variance periodic beaconing over Zeek conn.log.

    Note: T1071.001 / T1071 covers periodic C2 channel cadence; T1105 tool transfer
    requires Zeek files.log (currently unsupported).
    """
    net_events = [e for e in _dedup_events_by_id(events) if e.get("event_class") == "network_activity"]
    by_flow: dict[tuple[str, str, int], list[tuple[float, dict[str, Any]]]] = {}

    for ev in net_events:
        src_ip = str((ev.get("source") or ev.get("src_endpoint") or {}).get("ip") or "").strip()
        dst = ev.get("destination") or ev.get("dst_endpoint") or {}
        dst_ip = str(dst.get("ip") or "").strip()
        dst_port = dst.get("port")
        ts = _parse_iso_ts(ev.get("event_time") or ev.get("time"))
        eid = str(ev.get("event_id") or "").strip()
        if not src_ip or not dst_ip or dst_port is None or ts is None or not eid:
            continue
        by_flow.setdefault((src_ip, dst_ip, int(dst_port)), []).append((ts, ev))

    hits: list[CorrelationHit] = []
    for (src_ip, dst_ip, dst_port), seq in sorted(by_flow.items()):
        if len(seq) < min_flows:
            continue
        seq.sort(key=lambda x: (x[0], x[1]["event_id"]))
        deltas = [seq[i][0] - seq[i - 1][0] for i in range(1, len(seq))]
        mean_d = sum(deltas) / len(deltas)
        if mean_d < min_mean_delta_s:
            continue
        variance = sum((d - mean_d) ** 2 for d in deltas) / len(deltas)
        cv = math.sqrt(variance) / mean_d
        if cv <= max_cv:
            is_web = dst_port in (80, 443, 8080, 8443)
            tech = (
                {"id": "T1071.001", "name": "Application Layer Protocol: Web Protocols", "tactic": "Command and Control"}
                if is_web
                else {"id": "T1071", "name": "Application Layer Protocol", "tactic": "Command and Control"}
            )
            hits.append(
                CorrelationHit(
                    rule_id="CORR-ZEEK-BEACON",
                    title=f"Periodic beaconing cadence ({src_ip} -> {dst_ip}:{dst_port})",
                    severity="high",
                    attack_techniques=[tech],
                    evidence_event_ids=[item[1]["event_id"] for item in seq],
                    evidence={
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "dst_port": dst_port,
                        "flow_count": len(seq),
                        "mean_interval_s": round(mean_d, 2),
                        "coeff_variation": round(cv, 4),
                    },
                    anchor_event_id=seq[0][1]["event_id"],
                )
            )
    return hits


def correlate_zeek_outbound_volume(
    events: list[dict[str, Any]],
    *,
    c2_dst_ips: set[str] | None = None,
    min_orig_bytes: int = 500_000,
    ratio_threshold: float = 5.0,
) -> list[CorrelationHit]:
    """Detect asymmetric high outbound data volume in Zeek conn.log."""
    net_events = [e for e in _dedup_events_by_id(events) if e.get("event_class") == "network_activity"]
    by_pair: dict[tuple[str, str], list[dict[str, Any]]] = {}

    for ev in net_events:
        src_ip = str((ev.get("source") or ev.get("src_endpoint") or {}).get("ip") or "").strip()
        dst_ip = str((ev.get("destination") or ev.get("dst_endpoint") or {}).get("ip") or "").strip()
        traffic = ev.get("traffic") or {}
        bout = traffic.get("bytes_out")
        eid = str(ev.get("event_id") or "").strip()
        if not src_ip or not dst_ip or bout is None or not eid:
            continue
        by_pair.setdefault((src_ip, dst_ip), []).append(ev)

    hits: list[CorrelationHit] = []
    c2_ips = c2_dst_ips or set()
    for (src_ip, dst_ip), pair_evs in sorted(by_pair.items()):
        total_out = sum(int((e.get("traffic") or {}).get("bytes_out") or 0) for e in pair_evs)
        total_in = sum(int((e.get("traffic") or {}).get("bytes_in") or 0) for e in pair_evs)
        if total_out >= min_orig_bytes and total_out >= ratio_threshold * max(total_in, 1):
            is_c2 = dst_ip in c2_ips
            tech = (
                {"id": "T1041", "name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration"}
                if is_c2
                else {"id": "T1048", "name": "Exfiltration Over Alternative Protocol", "tactic": "Exfiltration"}
            )
            hits.append(
                CorrelationHit(
                    rule_id="CORR-ZEEK-EXFIL",
                    title=f"Candidate asymmetric outbound volume ({src_ip} -> {dst_ip})",
                    severity="high" if is_c2 else "medium",
                    attack_techniques=[tech],
                    evidence_event_ids=[e["event_id"] for e in pair_evs],
                    evidence={
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "bytes_out": total_out,
                        "bytes_in": total_in,
                        "c2_corroborated": is_c2,
                        "classification_status": "candidate",
                    },
                    anchor_event_id=pair_evs[0]["event_id"],
                )
            )
    return hits


def correlate_sudo_activity(events: list[dict[str, Any]]) -> list[CorrelationHit]:
    """Detect sudo privilege elevation commands using accurate T1548.003 (Sudo and Sudo Caching).

    Does NOT claim file read success when only a sudo command invocation is logged.
    """
    hits: list[CorrelationHit] = []
    for ev in _dedup_events_by_id(events):
        if ev.get("event_class") != "process_activity":
            continue
        unmapped = ev.get("unmapped") or {}
        if unmapped.get("authorized_activity"):
            continue
        proc = ev.get("process") or {}
        pname = str(proc.get("name") or "").lower()
        cmd = str(proc.get("cmd_line") or "").lower()
        if pname == "sudo" or "sudo" in unmapped or cmd.startswith("sudo "):
            hits.append(
                CorrelationHit(
                    rule_id="CORR-SUDO-ACTIVITY",
                    title=f"Sudo elevation command invoked ({proc.get('cmd_line', 'sudo')})",
                    severity="medium",
                    attack_techniques=[
                        {
                            "id": "T1548.003",
                            "name": "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
                            "tactic": "Privilege Escalation",
                        }
                    ],
                    evidence_event_ids=[ev["event_id"]],
                    evidence={
                        "process.name": proc.get("name", "sudo"),
                        "process.cmd_line": proc.get("cmd_line", ""),
                        "file_access_verified": bool((unmapped.get("sudo") or {}).get("file_access_verified", False)),
                    },
                    anchor_event_id=ev["event_id"],
                )
            )
    return hits


def evaluate_correlations(events: list[dict[str, Any]]) -> list[CorrelationHit]:
    """Run all deterministic multi-event correlation analytics on an event batch."""
    if not events:
        return []
    deduped = _dedup_events_by_id(events)
    hits: list[CorrelationHit] = []
    hits.extend(correlate_ssh_brute_force(deduped))
    hits.extend(correlate_ssh_unusual_source(deduped))
    hits.extend(correlate_zeek_network_scan(deduped))
    beacon_hits = correlate_zeek_beaconing(deduped)
    hits.extend(beacon_hits)
    c2_ips = {h.evidence["dst_ip"] for h in beacon_hits if "dst_ip" in h.evidence}
    hits.extend(correlate_zeek_outbound_volume(deduped, c2_dst_ips=c2_ips))
    hits.extend(correlate_sudo_activity(deduped))
    return hits


def stable_correlation_finding_id(hit: CorrelationHit, site: str, scenario_id: str) -> str:
    blob = "|".join([scenario_id, hit.rule_id, site, ",".join(hit.evidence_event_ids)])
    return "FND-" + hashlib.sha256(blob.encode("utf-8")).hexdigest()[:10].upper()
