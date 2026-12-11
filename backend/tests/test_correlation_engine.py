"""Tests for the deterministic multi-event correlation analytics engine."""
from __future__ import annotations

from app.services import ocsf
from app.services.detection.correlation_engine import (
    correlate_ssh_brute_force,
    correlate_ssh_unusual_source,
    correlate_sudo_activity,
    correlate_zeek_beaconing,
    correlate_zeek_network_scan,
    correlate_zeek_outbound_volume,
    evaluate_correlations,
)
from app.services.parsers.ssh_auth_to_ocsf import classify_and_parse_auth_log_line


def _ssh_ev(eid: str, ts: str, src_ip: str, dst_host: str, user: str, success: bool) -> dict:
    return ocsf.build_authentication(
        event_id=eid,
        time=ts,
        user=user,
        src_ip=src_ip,
        src_host=src_ip,
        dst_host=dst_host,
        success=success,
        auth_protocol="ssh",
        site_id="site-01",
        scenario_id="",
    )


def _zeek_ev(
    eid: str,
    ts: str,
    src_ip: str,
    dst_ip: str,
    dst_port: int,
    *,
    conn_state: str = "SF",
    duration_ms: int = 50,
    bytes_out: int = 100,
    bytes_in: int = 200,
) -> dict:
    ev = ocsf.build_network_activity(
        event_id=eid,
        time=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol="tcp",
        bytes_out=bytes_out,
        bytes_in=bytes_in,
        duration_ms=duration_ms,
        site_id="site-01",
        scenario_id="",
    )
    ev["connection_info"]["state"] = conn_state
    return ev


def test_ssh_brute_force_ubuntu_sequence_and_citation():
    lines = [
        "2026-10-13T14:03:11.230145+00:00 ubuntu sshd[3010]: Failed password for invalid user admin from 192.168.56.102 port 49716 ssh2",
        "2026-10-13T14:03:15.540192+00:00 ubuntu sshd[3015]: Failed password for root from 192.168.56.102 port 49717 ssh2",
        "2026-10-13T14:03:19.810249+00:00 ubuntu sshd[3020]: Failed password for invalid user guest from 192.168.56.102 port 49718 ssh2",
        "2026-10-13T14:03:23.940120+00:00 ubuntu sshd[3025]: Failed password for invalid user support from 192.168.56.102 port 49719 ssh2",
        "2026-10-13T14:03:31.450192+00:00 ubuntu sshd[3032]: Accepted password for vboxuser from 192.168.56.102 port 49721 ssh2",
        "2026-10-13T14:03:31.460000+00:00 ubuntu sshd[3032]: pam_unix(sshd:session): session opened for user vboxuser(uid=1000)",
        "2026-10-13T14:05:00.000000+00:00 ubuntu sshd[3032]: pam_unix(sshd:session): session closed for user vboxuser",
    ]
    events = [classify_and_parse_auth_log_line(l).event for l in lines]
    ssh_only_ids = [e["event_id"] for e in events[:5]]

    hits = correlate_ssh_brute_force(events)
    assert len(hits) == 1
    hit = hits[0]
    assert hit.detection_source == "custom_correlation"
    assert hit.evidence_event_ids == ssh_only_ids
    tech_ids = {t["id"] for t in hit.attack_techniques}
    assert tech_ids == {"T1110.001", "T1021.004"}


def test_ssh_brute_force_rejects_unrelated_hosts_ips_windows_and_duplicates():
    # Different source IPs -> must NOT merge
    diff_ip = [
        _ssh_ev("F1", "2026-10-13T14:00:00+00:00", "10.0.0.1", "ubuntu", "admin", False),
        _ssh_ev("F2", "2026-10-13T14:00:05+00:00", "10.0.0.2", "ubuntu", "admin", False),
        _ssh_ev("OK", "2026-10-13T14:00:10+00:00", "10.0.0.3", "ubuntu", "vboxuser", True),
    ]
    assert correlate_ssh_brute_force(diff_ip) == []

    # Different destination hosts -> must NOT merge
    diff_dst = [
        _ssh_ev("F1", "2026-10-13T14:00:00+00:00", "10.0.0.1", "host-a", "admin", False),
        _ssh_ev("F2", "2026-10-13T14:00:05+00:00", "10.0.0.1", "host-a", "root", False),
        _ssh_ev("OK", "2026-10-13T14:00:10+00:00", "10.0.0.1", "host-b", "vboxuser", True),
    ]
    assert correlate_ssh_brute_force(diff_dst) == []

    # Out of 300s window -> must NOT correlate
    stale = [
        _ssh_ev("F1", "2026-10-13T14:00:00+00:00", "10.0.0.1", "ubuntu", "admin", False),
        _ssh_ev("F2", "2026-10-13T14:00:05+00:00", "10.0.0.1", "ubuntu", "root", False),
        _ssh_ev("OK", "2026-10-13T14:20:00+00:00", "10.0.0.1", "ubuntu", "vboxuser", True),
    ]
    assert correlate_ssh_brute_force(stale) == []

    # Duplicate copies of a single failure must NOT inflate threshold (>=2)
    dup = [
        _ssh_ev("F1", "2026-10-13T14:00:00+00:00", "10.0.0.1", "ubuntu", "admin", False),
        _ssh_ev("F1", "2026-10-13T14:00:00+00:00", "10.0.0.1", "ubuntu", "admin", False),
        _ssh_ev("F1", "2026-10-13T14:00:00+00:00", "10.0.0.1", "ubuntu", "admin", False),
        _ssh_ev("OK", "2026-10-13T14:00:10+00:00", "10.0.0.1", "ubuntu", "vboxuser", True),
    ]
    assert correlate_ssh_brute_force(dup) == []

    # Missing timestamp or missing event_id must NOT crash or falsely correlate
    missing_meta = [
        {"event_class": "authentication", "status_id": 2, "source": {"ip": "10.0.0.1"}, "destination": {"hostname": "ubuntu"}},
        _ssh_ev("", "2026-10-13T14:00:10+00:00", "10.0.0.1", "ubuntu", "vboxuser", True),
    ]
    assert correlate_ssh_brute_force(missing_meta) == []


def test_ssh_unusual_source_requires_baseline():
    # User without baseline -> no false unusual-source finding
    no_baseline = [
        _ssh_ev("A1", "2026-10-13T14:00:00+00:00", "192.168.56.102", "ubuntu", "vboxuser", True),
        _zeek_ev("Z1", "2026-10-13T14:00:01+00:00", "192.168.56.102", "192.168.56.101", 22),
    ]
    assert correlate_ssh_unusual_source(no_baseline) == []

    # User WITH baseline ("maint-user" -> {"maint-jump-01", "10.20.0.5"}) logging in from unseen IP
    with_baseline = [
        _ssh_ev("A2", "2026-10-13T14:00:00+00:00", "203.0.113.99", "scada-hist-01", "maint-user", True),
        _zeek_ev("Z2", "2026-10-13T14:00:02+00:00", "203.0.113.99", "10.20.0.20", 22),
    ]
    hits = correlate_ssh_unusual_source(with_baseline)
    assert len(hits) == 1
    assert hits[0].evidence_event_ids == ["A2", "Z2"]
    assert hits[0].attack_techniques[0]["id"] == "T1021.004"


def test_zeek_scan_beacon_and_exfil_correlations():
    # 1. Scan across 3 distinct hosts and 5 targets within 60s
    scan_evs = [
        _zeek_ev("S1", "2026-10-13T14:10:00+00:00", "192.168.56.102", "192.168.56.101", 22, conn_state="REJ", duration_ms=5),
        _zeek_ev("S2", "2026-10-13T14:10:01+00:00", "192.168.56.102", "192.168.56.101", 80, conn_state="S0", duration_ms=5),
        _zeek_ev("S3", "2026-10-13T14:10:02+00:00", "192.168.56.102", "192.168.56.103", 445, conn_state="S0", duration_ms=5),
        _zeek_ev("S4", "2026-10-13T14:10:03+00:00", "192.168.56.102", "192.168.56.104", 3389, conn_state="REJ", duration_ms=5),
        _zeek_ev("S5", "2026-10-13T14:10:04+00:00", "192.168.56.102", "192.168.56.104", 5985, conn_state="S0", duration_ms=5),
    ]
    scan_hits = correlate_zeek_network_scan(scan_evs)
    assert len(scan_hits) == 1
    assert {t["id"] for t in scan_hits[0].attack_techniques} == {"T1046", "T1018"}
    assert set(scan_hits[0].evidence_event_ids) == {"S1", "S2", "S3", "S4", "S5"}

    # 2. Periodic beacon (every 30s) + asymmetric outbound exfil to same C2 IP
    beacon_evs = [
        _zeek_ev("B1", "2026-10-13T14:20:00+00:00", "192.168.56.101", "203.0.113.50", 443, bytes_out=200, bytes_in=150),
        _zeek_ev("B2", "2026-10-13T14:20:30+00:00", "192.168.56.101", "203.0.113.50", 443, bytes_out=200, bytes_in=150),
        _zeek_ev("B3", "2026-10-13T14:21:00+00:00", "192.168.56.101", "203.0.113.50", 443, bytes_out=200, bytes_in=150),
        _zeek_ev("B4", "2026-10-13T14:21:30+00:00", "192.168.56.101", "203.0.113.50", 443, bytes_out=900_000, bytes_in=500),
    ]
    beacon_hits = correlate_zeek_beaconing(beacon_evs)
    assert len(beacon_hits) == 1
    assert beacon_hits[0].attack_techniques[0]["id"] == "T1071.001"

    exfil_hits = correlate_zeek_outbound_volume(beacon_evs, c2_dst_ips={"203.0.113.50"})
    assert len(exfil_hits) == 1
    assert exfil_hits[0].attack_techniques[0]["id"] == "T1041"


def test_sudo_correlation_uses_t1548_003_without_file_read_claim():
    sudo_line = "2026-10-13T14:04:12.890124+00:00 ubuntu sudo: vboxuser : TTY=pts/1 ; PWD=/home/vboxuser ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow"
    ev = classify_and_parse_auth_log_line(sudo_line).event
    hits = correlate_sudo_activity([ev])
    assert len(hits) == 1
    assert hits[0].attack_techniques[0]["id"] == "T1548.003"
    assert hits[0].evidence["file_access_verified"] is False
    # evaluate_correlations returns consistent result
    all_hits = evaluate_correlations([ev, ev])
    assert len(all_hits) == 1
