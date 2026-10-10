"""Tests for SSH syslog authentication -> OCSF parser."""
from __future__ import annotations

import pytest

from app.services import graph_builder, normalizer
from app.services.parsers.ssh_auth_to_ocsf import (
    SshAuthParseError,
    classify_and_parse_auth_log_line,
    parse_auth_log_line,
)


@pytest.fixture
def ssh_success_line() -> str:
    """Fixture for successful SSH login matching Scenario 1."""
    return "Jan 15 02:00:20 target-web-01 sshd[2845]: Accepted password for sysops from 203.0.113.45 port 54321 ssh2"


@pytest.fixture
def ssh_failure_line() -> str:
    """Fixture for failed SSH attempt matching Scenario 1 brute-force bursts."""
    return "Jan 15 02:00:05 target-web-01 sshd[2840]: Failed password for sysops from 203.0.113.45 port 54320 ssh2"


def test_ssh_auth_success_values_correct(ssh_success_line):
    """Verify parse_auth_log_line on successful authentication."""
    result = parse_auth_log_line(
        ssh_success_line,
        site_id="site-01",
        scenario_id="SCENARIO_1_SSH_COMPROMISE",
        collection_year=2026,
    )

    # Value-level assertions
    assert result["user"]["name"] == "sysops"
    assert result["src_endpoint"]["ip"] == "203.0.113.45"
    assert result["src_endpoint"]["port"] == 54321
    assert result["dst_endpoint"]["hostname"] == "target-web-01"
    assert result["is_success"] is True
    assert result["status_id"] == 1
    assert result["activity_id"] == 1
    assert result["class_uid"] == 3002
    assert result["event_class"] == "authentication"
    assert result["time"] == "2026-01-15T02:00:20+00:00"

    # Pipeline integration: normalizer
    norm = normalizer.normalize(result)
    assert norm.event_class == "authentication"
    assert norm.user_json.get("name") == "sysops"
    assert norm.source_json.get("ip") == "203.0.113.45"

    # Pipeline integration: graph_builder
    graph = graph_builder.build_graph([result])
    node_ids = {n["id"] for n in graph["nodes"]}
    assert "attacker_ip:203.0.113.45" in node_ids
    assert "user:sysops" in node_ids
    assert "target_host:target-web-01" in node_ids


def test_ssh_auth_failure_values_correct(ssh_failure_line):
    """Verify parse_auth_log_line on failed authentication."""
    result = parse_auth_log_line(
        ssh_failure_line,
        site_id="site-01",
        scenario_id="SCENARIO_1_SSH_COMPROMISE",
        collection_year=2026,
    )

    # Value-level assertions
    assert result["user"]["name"] == "sysops"
    assert result["src_endpoint"]["ip"] == "203.0.113.45"
    assert result["src_endpoint"]["port"] == 54320
    assert result["dst_endpoint"]["hostname"] == "target-web-01"
    assert result["is_success"] is False
    assert result["status_id"] == 2
    assert result["activity_id"] == 2
    assert result["class_uid"] == 3002
    assert result["event_class"] == "authentication"
    assert result["time"] == "2026-01-15T02:00:05+00:00"

    # Pipeline integration: normalizer
    norm = normalizer.normalize(result)
    assert norm.event_class == "authentication"
    assert norm.status_id == 2


@pytest.mark.parametrize(
    "malformed_line,error_match",
    [
        (
            # Random unrelated syslog message
            "Jan 15 02:00:00 host kernel: [    0.000000] Linux version 6.5.0",
            "does not contain a recognized SSH auth event",
        ),
        (
            # Incomplete SSH log line
            "Jan 15 02:00:20 host sshd[123]: Accepted password for",
            "does not contain a recognized SSH auth event",
        ),
        (
            # Missing IP
            "Jan 15 02:00:20 host sshd[123]: Failed password for root from",
            "does not contain a recognized SSH auth event",
        ),
        (
            # Missing timestamp with no override
            "Accepted password for sysops from 203.0.113.45 port 22 ssh2",
            "Missing timestamp in auth log line",
        ),
        (
            # BSD timestamp without collection_year
            "Jan 15 02:00:20 host sshd[123]: Accepted password for sysops from 203.0.113.45 port 22 ssh2",
            "BSD syslog timestamp lacks year",
        ),
        (
            # Empty string
            "",
            "Auth log line is empty",
        ),
        (
            # None
            None,
            "cannot be None",
        ),
        (
            # Unsupported type
            ["invalid"],
            "must be a string",
        ),
    ],
)
def test_parse_auth_log_line_malformed_input_raises_exception(malformed_line, error_match):
    """Assert malformed or unparseable lines raise SshAuthParseError."""
    with pytest.raises(SshAuthParseError, match=error_match):
        parse_auth_log_line(malformed_line, collection_year=2026 if "kernel:" in str(malformed_line) or "Accepted password for" == str(malformed_line)[-21:] or "Failed password for root from" in str(malformed_line) else None)


def test_ubuntu_iso_ssh_and_non_colliding_ids():
    """Verify Ubuntu ISO-8601 timestamps, invalid user flag, and unique event IDs."""
    lines = [
        "2026-10-13T14:03:11.230145+00:00 ubuntu sshd[3010]: Failed password for invalid user admin from 192.168.56.102 port 49716 ssh2",
        "2026-10-13T14:03:15.540192+00:00 ubuntu sshd[3015]: Failed password for root from 192.168.56.102 port 49717 ssh2",
        "2026-10-13T14:03:31.450192+00:00 ubuntu sshd[3032]: Accepted password for vboxuser from 192.168.56.102 port 49721 ssh2",
    ]
    parsed = [parse_auth_log_line(l) for l in lines]
    assert len({e["event_id"] for e in parsed}) == 3
    assert parsed[0]["user"]["name"] == "admin"
    assert parsed[0]["unmapped"]["ssh_auth"]["invalid_user"] is True
    assert parsed[0]["is_success"] is False
    assert parsed[1]["user"]["name"] == "root"
    assert parsed[1]["unmapped"]["ssh_auth"]["invalid_user"] is False
    assert parsed[2]["user"]["name"] == "vboxuser"
    assert parsed[2]["is_success"] is True
    assert parsed[2]["dst_endpoint"]["hostname"] == "ubuntu"
    assert parsed[2]["site_id"] == "site-unknown"
    assert parsed[2]["unmapped"]["scenario_id"] == ""


def test_bsd_collection_year_not_hardcoded():
    """Verify BSD timestamp respects explicit collection_year rather than hardcoding 2026."""
    line = "Jan 15 02:00:20 host sshd[123]: Accepted password for ops from 198.51.100.10 port 50001 ssh2"
    ev_2025 = parse_auth_log_line(line, collection_year=2025)
    assert ev_2025["time"].startswith("2025-01-15T02:00:20")


def test_mixed_auth_log_classification_sudo_pam_ignored_and_rejected():
    """Verify mixed auth.log classifies sudo, PAM, ignored lifecycle, and rejected lines accurately."""
    sudo_line = "2026-10-13T14:04:12.890124+00:00 ubuntu sudo: vboxuser : TTY=pts/1 ; PWD=/home/vboxuser ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow"
    res_sudo = classify_and_parse_auth_log_line(sudo_line)
    assert res_sudo.status == "parsed"
    ev_sudo = res_sudo.event
    assert ev_sudo["class_uid"] == 1007
    assert ev_sudo["event_class"] == "process_activity"
    assert ev_sudo["user"]["name"] == "vboxuser"
    assert ev_sudo["process"]["name"] == "sudo"
    assert ev_sudo["unmapped"]["sudo"]["target_user"] == "root"
    assert ev_sudo["unmapped"]["sudo"]["command"] == "/usr/bin/cat /etc/shadow"
    assert ev_sudo["unmapped"]["sudo"]["file_access_verified"] is False
    assert "file" not in ev_sudo

    pam_open = "2026-10-13T14:03:31.500000+00:00 ubuntu sshd[3032]: pam_unix(sshd:session): session opened for user vboxuser(uid=1000)"
    pam_close = "2026-10-13T14:05:00.000000+00:00 ubuntu sshd[3032]: pam_unix(sshd:session): session closed for user vboxuser"
    r_open = classify_and_parse_auth_log_line(pam_open)
    r_close = classify_and_parse_auth_log_line(pam_close)
    assert r_open.status == "parsed" and r_open.event["status_id"] == 1 and r_open.event["activity_id"] == 1
    assert r_close.status == "parsed" and r_close.event["status_id"] == 1 and r_close.event["activity_id"] == 2
    assert r_close.event["auth_protocol"] == "pam:sshd"

    for ign in [
        "2026-10-13T14:03:10.100000+00:00 ubuntu sshd[3010]: Connection from 192.168.56.102 port 49716 on 192.168.56.101 port 22 rdomain \"\"",
        "2026-10-13T14:03:11.300000+00:00 ubuntu sshd[3010]: Connection closed by invalid user admin 192.168.56.102 port 49716 [preauth]",
        "2026-10-13T14:03:31.600000+00:00 ubuntu systemd-logind[800]: New session 12 of user vboxuser.",
    ]:
        r_ign = classify_and_parse_auth_log_line(ign)
        assert r_ign.status == "ignored", f"Expected ignored for {ign}, got {r_ign}"

    r_bad = classify_and_parse_auth_log_line(
        "2026-10-13T14:03:31.600000+00:00 ubuntu sshd[3032]: Accepted password for"
    )
    assert r_bad.status == "rejected"
