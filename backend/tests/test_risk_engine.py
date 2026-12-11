from app.services import anomaly, risk_engine, scenario_engine


def test_anomaly_weights_sum_to_one():
    assert round(sum(anomaly.WEIGHTS.values()), 6) == 1.0


def test_deterministic_score_bounds():
    feats = {k: 1.0 for k in anomaly.WEIGHTS}
    feats["privilege_action_count"] = 5.0
    s = anomaly.deterministic_score(feats)
    assert 0.0 <= s <= 1.0


def test_decoy_dominates_score():
    base = {k: 0.0 for k in anomaly.WEIGHTS}
    decoy = dict(base, decoy_interaction=1.0)
    assert anomaly.deterministic_score(decoy) >= 0.20


def test_ssh_scenario_produces_high_incident():
    ev = scenario_engine.build_events("SCENARIO_1_SSH_COMPROMISE")
    res = risk_engine.evaluate(ev, "SCENARIO_1_SSH_COMPROMISE")
    assert res["incident"] is not None
    assert res["incident"]["risk_score"] >= 60
    rule_ids = {f["rule_id"] for f in res["findings"]}
    assert "R-SSH-BRUTE" in rule_ids


def test_insider_scenario_is_elevated():
    ev = scenario_engine.build_events("SCENARIO_2_INSIDER_MISUSE")
    res = risk_engine.evaluate(ev, "SCENARIO_2_INSIDER_MISUSE")
    assert res["incident"]["risk_score"] >= 80
    assert any(f["rule_id"] == "R-CANARY-ACCESS" for f in res["findings"])


def test_benign_scenario_downgraded():
    ev = scenario_engine.build_events("SCENARIO_4_BENIGN_MAINTENANCE")
    res = risk_engine.evaluate(ev, "SCENARIO_4_BENIGN_MAINTENANCE")
    # authorised maintenance => low anomaly, informational incident created
    assert res["anomaly_score"] < 0.3
    assert res["incident"] is not None
    assert res["incident"]["risk_score"] <= 15.0


def test_findings_cite_evidence():
    ev = scenario_engine.build_events("SCENARIO_1_SSH_COMPROMISE")
    res = risk_engine.evaluate(ev, "SCENARIO_1_SSH_COMPROMISE")
    valid_ids = {e["event_id"] for e in ev}
    for f in res["findings"]:
        assert f["evidence_event_ids"]
        assert all(eid in valid_ids for eid in f["evidence_event_ids"])


def test_ssh_brute_rule_requires_matching_src_dst_and_sudo_uses_t1548_003():
    from app.services import ocsf

    unrelated = [
        ocsf.build_authentication(
            event_id="U1", time="2026-10-13T14:00:00+00:00", user="admin",
            src_ip="10.0.0.1", src_host="10.0.0.1", dst_host="host-a",
            success=False, site_id="site-01", scenario_id="",
        ),
        ocsf.build_authentication(
            event_id="U2", time="2026-10-13T14:00:05+00:00", user="root",
            src_ip="10.0.0.2", src_host="10.0.0.2", dst_host="host-a",
            success=False, site_id="site-01", scenario_id="",
        ),
        ocsf.build_authentication(
            event_id="U3", time="2026-10-13T14:00:10+00:00", user="ops",
            src_ip="10.0.0.3", src_host="10.0.0.3", dst_host="host-b",
            success=True, site_id="site-01", scenario_id="",
        ),
    ]
    res_unrelated = risk_engine.evaluate(unrelated)
    assert not any(f["rule_id"] == "R-SSH-BRUTE" for f in res_unrelated["findings"])

    sudo_ev = ocsf.build_process_activity(
        event_id="SUDO-1", time="2026-10-13T14:04:12+00:00", user="vboxuser",
        host="ubuntu", process_name="sudo", cmd_line="sudo /usr/bin/cat /etc/shadow",
        site_id="site-01", scenario_id="",
    )
    res_sudo = risk_engine.evaluate([sudo_ev])
    priv = [f for f in res_sudo["findings"] if f["rule_id"] == "R-PRIV-ACTION"][0]
    tids = {t["id"] for t in priv["attack_techniques"]}
    assert "T1548.003" in tids
    assert "T1548.001" not in tids
    assert "T1003.008" not in tids
