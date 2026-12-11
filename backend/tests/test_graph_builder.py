from app.services import graph_builder, scenario_engine


def test_graph_min_size():
    ev = scenario_engine.build_events("SCENARIO_1_SSH_COMPROMISE")
    g = graph_builder.build_graph(ev, "INC-TEST")
    assert len(g["nodes"]) >= 5
    assert len(g["edges"]) >= 4


def test_graph_determinism():
    ev = scenario_engine.build_events("SCENARIO_1_SSH_COMPROMISE")
    g1 = graph_builder.build_graph(ev, "INC-TEST")
    g2 = graph_builder.build_graph(ev, "INC-TEST")
    assert graph_builder.graph_signature(g1) == graph_builder.graph_signature(g2)
    # positions deterministic too
    assert [n["position"] for n in g1["nodes"]] == [n["position"] for n in g2["nodes"]]


def test_expected_pathway_nodes():
    ev = scenario_engine.build_events("SCENARIO_1_SSH_COMPROMISE")
    g = graph_builder.build_graph(ev)
    types = {n["type"] for n in g["nodes"]}
    # source IP -> user -> source host -> target host -> process -> payload
    for expected in ("attacker_ip", "user", "source_host", "target_host", "process", "payload"):
        assert expected in types, f"missing {expected}"


def test_attack_technique_labels_grounded():
    ev = scenario_engine.build_events("SCENARIO_1_SSH_COMPROMISE")
    g = graph_builder.build_graph(ev)
    techniques = {e["technique_id"] for e in g["edges"] if e["technique_id"]}
    assert "T1021.004" in techniques  # SSH lateral movement
    assert "T1105" in techniques      # payload transfer
    # every technique edge must cite evidence
    for e in g["edges"]:
        if e["technique_id"]:
            assert e["evidence_event_ids"], f"technique edge {e['id']} lacks evidence"


def test_canary_creates_decoy_node():
    ev = scenario_engine.build_events("SCENARIO_2_INSIDER_MISUSE")
    g = graph_builder.build_graph(ev)
    assert any(n["type"] == "decoy" for n in g["nodes"])


def test_lsass_edge_from_sigma():
    """LSASS process event -> technique_id T1003.001 sourced from Sigma, not hardcoded.

    This technique has no prior hardcoded equivalent in graph_builder.py, so its
    presence on the edge proves the result genuinely came from SigmaEngine.
    The evidence dict (field->value) must trace back to the actual Sigma match.
    """
    lsass_ev = {
        "event_id": "EVT-LSASS-001",
        "event_class": "process_activity",
        "event_time": "2026-01-15T03:00:00Z",
        "severity_id": 4,
        "site_id": "site-01",
        "user": {"name": "SYSTEM"},
        "device": {"hostname": "win-dc-01"},
        "process": {
            "name": "lsass.exe",
            "cmd_line": "C:\\Windows\\System32\\lsass.exe",
            "file": {"path": "C:\\Windows\\System32\\lsass.exe"},
        },
    }

    g = graph_builder.build_graph([lsass_ev])

    # Must produce exactly one technique-tagged edge
    tech_edges = [e for e in g["edges"] if e.get("technique_id")]
    assert len(tech_edges) == 1, f"expected 1 technique edge, got {len(tech_edges)}"

    edge = tech_edges[0]

    # Technique ID must be T1003.001 (from the LSASS Sigma rule)
    assert edge["technique_id"] == "T1003.001", (
        f"expected T1003.001 from Sigma, got {edge['technique_id']!r}"
    )

    # Evidence must cite the actual Sigma-matched field/value, not a hardcoded string
    assert "process.file.path" in edge["evidence"], (
        "evidence missing 'process.file.path' — technique_id may be hardcoded, not Sigma-sourced"
    )
    assert edge["evidence"]["process.file.path"].lower().endswith("lsass.exe"), (
        f"evidence value unexpected: {edge['evidence']['process.file.path']!r}"
    )

    # The edge must reference the event ID
    assert "EVT-LSASS-001" in edge["evidence_event_ids"]


def test_graph_retains_all_sigma_matches_and_distinguishes_benign():
    """Verify multi-match Sigma retention without dropping techniques, and benign processes stay clean."""
    from app.services.parsers.sysmon_to_ocsf import extract_xml_events, parse_sysmon_eid1

    doc = """<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <Provider Name="Microsoft-Windows-Sysmon"/>
        <EventID>1</EventID>
        <EventRecordID>5001</EventRecordID>
        <TimeCreated SystemTime="2026-10-13T14:02:12Z"/>
        <Computer>DESKTOP-DLHJ81F</Computer>
      </System>
      <EventData>
        <Data Name="RuleName">technique_id=T1566.001,technique_name=Spearphishing Attachment</Data>
        <Data Name="UtcTime">2026-10-13 14:02:12.000</Data>
        <Data Name="ProcessGuid">{0e47f45a-f1cb-4d8f-9b8b-97a8700e0c02}</Data>
        <Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data>
        <Data Name="CommandLine">cmd.exe /c powershell.exe -ExecutionPolicy Bypass -NoProfile -WindowStyle Hidden</Data>
        <Data Name="User">DESKTOP-DLHJ81F\\vboxuser</Data>
        <Data Name="ParentImage">C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE</Data>
        <Data Name="ParentCommandLine">"C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE" "Invoice_October2026.docm"</Data>
      </EventData>
    </Event></Events>"""
    ev = parse_sysmon_eid1(extract_xml_events(doc)[0], site_id="site-win")
    g = graph_builder.build_graph([ev], "INC-WIN")
    proc_edges = [e for e in g["edges"] if e["id"] == "e:host_proc:DESKTOP-DLHJ81F:cmd.exe"]
    assert len(proc_edges) == 1
    edge = proc_edges[0]
    assert edge["detection_source"] == "sigma_rule"
    assert len(edge["sigma_matches"]) >= 3
    tids = {t["technique_id"] for t in edge["techniques"]}
    assert {"T1059.003", "T1059", "T1204.002", "T1059.001"}.issubset(tids)
    # RuleName T1566.001 must NOT be blindly copied as a confirmed technique
    assert "T1566.001" not in tids

    # Benign notepad event must remain direct_evidence with no technique
    benign_ev = {
        "event_id": "EVT-BENIGN-1",
        "event_class": "process_activity",
        "event_time": "2026-10-13T14:05:00Z",
        "severity_id": 1,
        "site_id": "site-win",
        "user": {"name": "vboxuser"},
        "device": {"hostname": "DESKTOP-DLHJ81F"},
        "process": {"name": "notepad.exe", "cmd_line": "notepad.exe notes.txt", "file": {"path": r"C:\Windows\notepad.exe"}},
    }
    gb = graph_builder.build_graph([benign_ev])
    be = [e for e in gb["edges"] if e["id"] == "e:host_proc:DESKTOP-DLHJ81F:notepad.exe"][0]
    assert be["technique_id"] == ""
    assert be["detection_source"] == "direct_evidence"
    assert be["severity"] == "low"

