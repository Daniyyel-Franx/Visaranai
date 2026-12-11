"""Deterministic temporal attack-graph construction.

The LLM NEVER builds the graph. Given the same events (same order after a
stable sort), this produces identical nodes and edges, including IDs and
positions. ATT&CK labels are attached only where the event evidence supports
them.

Node types: attacker_ip, user, source_host, target_host, process, service,
file, payload, decoy, site, incident.
"""
from __future__ import annotations

from typing import Any

import networkx as nx

from .detection import correlation_engine
from .detection.sigma_engine import Match, SigmaEngine

_SIGMA_ENGINE = SigmaEngine()

# Layer index controls deterministic left-to-right layout.
LAYER = {
    "site": 0,
    "attacker_ip": 1,
    "user": 2,
    "source_host": 3,
    "target_host": 4,
    "process": 5,
    "service": 5,
    "file": 6,
    "payload": 6,
    "decoy": 6,
    "incident": 7,
}

SEV_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEV_FROM_ID = {1: "low", 2: "low", 3: "medium", 4: "high", 5: "critical", 6: "critical"}


def _sev_name(sid: int) -> str:
    return SEV_FROM_ID.get(int(sid), "low")


def _max_sev(a: str, b: str) -> str:
    return a if SEV_RANK.get(a, 1) >= SEV_RANK.get(b, 1) else b


class _GraphState:
    def __init__(self) -> None:
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: dict[str, dict[str, Any]] = {}

    def add_node(self, node_id: str, ntype: str, label: str, severity: str = "low",
                 evidence: list[str] | None = None, extra: dict[str, Any] | None = None) -> str:
        if node_id in self.nodes:
            n = self.nodes[node_id]
            n["data"]["severity"] = _max_sev(n["data"]["severity"], severity)
            for e in (evidence or []):
                if e not in n["data"]["evidence_event_ids"]:
                    n["data"]["evidence_event_ids"].append(e)
            return node_id
        self.nodes[node_id] = {
            "id": node_id,
            "type": ntype,
            "data": {
                "label": label,
                "entity_type": ntype,
                "severity": severity,
                "evidence_event_ids": list(evidence or []),
                **(extra or {}),
            },
        }
        return node_id

    def add_edge(self, edge_id: str, source: str, target: str, label: str, timestamp: str,
                 technique_id: str = "", technique_name: str = "",
                 evidence: list[str] | None = None, severity: str = "low",
                 animated: bool = False, extra: dict[str, Any] | None = None) -> None:
        if edge_id in self.edges:
            existing = self.edges[edge_id]
            for e in (evidence or []):
                if e not in existing["evidence_event_ids"]:
                    existing["evidence_event_ids"].append(e)
            existing["severity"] = _max_sev(existing["severity"], severity)
            existing["animated"] = existing["animated"] or animated
            if technique_id and not existing["technique_id"]:
                existing["technique_id"] = technique_id
                existing["technique_name"] = technique_name
            if extra:
                for k, v in extra.items():
                    if k == "evidence" and isinstance(v, dict) and isinstance(existing.get("evidence"), dict):
                        existing["evidence"].update(v)
                    elif k in ("sigma_matches", "techniques") and isinstance(v, list) and isinstance(existing.get(k), list):
                        for item in v:
                            if item not in existing[k]:
                                existing[k].append(item)
                    else:
                        existing[k] = v
            return
        self.edges[edge_id] = {
            "id": edge_id,
            "source": source,
            "target": target,
            "label": label,
            "timestamp": timestamp,
            "technique_id": technique_id,
            "technique_name": technique_name,
            "evidence_event_ids": list(evidence or []),
            "severity": severity,
            "animated": animated,
            **(extra or {}),
        }


def _sort_key(ev: dict[str, Any]) -> tuple[str, str, str]:
    return (
        ev.get("event_time") or ev.get("time") or "",
        ev.get("received_time") or "",
        ev.get("event_id") or "",
    )


def _pack_sigma_matches(sigma_matches: list[Match]) -> tuple[str, str, dict[str, Any]]:
    """Collapse multiple Sigma matches deterministically without dropping any match."""
    merged_evidence: dict[str, Any] = {}
    packed_matches: list[dict[str, Any]] = []
    techniques: list[dict[str, Any]] = []
    seen_techs: set[str] = set()

    for m in sigma_matches:
        merged_evidence.update(m.evidence)
        packed_matches.append({
            "rule_id": m.rule_id,
            "rule_title": m.rule_title,
            "technique_ids": list(m.technique_ids),
            "tactics": list(m.tactics),
            "evidence": dict(m.evidence),
            "detection_source": "sigma_rule",
        })
        for tid in m.technique_ids:
            if tid not in seen_techs:
                seen_techs.add(tid)
                techniques.append({
                    "technique_id": tid,
                    "rule_id": m.rule_id,
                    "rule_title": m.rule_title,
                    "tactics": list(m.tactics),
                })

    # Prefer specific sub-technique deterministically as primary edge technique_id if multiple
    ordered_tids = sorted(
        seen_techs,
        key=lambda t: (0 if "." in t else 1, t),
    )
    primary_tid = ordered_tids[0] if ordered_tids else ""
    primary_tname = ", ".join(dict.fromkeys(m.rule_title for m in sigma_matches))
    extra = {
        "evidence": merged_evidence,
        "detection_source": "sigma_rule",
        "sigma_matches": packed_matches,
        "techniques": techniques,
    }
    return primary_tid, primary_tname, extra


def build_graph(events: list[dict[str, Any]], incident_id: str = "", engine: SigmaEngine | None = None) -> dict[str, Any]:
    sigma_eng = engine or _SIGMA_ENGINE
    st = _GraphState()
    ordered = sorted(events, key=_sort_key)

    # Pre-compute multi-event correlation analytics once across the ordered batch
    corr_hits = correlation_engine.evaluate_correlations(ordered)
    ssh_brute_by_anchor: dict[str, correlation_engine.CorrelationHit] = {}
    ssh_unusual_by_anchor: dict[str, correlation_engine.CorrelationHit] = {}
    sudo_by_anchor: dict[str, correlation_engine.CorrelationHit] = {}
    net_corr_hits: list[correlation_engine.CorrelationHit] = []

    for hit in corr_hits:
        if hit.rule_id == "CORR-SSH-BRUTE":
            ssh_brute_by_anchor[hit.anchor_event_id] = hit
        elif hit.rule_id == "CORR-SSH-UNUSUAL-SRC":
            ssh_unusual_by_anchor[hit.anchor_event_id] = hit
        elif hit.rule_id == "CORR-SUDO-ACTIVITY":
            sudo_by_anchor[hit.anchor_event_id] = hit
        elif hit.rule_id in ("CORR-ZEEK-SCAN", "CORR-ZEEK-BEACON", "CORR-ZEEK-EXFIL"):
            net_corr_hits.append(hit)

    site_id = ""

    for ev in ordered:
        eid = ev.get("event_id", "")
        cls = ev.get("event_class")
        ts = ev.get("event_time") or ev.get("time") or ""
        sev = _sev_name(ev.get("severity_id", 1))
        unmapped = ev.get("unmapped") or {}
        ev_scenario = str(ev.get("scenario_id") or unmapped.get("scenario_id") or "")
        is_synthetic = ev_scenario.startswith("SCENARIO_")
        site_id = ev.get("site_id") or unmapped.get("site_id") or site_id

        if site_id:
            st.add_node(f"site:{site_id}", "site", f"Site {site_id}", "low")

        sigma_matches = sigma_eng.evaluate(ev)

        if cls == "authentication":
            src = ev.get("source") or ev.get("src_endpoint") or {}
            dst = ev.get("destination") or ev.get("dst_endpoint") or {}
            user = (ev.get("user") or {}).get("name", "unknown")
            ip = src.get("ip", "")
            auth_proto = str(ev.get("auth_protocol") or "ssh")
            shost = src.get("hostname") or ip or "unknown-src"
            thost = dst.get("hostname", "unknown-dst")
            success = int(ev.get("status_id", 1)) == 1
            activity_id = int(ev.get("activity_id", 1))

            # Non-SSH auth events (e.g. PAM session, Windows Security 4624/4672/5379)
            if not auth_proto.startswith("ssh") and auth_proto not in ("",):
                ip_node = st.add_node(f"attacker_ip:{ip}", "attacker_ip", ip, sev, [eid]) if ip else ""
                user_node = st.add_node(f"user:{user}", "user", user, sev, [eid])
                thost_node = st.add_node(f"target_host:{thost}", "target_host", thost, sev, [eid])
                if ip_node:
                    st.add_edge(
                        f"e:ip_user:{ip}:{user}", ip_node, user_node, f"{auth_proto} from", ts,
                        evidence=[eid], severity=sev, extra={"detection_source": "direct_evidence"},
                    )
                label = f"{auth_proto} {'logoff' if activity_id == 2 else 'event'}"
                st.add_edge(
                    f"e:auth:{auth_proto}:{user}:{thost}", user_node, thost_node, label, ts,
                    evidence=[eid], severity=sev, extra={"detection_source": "direct_evidence"},
                )
                continue

            ip_node = st.add_node(f"attacker_ip:{ip}", "attacker_ip", ip or "unknown-ip", sev, [eid]) if ip else ""
            user_node = st.add_node(f"user:{user}", "user", user, sev, [eid])
            shost_node = st.add_node(f"source_host:{shost}", "source_host", shost, sev, [eid])
            thost_node = st.add_node(
                f"target_host:{thost}", "target_host", thost,
                _max_sev("medium", sev) if (eid in ssh_brute_by_anchor or is_synthetic) else sev,
                [eid],
            )

            if ip_node:
                st.add_edge(
                    f"e:ip_user:{ip}:{user}", ip_node, user_node, "authenticates as", ts,
                    evidence=[eid], severity=sev, extra={"detection_source": "direct_evidence"},
                )
            st.add_edge(
                f"e:user_shost:{user}:{shost}", user_node, shost_node, "from host", ts,
                evidence=[eid], severity=sev, extra={"detection_source": "direct_evidence"},
            )

            if success:
                brute_hit = ssh_brute_by_anchor.get(eid)
                unusual_hit = ssh_unusual_by_anchor.get(eid)
                if brute_hit:
                    st.add_edge(
                        f"e:shost_thost:{shost}:{thost}", shost_node, thost_node,
                        "SSH login", ts, "T1021.004", "Remote Services: SSH",
                        brute_hit.evidence_event_ids, _max_sev("high", sev), True,
                        extra={
                            "detection_source": "custom_correlation",
                            "evidence": brute_hit.evidence,
                        },
                    )
                    st.add_edge(
                        f"e:bruteforce:{shost}:{thost}", shost_node, thost_node,
                        "brute-force then success", ts, "T1110.001", "Brute Force: Password Guessing",
                        brute_hit.evidence_event_ids, "high", True,
                        extra={
                            "detection_source": "custom_correlation",
                            "evidence": brute_hit.evidence,
                        },
                    )
                elif unusual_hit:
                    st.add_edge(
                        f"e:shost_thost:{shost}:{thost}", shost_node, thost_node,
                        "SSH login", ts, "T1021.004", "Remote Services: SSH",
                        unusual_hit.evidence_event_ids, _max_sev("medium", sev), True,
                        extra={
                            "detection_source": "custom_correlation",
                            "evidence": unusual_hit.evidence,
                        },
                    )
                elif is_synthetic and not unmapped.get("authorized_activity"):
                    st.add_edge(
                        f"e:shost_thost:{shost}:{thost}", shost_node, thost_node,
                        "SSH login", ts, "T1021.004", "Remote Services: SSH",
                        [eid], _max_sev("high", sev), True,
                        extra={"detection_source": "synthetic_scenario"},
                    )
                else:
                    # Single direct SSH login (e.g. benign maintenance or uncorroborated)
                    st.add_edge(
                        f"e:shost_thost:{shost}:{thost}", shost_node, thost_node,
                        "SSH login", ts, "", "", [eid], sev, False,
                        extra={"detection_source": "direct_evidence"},
                    )

        elif cls == "network_activity":
            src = ev.get("source") or ev.get("src_endpoint") or {}
            dst = ev.get("destination") or ev.get("dst_endpoint") or {}
            ip = src.get("ip", "")
            dip = dst.get("ip", "")
            url = (ev.get("url") or {}).get("url_string", "")
            src_node = st.add_node(f"attacker_ip:{ip}", "attacker_ip", ip or "src", sev, [eid]) if ip else ""
            if url and (is_synthetic or "payload" in url.lower()):
                pay_node = st.add_node(
                    f"payload:{url or dip}", "payload",
                    url or dip or "payload", _max_sev("high", sev), [eid],
                    {"synthetic": is_synthetic},
                )
                anchor = src_node or st.add_node(f"attacker_ip:{dip}", "attacker_ip", dip, sev, [eid])
                st.add_edge(
                    f"e:download:{anchor}:{url or dip}", anchor, pay_node,
                    "synthetic payload retrieval" if is_synthetic else "HTTP transfer",
                    ts, "T1105", "Ingress Tool Transfer",
                    [eid], "high", True,
                    extra={"detection_source": "synthetic_scenario" if is_synthetic else "direct_evidence"},
                )
            elif dip:
                dst_node = st.add_node(f"target_host:{dip}", "target_host", dip, sev, [eid])
                anchor = src_node or dst_node
                st.add_edge(
                    f"e:net:{anchor}:{dip}", anchor, dst_node, "network flow", ts,
                    evidence=[eid], severity=sev, extra={"detection_source": "direct_evidence"},
                )

        elif cls in ("process_activity", "process_access"):
            user = (ev.get("user") or {}).get("name", "unknown")
            host = (ev.get("device") or {}).get("hostname", "unknown-host")
            proc = ev.get("process") or {}
            pname = proc.get("name", "process")
            cmd = proc.get("cmd_line", "")
            sudo_hit = sudo_by_anchor.get(eid)

            proc_sev = _max_sev("high", sev) if (sigma_matches or is_synthetic) else (
                _max_sev("medium", sev) if sudo_hit else sev
            )
            host_node = st.add_node(
                f"target_host:{host}", "target_host", host,
                _max_sev("medium", sev) if (sigma_matches or sudo_hit or is_synthetic) else sev,
                [eid],
            )
            user_node = st.add_node(f"user:{user}", "user", user, sev, [eid])
            proc_node = st.add_node(
                f"process:{host}:{pname}", "process", pname,
                proc_sev, [eid], {"cmd_line": cmd},
            )
            if sigma_matches:
                tid, tname, extra = _pack_sigma_matches(sigma_matches)
                st.add_edge(
                    f"e:host_proc:{host}:{pname}", host_node, proc_node, "executes", ts,
                    tid, tname, [eid], _max_sev("high", sev), True, extra=extra,
                )
                st.add_edge(
                    f"e:user_proc:{user}:{pname}", user_node, proc_node, "spawned by", ts,
                    evidence=[eid], severity=sev, extra={"detection_source": "direct_evidence"},
                )
            elif sudo_hit:
                tech = sudo_hit.attack_techniques[0]
                st.add_edge(
                    f"e:host_proc:{host}:{pname}", host_node, proc_node, "executes (sudo)", ts,
                    tech["id"], tech["name"], [eid], _max_sev("medium", sev), True,
                    extra={"detection_source": "custom_correlation", "evidence": sudo_hit.evidence},
                )
                st.add_edge(
                    f"e:user_proc:{user}:{pname}", user_node, proc_node, "spawned by", ts,
                    evidence=[eid], severity=sev, extra={"detection_source": "direct_evidence"},
                )
            elif is_synthetic:
                tid, tname = "", ""
                if any(s in cmd.lower() for s in ("bash", "sh -c", "curl", "wget")):
                    tid, tname = "T1059.004", "Command and Scripting Interpreter: Unix Shell"
                st.add_edge(
                    f"e:host_proc:{host}:{pname}", host_node, proc_node, "executes", ts,
                    tid, tname, [eid], _max_sev("high", sev), True,
                    extra={"detection_source": "synthetic_scenario"},
                )
                st.add_edge(
                    f"e:user_proc:{user}:{pname}", user_node, proc_node, "spawned by", ts,
                    evidence=[eid], severity=sev, extra={"detection_source": "synthetic_scenario"},
                )
                if any(s in cmd.lower() for s in ("curl", "wget", "http://", "https://")):
                    pay = st.add_node(
                        f"payload:{pname}:{eid}", "payload", "synthetic payload",
                        "high", [eid], {"synthetic": True},
                    )
                    st.add_edge(
                        f"e:proc_payload:{pname}:{eid}", proc_node, pay,
                        "downloads (synthetic)", ts, "T1105", "Ingress Tool Transfer",
                        [eid], "high", True,
                        extra={"detection_source": "synthetic_scenario"},
                    )
            else:
                # Direct process evidence with no Sigma or correlation rule match
                st.add_edge(
                    f"e:host_proc:{host}:{pname}", host_node, proc_node, "executes", ts,
                    "", "", [eid], sev, False,
                    extra={"detection_source": "direct_evidence"},
                )
                st.add_edge(
                    f"e:user_proc:{user}:{pname}", user_node, proc_node, "spawned by", ts,
                    evidence=[eid], severity=sev, extra={"detection_source": "direct_evidence"},
                )

        elif cls == "file_activity":
            user = (ev.get("user") or {}).get("name", "unknown")
            host = (ev.get("device") or {}).get("hostname", "unknown-host")
            f = ev.get("file") or {}
            path = f.get("path", "file")
            is_canary = bool(unmapped.get("is_canary"))
            user_node = st.add_node(f"user:{user}", "user", user, sev, [eid])
            if sigma_matches:
                tid, tname, extra = _pack_sigma_matches(sigma_matches)
                node = st.add_node(
                    f"file:{path}", "file", f.get("name", path),
                    _max_sev("high", sev), [eid],
                )
                st.add_edge(
                    f"e:user_file:{user}:{path}", user_node, node, "accessed", ts,
                    tid, tname, [eid], _max_sev("high", sev), True, extra=extra,
                )
            elif is_canary:
                node = st.add_node(
                    f"decoy:{path}", "decoy", f"canary: {f.get('name', path)}",
                    "critical", [eid], {"synthetic": True},
                )
                st.add_edge(
                    f"e:user_decoy:{user}:{path}", user_node, node,
                    "touched canary", ts, "T1005", "Data from Local System",
                    [eid], "critical", True,
                    extra={"detection_source": "synthetic_scenario"},
                )
            else:
                node = st.add_node(
                    f"file:{path}", "file", f.get("name", path),
                    sev if not is_synthetic else _max_sev("medium", sev), [eid],
                )
                st.add_edge(
                    f"e:user_file:{user}:{path}", user_node, node, "accessed", ts,
                    evidence=[eid], severity=sev, extra={"detection_source": "direct_evidence"},
                )

    # Annotate network correlation edges (Zeek scan / beacon / exfil) onto existing network nodes
    for hit in net_corr_hits:
        src_ip = str(hit.evidence.get("src_ip") or "")
        dst_ip = str(hit.evidence.get("dst_ip") or "")
        if not src_ip:
            continue
        src_nid = f"attacker_ip:{src_ip}"
        if src_nid not in st.nodes:
            continue
        tech = hit.attack_techniques[0]
        if dst_ip and f"target_host:{dst_ip}" in st.nodes:
            st.add_edge(
                f"e:corr:{hit.rule_id}:{src_ip}:{dst_ip}",
                src_nid,
                f"target_host:{dst_ip}",
                hit.rule_id,
                "",
                tech["id"],
                tech["name"],
                hit.evidence_event_ids,
                hit.severity,
                True,
                extra={
                    "detection_source": "custom_correlation",
                    "evidence": hit.evidence,
                    "techniques": list(hit.attack_techniques),
                },
            )
        elif hit.rule_id == "CORR-ZEEK-SCAN":
            for dip in hit.evidence.get("distinct_target_ips", []):
                dnid = f"target_host:{dip}"
                if dnid in st.nodes:
                    st.add_edge(
                        f"e:corr:{hit.rule_id}:{src_ip}:{dip}",
                        src_nid,
                        dnid,
                        "network scan",
                        "",
                        tech["id"],
                        tech["name"],
                        hit.evidence_event_ids,
                        hit.severity,
                        True,
                        extra={
                            "detection_source": "custom_correlation",
                            "evidence": hit.evidence,
                            "techniques": list(hit.attack_techniques),
                        },
                    )

    # attach incident node linking to the highest-severity entities
    if incident_id:
        inc = st.add_node(f"incident:{incident_id}", "incident", incident_id, "critical")
        for nid, n in list(st.nodes.items()):
            if nid == inc:
                continue
            if SEV_RANK.get(n["data"]["severity"], 1) >= SEV_RANK["high"]:
                st.add_edge(f"e:inc:{incident_id}:{nid}", inc, nid, "correlated", "",
                            evidence=[], severity="high", animated=False)

    _layout(st)
    return {
        "incident_id": incident_id,
        "nodes": list(st.nodes.values()),
        "edges": list(st.edges.values()),
    }


def _layout(st: _GraphState) -> None:
    """Deterministic layered layout by node type."""
    per_layer: dict[int, int] = {}
    for node in st.nodes.values():
        layer = LAYER.get(node["type"], 5)
        idx = per_layer.get(layer, 0)
        per_layer[layer] = idx + 1
        # Increase separation to avoid label collision
        node["position"] = {"x": float(layer * 280), "y": float(idx * 150)}


def ground_truth_counts(events: list[dict[str, Any]]) -> tuple[int, int]:
    g = build_graph(events)
    return len(g["nodes"]), len(g["edges"])


def graph_signature(graph: dict[str, Any]) -> tuple[frozenset[str], frozenset[str]]:
    """Return (node_ids, edge_ids) for deterministic comparison / F1 scoring."""
    nodes = frozenset(n["id"] for n in graph["nodes"])
    edges = frozenset(e["id"] for e in graph["edges"])
    return nodes, edges


def to_networkx(graph: dict[str, Any]) -> nx.DiGraph:
    g = nx.DiGraph()
    for n in graph["nodes"]:
        g.add_node(n["id"], **n["data"])
    for e in graph["edges"]:
        g.add_edge(e["source"], e["target"], **{k: v for k, v in e.items() if k not in ("source", "target")})
    return g
