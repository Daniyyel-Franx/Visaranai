import json
import urllib.request

for inc in ["INC-BC8EC6A3A1", "INC-CA78D1658C"]:
    req = urllib.request.urlopen(f"http://localhost:8000/api/incidents/{inc}/blast-radius")
    res = json.loads(req.read())

    for h in res["hosts"]:
        root_id = h.get("canonical_host", h["host"])
        nodes = set([root_id] + [n["node"] for n in h["contributing_nodes"]])
        edges = h.get("topology_edges", [])
        unmatched = []
        for e in edges:
            if e["source"] not in nodes: unmatched.append(e["source"])
            if e["target"] not in nodes: unmatched.append(e["target"])
        print(f"{inc} root_id {root_id}: {len(nodes)} nodes, {len(edges)} edges, {len(unmatched)} unmatched endpoints: {unmatched}")
