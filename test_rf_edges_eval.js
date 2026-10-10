const fs = require('fs');
fetch("http://localhost:8000/api/incidents/INC-BC8EC6A3A1/blast-radius")
.then(r => r.json())
.then(data => {
  const result = data.hosts[0];
  const { host, canonical_host, contributing_nodes, topology_edges } = result;
  const rootId = canonical_host || host;
  const maxContrib = Math.max(...contributing_nodes.map(n => n.contribution));
  
  const rfEdges = topology_edges.map((e, idx) => {
    const cnSource = contributing_nodes.find(n => n.node === e.source);
    const cnTarget = contributing_nodes.find(n => n.node === e.target);
    const maxEdgeContrib = Math.max(cnSource?.contribution ?? 0, cnTarget?.contribution ?? 0);
    const ratio = maxEdgeContrib / maxContrib;
    
    return {
      id: `br-edge-${e.source}-${e.target}-${idx}`,
      source: e.source,
      target: e.target,
      strokeWidth: 1.2 + ratio * 1.2,
      ratio,
      maxEdgeContrib
    };
  });
  console.log(JSON.stringify(rfEdges, null, 2));
})
