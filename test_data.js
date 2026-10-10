const fs = require('fs');
fetch("http://localhost:8000/api/incidents/INC-BC8EC6A3A1/blast-radius")
.then(r => r.json())
.then(d => {
  console.log("host:", d.hosts[0].host);
  console.log("canonical_host:", d.hosts[0].canonical_host);
  console.log("contributing_nodes:", d.hosts[0].contributing_nodes.map(n => n.node).join(", "));
  console.log("edges:");
  d.hosts[0].topology_edges.forEach(e => console.log(e.source, "->", e.target));
})
