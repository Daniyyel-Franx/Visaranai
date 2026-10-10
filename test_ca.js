const fs = require('fs');
fetch("http://localhost:8000/api/incidents/INC-CA78D1658C/blast-radius")
.then(r => r.json())
.then(d => {
  console.log("host:", d.hosts[0].host);
  console.log("canonical_host:", d.hosts[0].canonical_host);
  console.log("contributing_nodes:", d.hosts[0].contributing_nodes.map(n => n.node).join(", "));
  console.log("edges:");
  d.hosts[0].topology_edges.forEach(e => console.log(e.source, "->", e.target));
})
