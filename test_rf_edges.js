const fs = require('fs');

async function testIncident(inc) {
    const res = await fetch(`http://localhost:8000/api/incidents/${inc}/blast-radius`);
    const data = await res.json();
    const result = data.hosts[0];
    
    const host = result.host;
    const canonical_host = result.canonical_host;
    const rootId = canonical_host || host;
    
    const contributing_nodes = result.contributing_nodes || [];
    const topology_edges = result.topology_edges || [];
    
    console.log(`\n=== ${inc} ===`);
    console.log(`API topology_edges: ${topology_edges.length}`);
    
    const layoutNodes = [
        { id: rootId },
        ...contributing_nodes.map((n) => ({ id: n.node })),
    ];
    console.log(`Rendered nodes (layoutNodes): ${layoutNodes.length}`);
    
    // Simulate runForceLayout idToIndex filtering
    const idToIndex = new Map(layoutNodes.map((n, i) => [n.id, i]));
    const layoutEdges = topology_edges.map(e => ({ source: e.source, target: e.target }));
    
    const filteredEdges = layoutEdges.filter((e) => idToIndex.has(e.source) && idToIndex.has(e.target));
    console.log(`Edges after endpoint validation (idToIndex): ${filteredEdges.length}`);
    
    const unmatched = layoutEdges.filter((e) => !idToIndex.has(e.source) || !idToIndex.has(e.target));
    if (unmatched.length > 0) {
        console.log(`Unmatched edges: ${JSON.stringify(unmatched)}`);
    } else {
        console.log(`Unmatched source/target IDs: 0`);
    }
    
    // final React Flow edges
    let rfEdges = [];
    if (topology_edges && topology_edges.length > 0) {
        rfEdges = topology_edges.map((e, idx) => {
            return {
                id: `br-edge-${e.source}-${e.target}-${idx}`,
                source: e.source,
                target: e.target
            };
        });
    }
    console.log(`Final React Flow edges (rfEdges): ${rfEdges.length}`);
}

async function run() {
    await testIncident("INC-CA78D1658C");
    await testIncident("INC-BC8EC6A3A1");
}

run();
