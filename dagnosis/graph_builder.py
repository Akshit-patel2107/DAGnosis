"""NetworkX bitemporal causal and dependency graph builder for DAGnosis.

Computes real graph topology metrics (betweenness centrality, in/out degree,
temporal precedence rank, propagation deltas, and linked anomaly counts) to
separate true upstream root triggers from downstream symptoms and decoy alerts.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import networkx as nx

from schemas import CausalEdge, CausalNode, EvidenceArtifact


def _parse_iso(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    normalized = ts.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _seconds_between(t_src: Optional[str], t_dst: Optional[str]) -> Optional[float]:
    d1 = _parse_iso(t_src)
    d2 = _parse_iso(t_dst)
    if d1 is None or d2 is None:
        return None
    return round((d2 - d1).total_seconds(), 1)


def build_causal_graph(
    dag_definition: Optional[Dict[str, Any]],
    artifacts: List[EvidenceArtifact],
    discovered_edges: Optional[List[Tuple[str, str, str]]] = None,
) -> Tuple[nx.DiGraph, List[CausalNode], List[CausalEdge]]:
    """Construct a directed causal graph with centrality and bitemporal ranking."""
    graph = nx.DiGraph()

    if dag_definition and isinstance(dag_definition.get("nodes"), list):
        for raw_node in dag_definition["nodes"]:
            node_id = str(raw_node["id"])
            graph.add_node(
                node_id,
                label=str(raw_node.get("label", node_id)),
                node_type=str(raw_node.get("type", "service")),
                role=str(raw_node.get("role", "UNKNOWN")),
                event_time=raw_node.get("event_time"),
                alert_time=raw_node.get("alert_time"),
                evidence_ids=list(raw_node.get("evidence_ids", [])),
            )
    else:
        for art in artifacts:
            node_id = art.source_path.replace("/", "_").replace(".", "_")
            graph.add_node(
                node_id,
                label=art.source_path,
                node_type=art.artifact_type,
                role="UNKNOWN",
                event_time=art.event_time,
                alert_time=art.alert_time,
                evidence_ids=[art.evidence_id],
            )

    edge_sources: List[Tuple[str, str, str, bool]] = []
    if dag_definition and isinstance(dag_definition.get("edges"), list):
        for raw_edge in dag_definition["edges"]:
            edge_sources.append(
                (
                    str(raw_edge["source"]),
                    str(raw_edge["target"]),
                    str(raw_edge.get("relationship", "depends_on")),
                    bool(raw_edge.get("is_causal_path", False)),
                )
            )
    if discovered_edges:
        for src, dst, rel in discovered_edges:
            edge_sources.append((src, dst, rel, False))

    for src, dst, rel, marked_causal in edge_sources:
        if src not in graph:
            graph.add_node(src, label=src, node_type="service", role="UNKNOWN", evidence_ids=[])
        if dst not in graph:
            graph.add_node(dst, label=dst, node_type="service", role="UNKNOWN", evidence_ids=[])
        delta = _seconds_between(
            graph.nodes[src].get("event_time") or graph.nodes[src].get("alert_time"),
            graph.nodes[dst].get("alert_time") or graph.nodes[dst].get("event_time"),
        )
        graph.add_edge(
            src,
            dst,
            relationship=rel,
            temporal_delta_seconds=delta,
            is_causal_path=marked_causal,
        )

    # Link artifacts to matching nodes and compute anomaly counts from linked evidence.
    artifact_by_id = {a.evidence_id: a for a in artifacts}
    for nid, attrs in graph.nodes(data=True):
        existing = set(attrs.get("evidence_ids", []))
        token = nid.lower().split("_")[0]
        for art in artifacts:
            if art.evidence_id in existing:
                continue
            if token and len(token) >= 4 and (
                token in art.source_path.lower() or token in art.masked_excerpt.lower()
            ):
                existing.add(art.evidence_id)
        attrs["evidence_ids"] = sorted(existing)
        attrs["anomaly_hits"] = sum(
            artifact_by_id[eid].error_count + len(artifact_by_id[eid].risk_signals)
            for eid in attrs["evidence_ids"]
            if eid in artifact_by_id
        )

    # Real temporal ordering rank (1 = earliest physical event_time).
    sorted_ids = sorted(
        graph.nodes,
        key=lambda nid: (
            _parse_iso(graph.nodes[nid].get("event_time"))
            or _parse_iso(graph.nodes[nid].get("alert_time"))
            or datetime.max.replace(tzinfo=timezone.utc),
            nid,
        ),
    )
    for rank, nid in enumerate(sorted_ids, start=1):
        graph.nodes[nid]["temporal_rank"] = rank

    # Real NetworkX betweenness centrality for root-cause / bottleneck ranking.
    centrality = nx.betweenness_centrality(graph) if len(graph.nodes) >= 3 else {n: 0.0 for n in graph.nodes}

    # If no explicit root cause is provided, compute root dynamically from topology + temporal rank + anomaly hits.
    root_candidates = [nid for nid, attrs in graph.nodes(data=True) if attrs.get("role") == "ROOT_CAUSE"]
    if not root_candidates and len(graph.nodes) > 0:
        def root_score(nid: str) -> Tuple[int, int, int, int]:
            attrs = graph.nodes[nid]
            is_source = 1 if graph.in_degree(nid) == 0 else 0
            has_risk = 1 if attrs.get("anomaly_hits", 0) > 0 else 0
            return (is_source, has_risk, graph.out_degree(nid), -int(attrs.get("temporal_rank", 99)))

        chosen = max(graph.nodes, key=root_score)
        graph.nodes[chosen]["role"] = "ROOT_CAUSE"
        root_candidates = [chosen]

    for root in root_candidates:
        for target in nx.descendants(graph, root):
            if graph.nodes[target].get("role") == "UNKNOWN":
                graph.nodes[target]["role"] = "CASCADING_SYMPTOM"
            try:
                path = nx.shortest_path(graph, root, target)
                for u, v in zip(path, path[1:]):
                    if graph.nodes[v].get("role") != "DECOY_ALERT":
                        graph.edges[u, v]["is_causal_path"] = True
            except nx.NetworkXNoPath:
                continue

    nodes = [
        CausalNode(
            node_id=str(nid),
            label=str(attrs.get("label", nid)),
            node_type=str(attrs.get("node_type", "service")),
            role=attrs.get("role", "UNKNOWN"),
            event_time=attrs.get("event_time"),
            alert_time=attrs.get("alert_time"),
            evidence_ids=list(attrs.get("evidence_ids", [])),
            betweenness_centrality=round(float(centrality.get(nid, 0.0)), 3),
            out_degree=int(graph.out_degree(nid)),
            in_degree=int(graph.in_degree(nid)),
            temporal_rank=int(attrs.get("temporal_rank", 0)),
            anomaly_hits=int(attrs.get("anomaly_hits", 0)),
        )
        for nid, attrs in graph.nodes(data=True)
    ]

    edges = [
        CausalEdge(
            source=str(u),
            target=str(v),
            relationship=str(attrs.get("relationship", "depends_on")),
            temporal_delta_seconds=attrs.get("temporal_delta_seconds"),
            is_causal_path=bool(attrs.get("is_causal_path", False)),
        )
        for u, v, attrs in graph.edges(data=True)
    ]
    return graph, nodes, edges


def get_bitemporal_ordering(nodes: List[CausalNode]) -> List[CausalNode]:
    return sorted(
        nodes,
        key=lambda n: (
            n.temporal_rank or 999,
            _parse_iso(n.event_time) or _parse_iso(n.alert_time) or datetime.max.replace(tzinfo=timezone.utc),
        ),
    )


def detect_decoy_alerts(nodes: List[CausalNode]) -> List[str]:
    return [n.label for n in nodes if n.role == "DECOY_ALERT"]
