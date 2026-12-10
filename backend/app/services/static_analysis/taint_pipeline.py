# ============================================================
# Taint Analysis Pipeline Integration (Phase 4 Evidence Layer)
# ============================================================

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import networkx as nx
from loguru import logger

from backend.app.services.static_analysis.service import GeneratedArtifactMeta
from taint_analysis.services.taint_service import TaintService


class TaintPipelineService:
    """Executes taint analysis against canonical CPG and packages static evidence."""

    SCHEMA_VERSION = "1.0.0"

    def __init__(self) -> None:
        self.taint_service = TaintService()

    def run_taint_analysis(
        self,
        *,
        cpg: nx.DiGraph,
        workspace: Path,
        scan_id: uuid.UUID,
        snapshot_id: uuid.UUID,
    ) -> GeneratedArtifactMeta:
        """Run taint propagation and attack path extraction on CPG."""
        taint_workspace = workspace / "taint"
        taint_workspace.mkdir(parents=True, exist_ok=True)

        logger.info("Executing taint analysis pipeline for scan {scan_id}", scan_id=scan_id)

        taint_res = self.taint_service.analyze(
            cpg=cpg,
            cpg_job_id=str(scan_id),
            output_dir=taint_workspace,
        )

        artifact_id = uuid.uuid4()
        artifact_file = workspace / f"taint_{artifact_id}.json"

        paths_data: list[dict[str, Any]] = []
        path_node_ids: set[str] = set()
        path_edge_pairs: set[tuple[str, str]] = set()

        for path in getattr(taint_res, "attack_paths", []):
            src_attrs = cpg.nodes.get(path.source_node_id, {}) if cpg.has_node(path.source_node_id) else {}
            snk_attrs = cpg.nodes.get(path.sink_node_id, {}) if cpg.has_node(path.sink_node_id) else {}

            source_file = src_attrs.get("path") or src_attrs.get("filename") or getattr(path, "filename", None)
            sink_file = snk_attrs.get("path") or snk_attrs.get("filename") or getattr(path, "filename", None)
            source_line = path.source_line or src_attrs.get("line") or src_attrs.get("lineNumber")
            sink_line = path.sink_line or snk_attrs.get("line") or snk_attrs.get("lineNumber")

            steps: list[dict[str, Any]] = []
            for idx, nid in enumerate(path.nodes):
                n_attrs = cpg.nodes.get(nid, {}) if cpg.has_node(nid) else {}
                if idx == 0 or n_attrs.get("is_source"):
                    role = "source"
                elif idx == len(path.nodes) - 1 or n_attrs.get("is_sink"):
                    role = "sink"
                elif n_attrs.get("is_sanitized") or nid in path.sanitizer_node_ids:
                    role = "sanitizer"
                else:
                    role = "propagation"

                steps.append(
                    {
                        "id": str(nid),
                        "label": str(n_attrs.get("label", "NODE")),
                        "name": n_attrs.get("name"),
                        "code": str(n_attrs.get("CODE") or n_attrs.get("code") or ""),
                        "path": n_attrs.get("path") or n_attrs.get("filename"),
                        "line": n_attrs.get("line") or n_attrs.get("lineNumber"),
                        "role": role,
                    }
                )
                path_node_ids.add(str(nid))

            for u, v in getattr(path, "edges", []):
                path_edge_pairs.add((str(u), str(v)))

            paths_data.append(
                {
                    "path_id": path.path_id,
                    "source_id": path.source_node_id,
                    "sink_id": path.sink_node_id,
                    "length": path.length,
                    "nodes": [str(n) for n in path.nodes],
                    "edges": [{"source": str(u), "target": str(v)} for u, v in getattr(path, "edges", [])],
                    "steps": steps,
                    "risk_score": path.risk_score,
                    "severity": path.severity,
                    "sanitized": path.sanitized,
                    "sanitizer_node_ids": [str(s) for s in path.sanitizer_node_ids],
                    "source_category": path.source_category,
                    "sink_category": path.sink_category,
                    "source_code": path.source_code,
                    "sink_code": path.sink_code,
                    "source_file": source_file,
                    "source_line": source_line,
                    "sink_file": sink_file,
                    "sink_line": sink_line,
                }
            )

        # Build compact taint subgraph for interactive frontend visualization
        # Prioritize actual attack path nodes; only fall back to unconnected detections when 0 paths exist
        graph_node_ids: list[str] = list(path_node_ids)
        seen_graph_nodes: set[str] = set(path_node_ids)
        if not path_node_ids:
            for nid, attrs in cpg.nodes(data=True):
                if len(graph_node_ids) >= 60:
                    break
                if attrs.get("is_source") or attrs.get("is_sink") or attrs.get("is_sanitized"):
                    sid = str(nid)
                    if sid not in seen_graph_nodes:
                        seen_graph_nodes.add(sid)
                        graph_node_ids.append(sid)

        taint_nodes: list[dict[str, Any]] = []
        for sid in graph_node_ids:
            attrs = cpg.nodes.get(sid, {}) if cpg.has_node(sid) else {}
            if attrs.get("is_source"):
                role = "source"
            elif attrs.get("is_sink"):
                role = "sink"
            elif attrs.get("is_sanitized"):
                role = "sanitizer"
            elif sid in path_node_ids or attrs.get("is_tainted"):
                role = "tainted"
            else:
                role = "context"

            taint_nodes.append(
                {
                    "id": sid,
                    "label": str(attrs.get("label", "NODE")),
                    "name": attrs.get("name"),
                    "code": str(attrs.get("CODE") or attrs.get("code") or ""),
                    "path": attrs.get("path") or attrs.get("filename"),
                    "line": attrs.get("line") or attrs.get("lineNumber"),
                    "role": role,
                    "is_source": bool(attrs.get("is_source", False)),
                    "is_sink": bool(attrs.get("is_sink", False)),
                    "is_tainted": bool(attrs.get("is_tainted", sid in path_node_ids)),
                    "is_sanitized": bool(attrs.get("is_sanitized", False)),
                    "source_category": attrs.get("source_category"),
                    "sink_category": attrs.get("sink_category"),
                    "taint_distance": attrs.get("taint_distance", -1),
                }
            )

        taint_edges: list[dict[str, Any]] = []
        seen_edges: set[tuple[str, str]] = set()
        for u, v in path_edge_pairs:
            e_attrs = cpg.get_edge_data(u, v) or {}
            taint_edges.append(
                {
                    "source": u,
                    "target": v,
                    "label": str(e_attrs.get("label", "TAINT_FLOW")),
                    "var": e_attrs.get("var"),
                    "on_attack_path": True,
                }
            )
            seen_edges.add((u, v))

        for u, v, e_attrs in cpg.edges(data=True):
            su, sv = str(u), str(v)
            if su in seen_graph_nodes and sv in seen_graph_nodes and (su, sv) not in seen_edges:
                taint_edges.append(
                    {
                        "source": su,
                        "target": sv,
                        "label": str(e_attrs.get("label", "FLOW")),
                        "var": e_attrs.get("var"),
                        "on_attack_path": False,
                    }
                )
                seen_edges.add((su, sv))

        evidence_payload = {
            "schema_version": self.SCHEMA_VERSION,
            "artifact_id": str(artifact_id),
            "scan_id": str(scan_id),
            "source_snapshot_id": str(snapshot_id),
            "artifact_type": "TAINT",
            "tool_name": "taint_engine",
            "tool_version": "1.0.0",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "source_count": taint_res.source_count,
            "sink_count": taint_res.sink_count,
            "sanitizer_count": taint_res.sanitizer_count,
            "tainted_node_count": taint_res.tainted_node_count,
            "attack_path_count": len(paths_data),
            "critical_path_count": taint_res.critical_path_count,
            "high_path_count": taint_res.high_path_count,
            "medium_path_count": taint_res.medium_path_count,
            "low_path_count": taint_res.low_path_count,
            "paths": paths_data,
            "taint_graph": {
                "nodes": taint_nodes,
                "edges": taint_edges,
            },
            "taint_rules_version": "1.1.0",
        }

        json_bytes = json.dumps(evidence_payload, indent=2).encode("utf-8")
        artifact_file.write_bytes(json_bytes)

        sha256_hash = hashlib.sha256(json_bytes).hexdigest()

        return GeneratedArtifactMeta(
            artifact_id=artifact_id,
            artifact_type="TAINT",
            schema_version=self.SCHEMA_VERSION,
            artifact_path=artifact_file,
            content_hash=sha256_hash,
            size_bytes=len(json_bytes),
            node_count=taint_res.source_count + taint_res.sink_count,
            edge_count=len(paths_data),
            tool_name="taint_engine",
            tool_version="1.0.0",
            metadata={
                "source_count": taint_res.source_count,
                "sink_count": taint_res.sink_count,
                "sanitizer_count": taint_res.sanitizer_count,
                "path_count": len(paths_data),
                "paths": paths_data[:100],
            },
        )
