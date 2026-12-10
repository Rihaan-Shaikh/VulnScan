# ============================================================
# Taint Engine — Sink Detector
# ============================================================
# Scans a CPG for dangerous operation nodes.
# Marks matching nodes with is_sink=True and sink_category.
# ============================================================

from __future__ import annotations

import re

import networkx as nx
from loguru import logger

from taint_analysis.engine.rule_loader import RuleLoader

_SINK_ELIGIBLE_LABELS = frozenset({"CALL", "Call", "STATEMENT"})


class SinkDetector:
    """Identifies taint sink nodes in a CPG."""

    def detect(self, cpg: nx.DiGraph, rules: RuleLoader) -> list[str]:
        """Find all sink nodes in *cpg*, annotate them, and return their IDs.

        Mutates the CPG in-place by setting:
        - ``is_sink = True``
        - ``sink_category = <vulnerability category string>``

        Args:
            cpg:   The merged Code Property Graph.
            rules: Pre-loaded rule definitions.

        Returns:
            List of node IDs that were identified as sinks.
        """
        sink_ids: list[str] = []

        for node_id, attrs in cpg.nodes(data=True):
            node_label = attrs.get("label", "")

            if node_label not in _SINK_ELIGIBLE_LABELS:
                continue

            if node_label == "STATEMENT":
                code = str(attrs.get("CODE") or attrs.get("code") or "").strip()
                if code.startswith(("import ", "export type ", "interface ", "type ")):
                    continue
                has_call_child = any(
                    cpg.nodes[succ].get("label") in ("CALL", "Call")
                    for _, succ in cpg.out_edges(node_id)
                )
                if has_call_child:
                    continue
                matched, category = self._match_code_sink(code, rules)
            else:
                name = self._extract_call_name(attrs)
                matched, category = rules.is_sink(name)
                if not matched and "." in name:
                    matched, category = rules.is_sink(name.rsplit(".", 1)[-1])

            if matched:
                cpg.nodes[node_id]["is_sink"] = True
                cpg.nodes[node_id]["sink_category"] = category
                sink_ids.append(node_id)

        logger.info("Sink detection — found {n} sink(s)", n=len(sink_ids))
        return sink_ids

    # ── Private ────────────────────────────────────────────

    def _extract_call_name(self, attrs: dict) -> str:
        return str(
            attrs.get("NAME") or
            attrs.get("name") or
            attrs.get("CODE") or
            attrs.get("code") or ""
        ).split("(")[0].strip()

    def _match_code_sink(self, code: str, rules: RuleLoader) -> tuple[bool, str | None]:
        """Match high-signal sink expressions or property sinks using whole-word boundaries."""
        if not code:
            return False, None
        for sink_name in rules.all_sinks:
            if (
                "." in sink_name
                or sink_name in ("dangerouslySetInnerHTML", "innerHTML", "outerHTML", "insertAdjacentHTML")
            ):
                pattern = r"(?<![A-Za-z0-9_$])" + re.escape(sink_name) + r"(?![A-Za-z0-9_$])"
                if re.search(pattern, code):
                    return rules.is_sink(sink_name)
        return False, None
