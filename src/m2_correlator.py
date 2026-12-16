"""Day 2 - Evidence-based Cross-Service Correlator for verified REAL_ANOMALY findings."""

from __future__ import annotations

from typing import Any

import pandas as pd

# Service relationships supported by OpenStack architecture in our dataset
SAME_DOMAIN_SERVICE_EDGES: set[tuple[str, str]] = {
    ("nova-api", "nova-compute"),
    ("nova-compute", "nova-api"),
    ("nova-api", "nova-scheduler"),
    ("nova-scheduler", "nova-compute"),
}

CONFIDENCE_RANK = {"Strong": 3, "Moderate": 2, "Weak / Simulated": 1}


def _extract_identifiers(item: dict[str, Any]) -> dict[str, set[str]]:
    """Extract instance IDs, request IDs, IPs, and template IDs from a Day 1 finding."""
    ev = item.get("supporting_evidence") or {}
    instances: set[str] = set()
    if ev.get("instance_id"):
        instances.add(str(ev["instance_id"]))

    ips: set[str] = set()
    for pair in ev.get("top_ips") or []:
        if isinstance(pair, (list, tuple)) and pair:
            ips.add(str(pair[0]))

    templates: set[str] = set()
    for t in ev.get("top_templates") or []:
        if isinstance(t, dict) and t.get("template_id"):
            templates.add(str(t["template_id"]))
    for s in item.get("verified_snippets") or []:
        if isinstance(s, dict) and s.get("template_id"):
            templates.add(str(s["template_id"]))

    req_ids: set[str] = set()
    if ev.get("req_id"):
        req_ids.add(str(ev["req_id"]))

    return {
        "instances": instances,
        "ips": ips,
        "templates": templates,
        "req_ids": req_ids,
    }


def _pair_correlation_evidence(
    a: dict[str, Any],
    b: dict[str, Any],
    use_aligned_time: bool = False,
) -> tuple[bool, list[dict[str, Any]], float]:
    """Evaluate whether two verified anomalies share concrete correlation evidence.

    Unrelated events that merely occur within 15 minutes without tight proximity,
    shared identifiers, shared templates, or a known service relationship are NOT merged.
    """
    ts_a = pd.Timestamp(a["aligned_timestamp"] if use_aligned_time else a["timestamp"])
    ts_b = pd.Timestamp(b["aligned_timestamp"] if use_aligned_time else b["timestamp"])
    gap_sec = abs((ts_b - ts_a).total_seconds())

    ids_a = _extract_identifiers(a)
    ids_b = _extract_identifiers(b)

    shared_instances = sorted(ids_a["instances"] & ids_b["instances"])
    shared_reqs = sorted(ids_a["req_ids"] & ids_b["req_ids"])
    shared_ips = sorted(ids_a["ips"] & ids_b["ips"])
    shared_templates = sorted(ids_a["templates"] & ids_b["templates"])
    same_service = a.get("service") == b.get("service")
    service_edge = (str(a.get("service")), str(b.get("service"))) in SAME_DOMAIN_SERVICE_EDGES
    same_pattern = (
        a.get("anomaly_type") == b.get("anomaly_type")
        or (
            "auth" in str(a.get("anomaly_type"))
            and "auth" in str(b.get("anomaly_type"))
        )
        or (
            "apache" in str(a.get("anomaly_type"))
            and "error" in str(b.get("anomaly_type"))
        )
    )

    evidence: list[dict[str, Any]] = []
    strength_score = 0.0

    if use_aligned_time:
        # Cross-source simulation only: require tight <= 180s aligned overlap
        if gap_sec <= 180.0:
            evidence.append(
                {
                    "type": "aligned_timeline_proximity",
                    "detail": f"Aligned timestamps within {gap_sec:.0f}s on synthetic 2026-12-01 anchor.",
                    "weight": 1.0,
                }
            )
            return True, evidence, 1.0
        return False, [], 0.0

    # Same-domain correlation rules
    if shared_instances:
        strength_score += 3.0
        evidence.append(
            {
                "type": "shared_instance_id",
                "detail": f"Shared OpenStack instance UUID(s): {', '.join(shared_instances[:3])}.",
                "weight": 3.0,
            }
        )
    if shared_reqs:
        strength_score += 2.5
        evidence.append(
            {
                "type": "shared_req_id",
                "detail": f"Shared request ID(s): {', '.join(shared_reqs[:3])}.",
                "weight": 2.5,
            }
        )
    if shared_ips:
        strength_score += 2.5
        evidence.append(
            {
                "type": "shared_source_ip",
                "detail": f"Shared client/offending IP(s): {', '.join(shared_ips[:3])}.",
                "weight": 2.5,
            }
        )
    if service_edge and gap_sec <= 300.0:
        strength_score += 2.0
        evidence.append(
            {
                "type": "service_dependency_sequence",
                "detail": f"Supported OpenStack service relationship ({a['service']} -> {b['service']}) within {gap_sec:.0f}s.",
                "weight": 2.0,
            }
        )
    if shared_templates and gap_sec <= 600.0:
        strength_score += 1.5
        evidence.append(
            {
                "type": "shared_log_template",
                "detail": f"Shared Drain3 template(s) {', '.join(shared_templates[:3])} within {gap_sec:.0f}s.",
                "weight": 1.5,
            }
        )
    if same_service and same_pattern and gap_sec <= 600.0:
        strength_score += 1.5
        evidence.append(
            {
                "type": "continuous_service_pattern",
                "detail": f"Consecutive/related {a['service']} anomaly pattern within {gap_sec:.0f}s.",
                "weight": 1.5,
            }
        )
    elif gap_sec <= 120.0 and same_service:
        strength_score += 1.2
        evidence.append(
            {
                "type": "tight_temporal_proximity",
                "detail": f"Same service ({a['service']}) within {gap_sec:.0f}s.",
                "weight": 1.2,
            }
        )

    # Reject unrelated events close in time (e.g., different services with no edge, no shared IDs/IPs/templates, or > 10m apart without ID match)
    should_link = bool(evidence) and (
        bool(shared_instances or shared_reqs or shared_ips)
        or (gap_sec <= 600.0 and strength_score >= 1.5)
        or (gap_sec <= 120.0 and same_service)
    )
    return should_link, evidence, strength_score


def _select_root_cause_candidate(
    cluster: list[dict[str, Any]],
    scope: str,
) -> dict[str, Any]:
    """Select root-cause candidate based on event ordering, severity, and detector confidence."""
    sev_score = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
    sorted_cluster = sorted(
        cluster,
        key=lambda c: c["aligned_timestamp"] if scope == "aligned_timeline_simulation_only" else c["timestamp"],
    )
    earliest = sorted_cluster[0]
    earliest_ts = pd.Timestamp(
        earliest["aligned_timestamp"] if scope == "aligned_timeline_simulation_only" else earliest["timestamp"]
    )

    def _candidate_rank(item: dict[str, Any]) -> tuple[float, float, int]:
        ts = pd.Timestamp(
            item["aligned_timestamp"] if scope == "aligned_timeline_simulation_only" else item["timestamp"]
        )
        delay_min = max((ts - earliest_ts).total_seconds() / 60.0, 0.0)
        # Prefer earliest events, higher severity, and multi-detector consensus
        detector_count = len(str(item.get("detector", "det")).split("+"))
        order_bonus = max(3.0 - delay_min * 0.5, 0.0)
        score = (
            order_bonus * 2.0
            + sev_score.get(item.get("severity", "Low"), 1) * 1.5
            + detector_count * 0.8
            + min(float(item.get("anomaly_score", 0.0)) / 10.0, 3.0)
        )
        return (score, -delay_min, sev_score.get(item.get("severity", "Low"), 1))

    best = max(sorted_cluster, key=_candidate_rank)
    is_earliest = best["anomaly_id"] == earliest["anomaly_id"]
    rationale = (
        f"Selected {best['service']} ({best['anomaly_type']}) as root-cause candidate because it is "
        f"{'the earliest verified event in the chain' if is_earliest else 'the highest-severity / strongest-evidence early event'} "
        f"(severity={best['severity']}, score={best['anomaly_score']})."
    )
    if scope == "aligned_timeline_simulation_only":
        rationale += " Note: This is a simulated aligned-timeline grouping only, not real cross-environment causality."

    return {
        "anomaly_id": best["anomaly_id"],
        "source": best["source"],
        "service": best["service"],
        "anomaly_type": best["anomaly_type"],
        "severity": best["severity"],
        "timestamp": best["timestamp"],
        "aligned_timestamp": best["aligned_timestamp"],
        "anomaly_score": best["anomaly_score"],
        "rationale": rationale,
        "full_record": best,
    }


def _build_structured_chain(
    chain_id: str,
    cluster: list[dict[str, Any]],
    pair_evidences: list[dict[str, Any]],
    total_strength: float,
    scope: str,
) -> dict[str, Any]:
    ordered = sorted(
        cluster,
        key=lambda c: c["aligned_timestamp"] if scope == "aligned_timeline_simulation_only" else c["timestamp"],
    )
    earliest = ordered[0]
    latest = ordered[-1]
    sources = sorted({c["source"] for c in ordered})
    services = sorted({c["service"] for c in ordered})

    # Deduplicate correlation evidence descriptions
    seen_details: set[str] = set()
    unique_evidence: list[dict[str, Any]] = []
    for ev in pair_evidences:
        if ev["detail"] not in seen_details:
            seen_details.add(ev["detail"])
            unique_evidence.append(ev)

    if scope == "aligned_timeline_simulation_only":
        confidence = "Weak / Simulated"
        scope_note = (
            "Cross-source overlap occurs ONLY on Milestone 1's synthetic 2026-12-01 aligned timeline. "
            "Apache, OpenSSH, and OpenStack are independent datasets; temporal proximity here is a simulated comparison, not causality."
        )
    else:
        has_strong_id = any(
            e["type"] in ("shared_instance_id", "shared_req_id", "shared_source_ip", "service_dependency_sequence")
            for e in unique_evidence
        )
        if has_strong_id or (len(ordered) >= 3 and total_strength >= 3.0):
            confidence = "Strong"
        elif len(ordered) >= 2 or total_strength >= 1.5:
            confidence = "Moderate"
        else:
            confidence = "Moderate" if ordered[0].get("severity") in ("Critical", "High") else "Weak / Simulated"
        if len(ordered) == 1 and not unique_evidence:
            unique_evidence.append(
                {
                    "type": "isolated_verified_anomaly",
                    "detail": f"Single verified anomaly in {earliest['service']} (no correlated adjacent anomalies).",
                    "weight": 1.0,
                }
            )
            if earliest.get("severity") in ("Critical", "High"):
                confidence = "Moderate"
            else:
                confidence = "Weak / Simulated"
        scope_note = (
            "Events belong to the same dataset/environment and run; correlation is evidence-backed rather than assuming causality from time alone."
        )

    root_candidate = _select_root_cause_candidate(ordered, scope)

    # Event sequence & graph edges for UI correlation graph
    nodes = [
        {
            "id": c["anomaly_id"],
            "service": c["service"],
            "source": c["source"],
            "anomaly_type": c["anomaly_type"],
            "severity": c["severity"],
            "timestamp": c["timestamp"],
            "is_root_cause": c["anomaly_id"] == root_candidate["anomaly_id"],
        }
        for c in ordered
    ]
    edges = []
    for idx in range(len(ordered) - 1):
        ok, ev_list, _ = _pair_correlation_evidence(
            ordered[idx],
            ordered[idx + 1],
            use_aligned_time=(scope == "aligned_timeline_simulation_only"),
        )
        label = ev_list[0]["type"] if ev_list else ("aligned_overlap" if scope == "aligned_timeline_simulation_only" else "sequence")
        edges.append(
            {
                "from": ordered[idx]["anomaly_id"],
                "to": ordered[idx + 1]["anomaly_id"],
                "label": label,
                "evidence_backed": ok,
            }
        )

    return {
        "chain_id": chain_id,
        "correlation_scope": scope,
        "scope_note": scope_note,
        "involved_datasets": sources,
        "sources": sources,
        "involved_services": services,
        "services": services,
        "start_timestamp": earliest["timestamp"],
        "end_timestamp": latest["timestamp"],
        "window_start_raw": earliest["timestamp"],
        "window_end_raw": latest["timestamp"],
        "aligned_window_start": earliest["aligned_timestamp"],
        "related_anomaly_ids": [c["anomaly_id"] for c in ordered],
        "anomaly_count": len(ordered),
        "max_score": max(float(c["anomaly_score"]) for c in ordered),
        "correlation_evidence": unique_evidence,
        "confidence": confidence,
        "evidence_strength": confidence,
        "root_cause_candidate": {k: v for k, v in root_candidate.items() if k != "full_record"},
        "root_cause_service": root_candidate["service"],
        "root_cause_source": root_candidate["source"],
        "root_cause_anomaly": root_candidate["full_record"],
        "graph": {"nodes": nodes, "edges": edges},
        "anomalies": [
            {
                "anomaly_id": c["anomaly_id"],
                "source": c["source"],
                "service": c["service"],
                "severity": c["severity"],
                "anomaly_type": c["anomaly_type"],
                "timestamp": c["timestamp"],
                "aligned_timestamp": c["aligned_timestamp"],
                "anomaly_score": c["anomaly_score"],
                "observed_value": c.get("observed_value"),
                "baseline_value": c.get("baseline_value"),
            }
            for c in ordered
        ],
    }


def correlate_real_anomalies(real_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build evidence-based same-domain chains plus explicit simulated cross-source groupings."""
    if not real_items:
        return []

    chains: list[dict[str, Any]] = []
    chain_idx = 1

    # 1. Same-domain correlation within each (source, run_type)
    by_domain: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for item in real_items:
        by_domain.setdefault((str(item["source"]), str(item.get("run_type", "normal"))), []).append(item)

    for (_, _), grp in sorted(by_domain.items()):
        sorted_items = sorted(grp, key=lambda r: r["timestamp"])
        clusters: list[tuple[list[dict[str, Any]], list[dict[str, Any]], float]] = []

        for item in sorted_items:
            placed = False
            # Try attaching to the most recent compatible cluster
            for cl_idx in range(len(clusters) - 1, -1, -1):
                cl_items, cl_ev, cl_str = clusters[cl_idx]
                best_ev: list[dict[str, Any]] = []
                best_str = 0.0
                linked = False
                for existing in cl_items:
                    ok, ev_list, s_val = _pair_correlation_evidence(existing, item, use_aligned_time=False)
                    if ok and s_val >= best_str:
                        linked = True
                        best_ev = ev_list
                        best_str = s_val
                if linked:
                    cl_items.append(item)
                    cl_ev.extend(best_ev)
                    clusters[cl_idx] = (cl_items, cl_ev, cl_str + best_str)
                    placed = True
                    break
            if not placed:
                clusters.append(([item], [], 0.0))

        for cl_items, cl_ev, cl_str in clusters:
            chains.append(
                _build_structured_chain(
                    f"CHAIN-DOM-{chain_idx:03d}",
                    cl_items,
                    cl_ev,
                    cl_str,
                    "same_domain_causal_candidate",
                )
            )
            chain_idx += 1

    # 2. Cross-source aligned-timeline simulation chains (never equated to real causality)
    sorted_aligned = sorted(real_items, key=lambda r: r["aligned_timestamp"])
    sim_buckets: list[list[dict[str, Any]]] = []
    for item in sorted_aligned:
        ts = pd.Timestamp(item["aligned_timestamp"])
        placed = False
        for b in reversed(sim_buckets):
            b_ts = pd.Timestamp(b[0]["aligned_timestamp"])
            if abs((ts - b_ts).total_seconds()) <= 180.0:
                b.append(item)
                placed = True
                break
        if not placed:
            sim_buckets.append([item])

    for b in sim_buckets:
        if len({x["source"] for x in b}) >= 2:
            ev = [
                {
                    "type": "aligned_timeline_proximity",
                    "detail": (
                        f"Co-occurrence within 180s on synthetic 2026-12-01 aligned timeline across "
                        f"{', '.join(sorted({x['source'] for x in b}))}."
                    ),
                    "weight": 1.0,
                }
            ]
            chains.append(
                _build_structured_chain(
                    f"CHAIN-SIM-{chain_idx:03d}",
                    b,
                    ev,
                    1.0,
                    "aligned_timeline_simulation_only",
                )
            )
            chain_idx += 1

    chains.sort(key=lambda c: (-c["anomaly_count"], -c["max_score"]))
    return chains
