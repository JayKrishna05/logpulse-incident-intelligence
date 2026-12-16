"""Milestone 2 & Day 2 Multi-Agent Pipeline using LangGraph.

Day 1 Agents:
  1. Log Investigator Agent (`investigator_node`):
     Queries `detected_anomalies.parquet` + `structured_logs.parquet` (flagged minute and
     2 preceding minutes) to produce structured `AnomalyFinding` drafts with 2-4 exact
     proof log lines (`message` + `template_id`).
  2. Critic / False-Positive Filter Agent (`critic_node`):
     Adversarially verifies findings against baseline metrics (`log_volume`, `volume_zscore`,
     `error_rate`, `p95_latency_ms`), rejects pure traffic surges with 0 errors and normal
     latency as `BENIGN_TRAFFIC_SPIKE`, and strips any cited log snippet not found verbatim
     in retrieved `structured_logs.parquet` rows -> writes `outputs/day1_insights.json`.

Day 2 Agents:
  3. Cross-Service Correlator Agent (`correlator_node`):
     Groups `REAL_ANOMALY` entries by aligned window_start / req_id / instance_id, strictly
     distinguishing intra-domain chains (`same_domain_causal_candidate`) from synthetic
     M1 timeline overlaps (`aligned_timeline_simulation_only`).
  4. Failure Predictor Agent (`predictor_node`):
     Computes trailing trend slopes (`err_slope`, `latency_slope`, `rolling_err_mean`)
     and outputs a heuristic 0-100 Risk Score, trajectory summary, and projected lead time.
  5. Preventive Action Agent (`prevention_node`):
     Produces prioritized engineering remediations (via Groq `openai/gpt-oss-120b` when
     enabled, with deterministic domain playbook fallback) -> writes `outputs/day2_incidents.json`.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TypedDict

import numpy as np
import pandas as pd
from langgraph.graph import END, StateGraph

from src.m2_ai_insights import DEFAULT_GROQ_MODEL, _extract_json_object, _load_groq_api_key
from src.m2_correlator import correlate_real_anomalies
from src.m2_predictor import score_incident_chain, validate_openstack_risk_scoring
from src.m2_prevention import generate_incident_prevention

PROJECT_ROOT = Path(__file__).resolve().parent.parent
OUTPUTS_DIR = PROJECT_ROOT / "outputs"
STRUCTURED_PARQUET = OUTPUTS_DIR / "structured_logs.parquet"
DETECTED_ANOMALIES_PARQUET = OUTPUTS_DIR / "detected_anomalies.parquet"
ENRICHED_TS_PARQUET = OUTPUTS_DIR / "m2_enriched_timeseries.parquet"
M2_WINDOWED_PARQUET = OUTPUTS_DIR / "m2_windowed_metrics.parquet"
DAY1_INSIGHTS_JSON = OUTPUTS_DIR / "day1_insights.json"
DAY2_INCIDENTS_JSON = OUTPUTS_DIR / "day2_incidents.json"
DB_PATH = OUTPUTS_DIR / "logpulse.db"


class AgentPipelineState(TypedDict, total=False):
    use_llm: bool
    llm_budget: int
    anomalies_df: list[dict[str, Any]]
    draft_findings: list[dict[str, Any]]
    day1_insights: list[dict[str, Any]]
    day1_summary: dict[str, Any]
    correlated_chains: list[dict[str, Any]]
    predicted_chains: list[dict[str, Any]]
    day2_incidents: list[dict[str, Any]]
    day2_summary: dict[str, Any]


def _load_source_tables() -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    structured_df = pd.read_parquet(STRUCTURED_PARQUET)
    structured_df["raw_timestamp"] = pd.to_datetime(structured_df["raw_timestamp"])
    structured_df["timestamp"] = pd.to_datetime(structured_df["timestamp"])
    structured_df = structured_df[structured_df["source_file"] != "OpenStack_2k.log"].copy()

    anomalies_df = pd.read_parquet(DETECTED_ANOMALIES_PARQUET)
    windowed_df = pd.read_parquet(M2_WINDOWED_PARQUET)
    windowed_df["timestamp"] = pd.to_datetime(windowed_df["timestamp"])
    return structured_df, anomalies_df, windowed_df


def _query_window_logs(
    structured_df: pd.DataFrame,
    row: dict[str, Any],
) -> pd.DataFrame:
    """Query flagged minute and the 2 minutes immediately preceding it from structured_logs.parquet."""
    source_type = str(row["source_type"])
    run_type = str(row["run_type"])
    service = str(row["service"])
    ts = pd.Timestamp(row["timestamp"])
    win_start = ts.floor("1min") - pd.Timedelta(minutes=2)
    win_end = ts.floor("1min") + pd.Timedelta(minutes=1)

    evidence = json.loads(row.get("supporting_evidence_json") or "{}")
    instance_id = evidence.get("instance_id")

    sub = structured_df[
        (structured_df["source_type"] == source_type)
        & (structured_df["run_type"] == run_type)
        & (structured_df["service"] == service)
        & (structured_df["raw_timestamp"] >= win_start)
        & (structured_df["raw_timestamp"] < win_end)
    ].copy()

    if instance_id:
        inst_rows = structured_df[
            (structured_df["source_type"] == source_type)
            & (structured_df["run_type"] == run_type)
            & (structured_df["message"].str.contains(str(instance_id), regex=False, na=False))
        ]
        if not inst_rows.empty:
            sub = pd.concat([inst_rows, sub], ignore_index=True).drop_duplicates(
                subset=["line_no", "source_file", "message"]
            )

    if sub.empty:
        return sub

    sub["is_err_rank"] = sub["level"].isin(["ERROR", "CRITICAL"]).astype(int)
    sub["is_warn_rank"] = (sub["level"] == "WARN").astype(int)
    sub["is_slow_rank"] = (sub["latency_ms"] > 500.0).astype(int)
    return sub.sort_values(
        ["is_err_rank", "is_warn_rank", "is_slow_rank", "latency_ms", "raw_timestamp"],
        ascending=[False, False, False, False, False],
    )


def _call_groq_json(system_prompt: str, payload: dict[str, Any]) -> dict[str, Any] | None:
    api_key = _load_groq_api_key()
    if not api_key:
        return None
    try:
        from groq import Groq

        client = Groq(api_key=api_key, timeout=20.0)
        kwargs: dict[str, Any] = {
            "model": DEFAULT_GROQ_MODEL,
            "temperature": 0.15,
            "max_tokens": 1400,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": json.dumps(payload, ensure_ascii=False)},
            ],
        }
        if "gpt-oss" in DEFAULT_GROQ_MODEL:
            kwargs["reasoning_effort"] = "low"
        resp = client.chat.completions.create(**kwargs)
        return _extract_json_object(resp.choices[0].message.content or "{}")
    except Exception:
        return None


def _build_agent_graph(
    structured_df: pd.DataFrame,
    windowed_df: pd.DataFrame,
):
    """Construct the compiled 5-node LangGraph workflow covering Day 1 & Day 2 agents."""
    # Precompute volume Z-score per (source_type, run_type, service) for Critic verification
    vol_stats = windowed_df.copy()
    vol_stats["vol_mean"] = (
        vol_stats.groupby(["source_type", "run_type", "service"])["log_volume"]
        .transform(lambda s: s.shift(1).rolling(15, min_periods=5).mean())
        .fillna(vol_stats["log_volume"].mean())
    )
    vol_stats["vol_std"] = (
        vol_stats.groupby(["source_type", "run_type", "service"])["log_volume"]
        .transform(lambda s: s.shift(1).rolling(15, min_periods=5).std(ddof=0))
        .fillna(1.0)
    )
    vol_stats["volume_zscore"] = (
        (vol_stats["log_volume"] - vol_stats["vol_mean"])
        / np.maximum(vol_stats["vol_std"], 2.0)
    ).round(3)

    win_lookup: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for _, wr in vol_stats.iterrows():
        key = (
            str(wr["source_type"]),
            str(wr["run_type"]),
            str(wr["service"]),
            pd.Timestamp(wr["timestamp"]).floor("1min").isoformat()[:16],
        )
        win_lookup[key] = {
            "log_volume": int(wr["log_volume"]),
            "volume_zscore": float(wr["volume_zscore"]),
            "error_count": int(wr["error_count"]),
            "warn_count": int(wr["warn_count"]),
            "error_rate": round(float(wr["error_rate"]), 4),
            "p95_latency_ms": round(float(wr["p95_latency_ms"]), 2),
            "auth_failure_count": int(wr["auth_failure_count"]),
            "http_5xx": int(wr["http_5xx"]),
        }

    # ------------------------------------------------------------------
    # DAY 1 NODE 1: Log Investigator Agent
    # ------------------------------------------------------------------
    def investigator_node(state: AgentPipelineState) -> AgentPipelineState:
        use_llm = bool(state.get("use_llm", False))
        llm_budget = int(state.get("llm_budget", 6))
        llm_used = 0
        drafts: list[dict[str, Any]] = []

        for row in state.get("anomalies_df", []):
            retrieved = _query_window_logs(structured_df, row)
            # Pick 2-4 exact proof lines (message + template_id) from retrieved logs
            proof_rows = retrieved.head(4)
            cited_snippets = [
                {
                    "timestamp": pd.Timestamp(r["raw_timestamp"]).isoformat(),
                    "level": str(r["level"]),
                    "template_id": str(r["template_id"]),
                    "message": str(r["message"]),
                }
                for _, r in proof_rows.iterrows()
            ]
            # Early-warning pattern from the 2 preceding minutes
            flag_min = pd.Timestamp(row["timestamp"]).floor("1min")
            pre_logs = retrieved[retrieved["raw_timestamp"] < flag_min]
            early_pattern = (
                f"{len(pre_logs)} preceding-2m events "
                f"({int(pre_logs['level'].isin(['ERROR', 'CRITICAL']).sum())} errors, "
                f"{int((pre_logs['level'] == 'WARN').sum())} warnings)"
                if not pre_logs.empty
                else "Sudden onset in flagged window (no preceding-2m warning buildup)"
            )

            finding: dict[str, Any] = {
                "anomaly_id": row["anomaly_id"],
                "source": row["source"],
                "source_type": row["source_type"],
                "run_type": row["run_type"],
                "service": row["service"],
                "timestamp": row["timestamp"],
                "aligned_timestamp": row["aligned_timestamp"],
                "anomaly_type": row["anomaly_type"],
                "severity": row["severity"],
                "detector": row.get("detector", ""),
                "observed_value": float(row["observed_value"]),
                "baseline_value": row["baseline_value"],
                "anomaly_score": float(row["anomaly_score"]),
                "early_warning_pattern": early_pattern,
                "cited_snippets": cited_snippets,
                "investigated_by": "deterministic_investigator",
                "retrieved_pool": [
                    {
                        "template_id": str(r["template_id"]),
                        "message": str(r["message"]),
                    }
                    for _, r in retrieved.head(30).iterrows()
                ],
                "supporting_evidence": json.loads(row.get("supporting_evidence_json") or "{}"),
            }

            if use_llm and llm_used < llm_budget and cited_snippets:
                llm_res = _call_groq_json(
                    (
                        "You are the LogPulse Log Investigator Agent (investigator_node). "
                        "Given a flagged anomaly and up to 4 retrieved log lines, return strict JSON: "
                        '{"early_warning_pattern": string, "severity": "Critical|High|Medium|Low", '
                        '"affected_service": string, "investigation_note": string}. '
                        "Do NOT invent any log line or metric."
                    ),
                    {
                        "anomaly_type": row["anomaly_type"],
                        "service": row["service"],
                        "observed_value": row["observed_value"],
                        "baseline_value": row["baseline_value"],
                        "early_warning_context": early_pattern,
                        "proof_logs": cited_snippets,
                    },
                )
                if llm_res:
                    llm_used += 1
                    finding["early_warning_pattern"] = str(
                        llm_res.get("early_warning_pattern") or early_pattern
                    )
                    finding["investigation_note"] = str(llm_res.get("investigation_note") or "")
                    finding["investigated_by"] = f"groq:{DEFAULT_GROQ_MODEL}"

            drafts.append(finding)

        return {"draft_findings": drafts}

    # ------------------------------------------------------------------
    # DAY 1 NODE 2: Critic / False-Positive Filter Agent
    # ------------------------------------------------------------------
    def critic_node(state: AgentPipelineState) -> AgentPipelineState:
        verified: list[dict[str, Any]] = []
        real_count = 0
        benign_count = 0
        stripped_hallucinations = 0

        for draft in state.get("draft_findings", []):
            key = (
                draft["source_type"],
                draft["run_type"],
                draft["service"],
                pd.Timestamp(draft["timestamp"]).floor("1min").isoformat()[:16],
            )
            metrics = win_lookup.get(
                key,
                {
                    "log_volume": int(draft["supporting_evidence"].get("log_volume", 0)),
                    "volume_zscore": float(draft["supporting_evidence"].get("z_score", 0.0)),
                    "error_count": int(draft["supporting_evidence"].get("error_count", 0)),
                    "warn_count": int(draft["supporting_evidence"].get("warn_count", 0)),
                    "error_rate": 0.0,
                    "p95_latency_ms": float(draft["supporting_evidence"].get("p95_latency_ms", 0.0)),
                    "auth_failure_count": int(draft["supporting_evidence"].get("auth_failure_count", 0)),
                    "http_5xx": int(draft["supporting_evidence"].get("http_5xx", 0)),
                },
            )

            # Grounding check: every cited snippet must exist verbatim in retrieved structured_logs rows
            pool_pairs = {
                (p["template_id"], p["message"]) for p in draft.get("retrieved_pool", [])
            }
            valid_snippets = []
            for snip in draft.get("cited_snippets", []):
                if (snip.get("template_id"), snip.get("message")) in pool_pairs:
                    valid_snippets.append(snip)
                else:
                    stripped_hallucinations += 1

            # Adversarial False-Positive Filter:
            # Reject pure traffic volume surges when error_count == 0, http_5xx == 0,
            # auth_failure_count == 0, no VM build stall, and latency stayed normal.
            is_vm_stall = draft["anomaly_type"] == "vm_spawn_build_stall"
            is_volume_only = "log_volume" in draft["anomaly_type"]
            vol_z = float(metrics.get("volume_zscore", 0.0))
            err_cnt = int(metrics.get("error_count", 0))
            auth_cnt = int(metrics.get("auth_failure_count", 0))
            http5 = int(metrics.get("http_5xx", 0))
            p95_lat = float(metrics.get("p95_latency_ms", 0.0))

            if (
                not is_vm_stall
                and (is_volume_only or vol_z > 2.0)
                and err_cnt == 0
                and http5 == 0
                and auth_cnt == 0
                and p95_lat <= 450.0
            ):
                verdict = "BENIGN_TRAFFIC_SPIKE"
                benign_count += 1
                critic_reason = (
                    f"Rejected as benign traffic surge: volume_zscore={vol_z}, "
                    f"error_count=0, error_rate={metrics['error_rate']}, p95_latency_ms={p95_lat}."
                )
            else:
                verdict = "REAL_ANOMALY"
                real_count += 1
                critic_reason = (
                    f"Verified genuine anomaly with {len(valid_snippets)} grounded log proof lines "
                    f"(error_count={err_cnt}, auth_failures={auth_cnt}, p95_latency_ms={p95_lat})."
                )

            verified.append(
                {
                    "anomaly_id": draft["anomaly_id"],
                    "verdict": verdict,
                    "critic_reason": critic_reason,
                    "source": draft["source"],
                    "source_type": draft["source_type"],
                    "run_type": draft["run_type"],
                    "service": draft["service"],
                    "timestamp": draft["timestamp"],
                    "aligned_timestamp": draft["aligned_timestamp"],
                    "anomaly_type": draft["anomaly_type"],
                    "severity": draft["severity"],
                    "detector": draft.get("detector", ""),
                    "observed_value": draft["observed_value"],
                    "baseline_value": draft["baseline_value"],
                    "anomaly_score": draft["anomaly_score"],
                    "early_warning_pattern": draft["early_warning_pattern"],
                    "investigated_by": draft["investigated_by"],
                    "baseline_metrics": metrics,
                    "verified_snippets": valid_snippets,
                    "supporting_evidence": draft["supporting_evidence"],
                }
            )

        day1_summary = {
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "total_investigated": len(verified),
            "real_anomalies": real_count,
            "benign_traffic_spikes_filtered": benign_count,
            "hallucinated_snippets_stripped": stripped_hallucinations,
        }
        return {"day1_insights": verified, "day1_summary": day1_summary}

    # ------------------------------------------------------------------
    # DAY 2 NODE 3: Cross-Service Correlator Agent
    # ------------------------------------------------------------------
    def correlator_node(state: AgentPipelineState) -> AgentPipelineState:
        real_items = [
            x for x in state.get("day1_insights", []) if x["verdict"] == "REAL_ANOMALY"
        ]
        chains = correlate_real_anomalies(real_items)
        return {"correlated_chains": chains}

    # ------------------------------------------------------------------
    # DAY 2 NODE 4: Failure Predictor Agent
    # ------------------------------------------------------------------
    def predictor_node(state: AgentPipelineState) -> AgentPipelineState:
        predicted = [
            score_incident_chain(chain, vol_stats)
            for chain in state.get("correlated_chains", [])
        ]
        predicted.sort(key=lambda p: (-p["risk_score"], -len(p["anomalies"])))
        return {"predicted_chains": predicted}

    # ------------------------------------------------------------------
    # DAY 2 NODE 5: Preventive Action Agent
    # ------------------------------------------------------------------
    def prevention_node(state: AgentPipelineState) -> AgentPipelineState:
        use_llm = bool(state.get("use_llm", False))
        llm_budget = int(state.get("llm_budget", 4))
        llm_used = 0
        incidents: list[dict[str, Any]] = []

        for chain in state.get("predicted_chains", []):
            allow_llm = use_llm and llm_used < llm_budget
            rec = generate_incident_prevention(chain, use_llm=allow_llm)
            if str(rec.get("prevention_generated_by", "")).startswith("groq:"):
                llm_used += 1
            incidents.append({**chain, **rec})

        os_validation = validate_openstack_risk_scoring(incidents, structured_df)
        traj_counts: dict[str, int] = {"ESCALATING": 0, "PERSISTENT": 0, "STABILIZING": 0, "ISOLATED": 0}
        risk_cat_counts: dict[str, int] = {"Critical": 0, "High": 0, "Moderate": 0, "Low": 0}
        for inc in incidents:
            t = str(inc.get("trajectory", "ISOLATED"))
            traj_counts[t] = traj_counts.get(t, 0) + 1
            rc = str(inc.get("risk_category", "Low"))
            risk_cat_counts[rc] = risk_cat_counts.get(rc, 0) + 1

        day2_summary = {
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "total_correlated_chains": len(incidents),
            "same_domain_chains": sum(
                1 for i in incidents if i["correlation_scope"] == "same_domain_causal_candidate"
            ),
            "aligned_simulation_chains": sum(
                1 for i in incidents if i["correlation_scope"] == "aligned_timeline_simulation_only"
            ),
            "high_risk_chains_ge_70": sum(1 for i in incidents if i["risk_score"] >= 70),
            "trajectory_counts": traj_counts,
            "risk_category_counts": risk_cat_counts,
            "openstack_risk_validation": os_validation,
        }
        return {"day2_incidents": incidents, "day2_summary": day2_summary}

    graph = StateGraph(AgentPipelineState)
    graph.add_node("investigator_node", investigator_node)
    graph.add_node("critic_node", critic_node)
    graph.add_node("correlator_node", correlator_node)
    graph.add_node("predictor_node", predictor_node)
    graph.add_node("prevention_node", prevention_node)

    graph.set_entry_point("investigator_node")
    graph.add_edge("investigator_node", "critic_node")
    graph.add_edge("critic_node", "correlator_node")
    graph.add_edge("correlator_node", "predictor_node")
    graph.add_edge("predictor_node", "prevention_node")
    graph.add_edge("prevention_node", END)
    return graph.compile()


def _group_by_key(items: list[dict[str, Any]], key_fn) -> list[tuple[Any, list[dict[str, Any]]]]:
    buckets: dict[Any, list[dict[str, Any]]] = {}
    for item in items:
        buckets.setdefault(key_fn(item), []).append(item)
    return list(buckets.items())


def _build_chain(
    chain_id: str,
    cluster: list[dict[str, Any]],
    scope: str,
) -> dict[str, Any]:
    earliest = cluster[0]
    latest = cluster[-1]
    services = sorted({c["service"] for c in cluster})
    sources = sorted({c["source"] for c in cluster})
    scope_note = (
        "Events belong to the same dataset/environment and run."
        if scope == "same_domain_causal_candidate"
        else "Cross-source overlap occurs ONLY on Milestone 1's synthetic 2026-12-01 aligned timeline (simulated correlation, not shared production causality)."
    )
    return {
        "chain_id": chain_id,
        "correlation_scope": scope,
        "scope_note": scope_note,
        "sources": sources,
        "services": services,
        "window_start_raw": earliest["timestamp"],
        "window_end_raw": latest["timestamp"],
        "aligned_window_start": earliest["aligned_timestamp"],
        "anomaly_count": len(cluster),
        "max_score": max(float(c["anomaly_score"]) for c in cluster),
        "root_cause_service": earliest["service"],
        "root_cause_source": earliest["source"],
        "root_cause_anomaly": earliest,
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
            }
            for c in cluster
        ],
    }


def _default_preventive_playbook(source: str, anomaly_type: str) -> list[str]:
    if source == "openstack":
        if "vm_" in anomaly_type:
            return [
                "Inspect stalled nova-compute hypervisor workers and libvirt I/O queue saturation.",
                "Pre-warm base VM images in /var/lib/nova/instances/_base to avoid spawn stalls.",
                "Alert when instance build duration exceeds the 24.41s learned baseline cutoff.",
            ]
        return [
            "Inspect nova-compute InvalidDiskInfo / image-cache tasks and nova-api Keystone token latency.",
            "Clean up orphaned instance directories before periodic image cache verification.",
            "Rate-limit heavy /servers/detail API polling during elevated P95 latency.",
        ]
    if source == "apache":
        return [
            "Inspect mod_jk worker states and recycle stalled AJP/Tomcat backend connections.",
            "Throttle or block client IPs driving repeated 403 Directory index forbidden scans.",
            "Increase scoreboard child worker slots and set automated worker recovery intervals.",
        ]
    return [
        "Block offending brute-force source IPs via fail2ban / nftables rate-limiting on port 22.",
        "Disable SSH password authentication in favor of key-based auth.",
        "Restrict SSH ingress to bastion hosts or trusted management CIDR allowlists.",
    ]


def run_agent_pipeline(use_llm: bool = False, llm_budget: int = 4) -> dict[str, Any]:
    """Execute the full Day 1 & Day 2 LangGraph pipeline and persist outputs."""
    if not (STRUCTURED_PARQUET.exists() and DETECTED_ANOMALIES_PARQUET.exists() and M2_WINDOWED_PARQUET.exists()):
        from src.m2_pipeline import run_milestone2_pipeline

        run_milestone2_pipeline()

    structured_df, anomalies_df, windowed_df = _load_source_tables()
    app_graph = _build_agent_graph(structured_df, windowed_df)

    final_state = app_graph.invoke(
        {
            "use_llm": use_llm,
            "llm_budget": llm_budget,
            "anomalies_df": anomalies_df.to_dict(orient="records"),
        }
    )

    day1_payload = {
        "summary": final_state["day1_summary"],
        "insights": final_state["day1_insights"],
    }
    day2_payload = {
        "summary": final_state["day2_summary"],
        "incidents": final_state["day2_incidents"],
    }

    DAY1_INSIGHTS_JSON.write_text(json.dumps(day1_payload, indent=2), encoding="utf-8")
    DAY2_INCIDENTS_JSON.write_text(json.dumps(day2_payload, indent=2), encoding="utf-8")

    # Store agent outputs & indexed incidents table in SQLite for fast backend retrieval
    if DB_PATH.exists():
        conn = sqlite3.connect(DB_PATH)
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    chain_id TEXT PRIMARY KEY,
                    correlation_scope TEXT NOT NULL,
                    sources_csv TEXT NOT NULL,
                    services_csv TEXT NOT NULL,
                    root_cause_source TEXT NOT NULL,
                    root_cause_service TEXT NOT NULL,
                    start_timestamp TEXT NOT NULL,
                    end_timestamp TEXT NOT NULL,
                    anomaly_count INTEGER NOT NULL,
                    risk_score INTEGER NOT NULL,
                    risk_category TEXT NOT NULL,
                    trajectory TEXT NOT NULL,
                    evidence_strength TEXT NOT NULL,
                    priority TEXT NOT NULL,
                    observed_issue TEXT NOT NULL,
                    payload TEXT NOT NULL
                )
                """
            )
            conn.execute("DELETE FROM incidents")
            for inc in final_state["day2_incidents"]:
                conn.execute(
                    "INSERT INTO incidents VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        inc["chain_id"],
                        inc["correlation_scope"],
                        ",".join(inc["sources"]),
                        ",".join(inc["services"]),
                        inc["root_cause_source"],
                        inc["root_cause_service"],
                        inc["start_timestamp"],
                        inc["end_timestamp"],
                        int(inc["anomaly_count"]),
                        int(inc["risk_score"]),
                        inc["risk_category"],
                        inc["trajectory"],
                        inc["evidence_strength"],
                        inc["priority"],
                        inc["observed_issue"],
                        json.dumps(inc),
                    ),
                )
            now_iso = datetime.now(timezone.utc).isoformat()
            conn.execute(
                "INSERT OR REPLACE INTO pipeline_metadata (key, value, updated_at) VALUES (?, ?, ?)",
                ("day1_summary", json.dumps(final_state["day1_summary"]), now_iso),
            )
            conn.execute(
                "INSERT OR REPLACE INTO pipeline_metadata (key, value, updated_at) VALUES (?, ?, ?)",
                ("day2_summary", json.dumps(final_state["day2_summary"]), now_iso),
            )
            conn.commit()
        finally:
            conn.close()

    return {
        "day1": day1_payload,
        "day2": day2_payload,
    }
