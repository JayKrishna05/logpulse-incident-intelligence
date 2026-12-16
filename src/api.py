"""Milestone 2 - FastAPI backend serving LogPulse anomaly detection, logs, metrics, and AI insights."""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from src.m2_agent import DAY1_INSIGHTS_JSON, DAY2_INCIDENTS_JSON, run_agent_pipeline
from src.m2_ai_insights import DEFAULT_GROQ_MODEL, generate_anomaly_insight, is_llm_configured
from src.m2_data_loader import M2_WINDOWED_PARQUET, STRUCTURED_PARQUET, load_deduplicated_logs
from src.m2_openstack_detector import _extract_instance_features
from src.m2_pipeline import (
    ANOMALIES_JSON,
    DB_PATH,
    ENRICHED_TS_PARQUET,
    EVALUATION_JSON,
    SUMMARY_JSON,
    run_milestone2_pipeline,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FRONTEND_DIST = PROJECT_ROOT / "frontend" / "dist"


@asynccontextmanager
async def lifespan(_: FastAPI):
    _load_cache()
    yield


app = FastAPI(
    title="LogPulse Incident Intelligence API",
    version="2.0.0",
    description="Anomaly detection, log analysis, evaluation, and AI insights for LogPulse Milestone 2.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

_PIPELINE_LOCK = threading.Lock()
_CACHE: dict[str, Any] = {}


def _ensure_pipeline_ready() -> None:
    artifacts_exist = DB_PATH.exists() and SUMMARY_JSON.exists() and EVALUATION_JSON.exists()
    stale = (
        artifacts_exist
        and STRUCTURED_PARQUET.exists()
        and STRUCTURED_PARQUET.stat().st_mtime > DB_PATH.stat().st_mtime
    )
    if not artifacts_exist or stale:
        with _PIPELINE_LOCK:
            artifacts_exist = DB_PATH.exists() and SUMMARY_JSON.exists() and EVALUATION_JSON.exists()
            stale = (
                artifacts_exist
                and STRUCTURED_PARQUET.exists()
                and STRUCTURED_PARQUET.stat().st_mtime > DB_PATH.stat().st_mtime
            )
            if not artifacts_exist or stale:
                run_milestone2_pipeline()


def _load_cache(force: bool = False) -> dict[str, Any]:
    _ensure_pipeline_ready()
    if _CACHE and not force:
        return _CACHE

    structured_df, _ = load_deduplicated_logs(STRUCTURED_PARQUET)
    windowed_df = pd.read_parquet(M2_WINDOWED_PARQUET)
    windowed_df["timestamp"] = pd.to_datetime(windowed_df["timestamp"])

    enriched_ts = (
        pd.read_parquet(ENRICHED_TS_PARQUET)
        if ENRICHED_TS_PARQUET.exists()
        else pd.DataFrame()
    )
    if not enriched_ts.empty:
        enriched_ts["timestamp"] = pd.to_datetime(enriched_ts["timestamp"])

    summary = json.loads(SUMMARY_JSON.read_text(encoding="utf-8"))
    evaluation = json.loads(EVALUATION_JSON.read_text(encoding="utf-8"))
    anomalies = json.loads(ANOMALIES_JSON.read_text(encoding="utf-8"))

    # Precompute OpenStack VM instance duration series for Metrics Analysis
    os_df = structured_df[structured_df["source"] == "openstack"]
    vm_inst_df = _extract_instance_features(os_df) if not os_df.empty else pd.DataFrame()

    _CACHE.clear()
    _CACHE.update(
        {
            "structured_df": structured_df,
            "windowed_df": windowed_df,
            "enriched_ts": enriched_ts,
            "vm_inst_df": vm_inst_df,
            "summary": summary,
            "evaluation": evaluation,
            "anomalies": anomalies,
        }
    )
    return _CACHE


def _row_to_anomaly(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "anomaly_id": row["anomaly_id"],
        "source": row["source"],
        "source_type": row["source_type"],
        "run_type": row["run_type"],
        "service": row["service"],
        "timestamp": row["timestamp"],
        "aligned_timestamp": row["aligned_timestamp"],
        "window_end": row["window_end"],
        "anomaly_type": row["anomaly_type"],
        "affected_metric_or_template": row["affected_metric_or_template"],
        "observed_value": row["observed_value"],
        "baseline_value": row["baseline_value"],
        "anomaly_score": row["anomaly_score"],
        "score_type": row["score_type"],
        "severity": row["severity"],
        "signal_class": row["signal_class"],
        "detector": row["detector"],
        "supporting_evidence": json.loads(row["supporting_evidence"]),
        "explanation": row["explanation"],
        "investigation_steps": json.loads(row["investigation_steps"]),
        "preventive_actions": json.loads(row["preventive_actions"]),
    }


def _get_db_conn() -> sqlite3.Connection:
    _ensure_pipeline_ready()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


@app.get("/api/health")
def get_health() -> dict[str, Any]:
    cache = _load_cache()
    summary = cache["summary"]
    return {
        "status": "ok",
        "generated_at_utc": summary.get("generated_at_utc"),
        "llm_configured": is_llm_configured(),
        "llm_model": DEFAULT_GROQ_MODEL if is_llm_configured() else None,
        "total_anomalies": summary.get("total_anomalies", 0),
        "deduplicated_rows": summary.get("dataset_loading", {}).get("deduplicated_rows", 0),
    }


@app.get("/api/overview")
def get_overview() -> dict[str, Any]:
    cache = _load_cache()
    summary = cache["summary"]
    evaluation = cache["evaluation"]
    anomalies = cache["anomalies"]

    return {
        "summary": summary,
        "recent_anomalies": anomalies[:10],
        "evaluation_highlights": {
            "openstack_instance_eval": evaluation.get("openstack_ground_truth_validation", {}).get(
                "instance_disturbance_evaluation"
            ),
            "openstack_holdout_check": evaluation.get("openstack_ground_truth_validation", {}).get(
                "holdout_normal_window_check"
            ),
            "openstack_run_detection": evaluation.get("openstack_ground_truth_validation", {}).get(
                "run_level_detection"
            ),
            "data_integrity_note": evaluation.get("data_integrity_note"),
        },
        "llm_configured": is_llm_configured(),
    }


@app.get("/api/metrics")
def get_metrics(
    source: str = Query("openstack", pattern="^(openstack|apache|openssh)$"),
    service: str | None = Query(None),
    run_type: str | None = Query(None),
) -> dict[str, Any]:
    cache = _load_cache()
    enriched = cache["enriched_ts"]
    anomalies = cache["anomalies"]

    sub = enriched[enriched["source"] == source].copy()
    if sub.empty:
        raise HTTPException(status_code=404, detail=f"No metrics available for source '{source}'")

    available_services = sorted(sub["service"].unique().tolist())
    selected_service = service if service in available_services else available_services[0]
    sub = sub[sub["service"] == selected_service].copy()

    available_runs = sorted(sub["run_type"].unique().tolist())
    if run_type and run_type in available_runs:
        sub = sub[sub["run_type"] == run_type].copy()

    sub = sub.sort_values(["run_type", "timestamp"])

    # Map flagged window anomalies to timestamps for rich marker tooltips
    anom_lookup: dict[tuple[str, str], dict[str, Any]] = {}
    for a in anomalies:
        if a["source"] == source and a["service"] == selected_service and a["anomaly_type"] != "vm_spawn_build_stall":
            anom_lookup[(a["run_type"], a["timestamp"][:16])] = a

    series = []
    for _, row in sub.iterrows():
        ts = pd.Timestamp(row["timestamp"])
        ts_key = ts.isoformat()[:16]
        matched = anom_lookup.get((str(row["run_type"]), ts_key))
        series.append(
            {
                "timestamp": ts.isoformat(),
                "run_type": str(row["run_type"]),
                "service": str(row["service"]),
                "log_volume": int(row["log_volume"]),
                "error_count": int(row["error_count"]),
                "warn_count": int(row["warn_count"]),
                "auth_failure_count": int(row["auth_failure_count"]),
                "http_5xx": int(row["http_5xx"]),
                "slow_request_count": int(row["slow_request_count"]),
                "avg_latency_ms": round(float(row["avg_latency_ms"]), 2),
                "p95_latency_ms": round(float(row["p95_latency_ms"]), 2),
                "error_rate": round(float(row["error_rate"]), 4),
                "rolling_mean": round(float(row["rolling_mean"]), 2),
                "rolling_upper": round(float(row["rolling_upper"]), 2),
                "rolling_zscore": round(float(row["rolling_zscore"]), 3),
                "if_score": round(float(row["if_score"]), 4),
                "is_anomaly": bool(row["is_anomaly"] or matched is not None),
                "anomaly_id": matched["anomaly_id"] if matched else None,
                "severity": matched["severity"] if matched else None,
            }
        )

    vm_duration_series: list[dict[str, Any]] = []
    if source == "openstack":
        vm_df = cache["vm_inst_df"]
        vm_sub = vm_df.copy()
        if run_type and run_type in available_runs:
            vm_sub = vm_sub[vm_sub["run_type"] == run_type]
        inst_anoms = {
            a["supporting_evidence"].get("instance_id"): a
            for a in anomalies
            if a["source"] == "openstack" and a["anomaly_type"] == "vm_spawn_build_stall"
        }
        cutoff = (
            cache["evaluation"]
            .get("openstack_ground_truth_validation", {})
            .get("learned_duration_cutoff_sec", 24.41)
        )
        for _, r in vm_sub.sort_values(["run_type", "end_ts"]).iterrows():
            iid = str(r["instance_id"])
            matched = inst_anoms.get(iid)
            vm_duration_series.append(
                {
                    "instance_id": iid,
                    "run_type": str(r["run_type"]),
                    "timestamp": pd.Timestamp(r["end_ts"]).isoformat(),
                    "build_seconds": round(float(r["build_seconds"]), 2),
                    "spawn_seconds": round(float(r["spawn_seconds"]), 2),
                    "cutoff_seconds": cutoff,
                    "is_anomaly": matched is not None,
                    "anomaly_id": matched["anomaly_id"] if matched else None,
                    "severity": matched["severity"] if matched else None,
                }
            )

    primary_metric = {
        ("openstack", "nova-api"): "p95_latency_ms",
        ("openstack", "nova-compute"): "log_volume",
        ("apache", "apache-httpd"): "error_count",
        ("openssh", "openssh-sshd"): "auth_failure_count",
    }.get((source, selected_service), "log_volume")

    return {
        "source": source,
        "selected_service": selected_service,
        "primary_metric": primary_metric,
        "available_services": available_services,
        "available_run_types": available_runs,
        "series": series,
        "vm_duration_series": vm_duration_series,
    }


@app.get("/api/metrics/window")
def inspect_metric_window(
    source: str = Query(..., pattern="^(openstack|apache|openssh)$"),
    service: str = Query(...),
    run_type: str = Query("normal"),
    timestamp: str = Query(...),
) -> dict[str, Any]:
    cache = _load_cache()
    df = cache["structured_df"]
    ts_start = pd.Timestamp(timestamp).floor("1min")
    ts_end = ts_start + pd.Timedelta(minutes=1)

    win_logs = df[
        (df["source"] == source)
        & (df["service"] == service)
        & (df["run_type"] == run_type)
        & (df["raw_timestamp"] >= ts_start)
        & (df["raw_timestamp"] < ts_end)
    ]

    top_templates = [
        {"template_id": str(tid), "template": str(tmpl), "count": int(cnt)}
        for (tid, tmpl), cnt in win_logs.groupby(["template_id", "template"])
        .size()
        .sort_values(ascending=False)
        .head(6)
        .items()
    ]
    sample_logs = [
        {
            "timestamp": pd.Timestamp(r["raw_timestamp"]).isoformat(),
            "level": str(r["level"]),
            "latency_ms": round(float(r["latency_ms"]), 2),
            "status_code": int(r["status_code"]),
            "message": str(r["message"]),
        }
        for _, r in win_logs.sort_values(
            ["is_error", "is_auth_failure", "is_slow_request", "latency_ms"],
            ascending=False,
        )
        .head(20)
        .iterrows()
    ]

    matched_anomalies = [
        a
        for a in cache["anomalies"]
        if a["source"] == source
        and a["service"] == service
        and a["run_type"] == run_type
        and a["timestamp"][:16] == ts_start.isoformat()[:16]
    ]

    return {
        "source": source,
        "service": service,
        "run_type": run_type,
        "window_start": ts_start.isoformat(),
        "window_end": ts_end.isoformat(),
        "total_logs": int(len(win_logs)),
        "error_count": int(win_logs["is_error"].sum()),
        "warn_count": int(win_logs["is_warn"].sum()),
        "top_templates": top_templates,
        "sample_logs": sample_logs,
        "anomalies": matched_anomalies,
    }


@app.get("/api/logs/summary")
def get_logs_summary(
    source: str = Query("openstack", pattern="^(openstack|apache|openssh)$"),
) -> dict[str, Any]:
    cache = _load_cache()
    df = cache["structured_df"]
    win_df = cache["windowed_df"]
    anomalies = cache["anomalies"]

    sub = df[df["source"] == source]
    if sub.empty:
        raise HTTPException(status_code=404, detail=f"No logs for source '{source}'")

    # Aggregate 1-min windows across services for this source (per run_type & timestamp)
    sub_win = (
        win_df[win_df["source"] == source]
        .groupby(["run_type", "timestamp"], as_index=False)[
            ["log_volume", "error_count", "warn_count", "auth_failure_count", "http_5xx"]
        ]
        .sum()
        .sort_values(["run_type", "timestamp"])
    )
    # For Apache (2309 sparse minutes), keep active windows + surrounding context or active windows
    if source == "apache":
        sub_win = sub_win[sub_win["log_volume"] > 0]

    anom_windows = {
        (a["run_type"], a["timestamp"][:16]): a
        for a in anomalies
        if a["source"] == source and a["anomaly_type"] != "vm_spawn_build_stall"
    }

    volume_series = []
    for _, row in sub_win.iterrows():
        ts = pd.Timestamp(row["timestamp"])
        matched = anom_windows.get((str(row["run_type"]), ts.isoformat()[:16]))
        volume_series.append(
            {
                "timestamp": ts.isoformat(),
                "run_type": str(row["run_type"]),
                "log_volume": int(row["log_volume"]),
                "error_count": int(row["error_count"]),
                "warn_count": int(row["warn_count"]),
                "auth_failure_count": int(row["auth_failure_count"]),
                "http_5xx": int(row["http_5xx"]),
                "is_anomalous": matched is not None,
                "anomaly_id": matched["anomaly_id"] if matched else None,
            }
        )

    total_logs = int(len(sub))
    tmpl_grp = (
        sub.groupby(["template_id", "template"], dropna=False)
        .agg(
            count=("message", "size"),
            error_count=("is_error", "sum"),
            warn_count=("is_warn", "sum"),
            sample_service=("service", "first"),
        )
        .reset_index()
        .sort_values("count", ascending=False)
        .head(12)
    )
    top_templates = [
        {
            "template_id": str(r["template_id"]),
            "template": str(r["template"]),
            "count": int(r["count"]),
            "pct": round(float(r["count"]) / max(total_logs, 1) * 100.0, 2),
            "error_count": int(r["error_count"]),
            "warn_count": int(r["warn_count"]),
            "service": str(r["sample_service"]),
        }
        for _, r in tmpl_grp.iterrows()
    ]

    sev_counts = sub["level"].value_counts().to_dict()
    severity_distribution = [
        {"level": lvl, "count": int(sev_counts.get(lvl, 0))}
        for lvl in ("DEBUG", "INFO", "WARN", "ERROR", "CRITICAL")
        if sev_counts.get(lvl, 0) > 0
    ]

    # Recent abnormal log events (errors, criticals, 5xx, slow requests, or abnormal run warnings)
    abn_mask = (
        (sub["is_error"] == 1)
        | (sub["is_http_5xx"] == 1)
        | (sub["is_auth_failure"] == 1)
        | (sub["is_slow_request"] == 1)
        | ((sub["run_type"] == "abnormal") & (sub["message"].str.contains("Took 2[5-9]|Took [3-9][0-9]", regex=True, na=False)))
    )
    abn_logs = (
        sub[abn_mask]
        .sort_values(["raw_timestamp"], ascending=False)
        .head(40)
    )
    recent_abnormal_logs = [
        {
            "timestamp": pd.Timestamp(r["raw_timestamp"]).isoformat(),
            "run_type": str(r["run_type"]),
            "service": str(r["service"]),
            "level": str(r["level"]),
            "template_id": str(r["template_id"]),
            "latency_ms": round(float(r["latency_ms"]), 2),
            "status_code": int(r["status_code"]),
            "message": str(r["message"]),
        }
        for _, r in abn_logs.iterrows()
    ]

    return {
        "source": source,
        "total_logs": total_logs,
        "unique_templates": int(sub["template_id"].nunique()),
        "services": sorted(sub["service"].unique().tolist()),
        "severity_distribution": severity_distribution,
        "top_templates": top_templates,
        "volume_series": volume_series,
        "anomalous_windows": [a for a in anomalies if a["source"] == source][:25],
        "recent_abnormal_logs": recent_abnormal_logs,
    }


@app.get("/api/anomalies")
def list_anomalies(
    source: str | None = Query(None),
    severity: str | None = Query(None),
    anomaly_type: str | None = Query(None),
    signal_class: str | None = Query(None),
    run_type: str | None = Query(None),
    search: str | None = Query(None),
    limit: int = Query(200, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    clauses: list[str] = []
    params: list[Any] = []

    if source:
        clauses.append("source = ?")
        params.append(source)
    if severity:
        clauses.append("severity = ?")
        params.append(severity)
    if anomaly_type:
        clauses.append("anomaly_type = ?")
        params.append(anomaly_type)
    if signal_class:
        clauses.append("signal_class = ?")
        params.append(signal_class)
    if run_type:
        clauses.append("run_type = ?")
        params.append(run_type)
    if search:
        like = f"%{search}%"
        clauses.append(
            "(affected_metric_or_template LIKE ? OR explanation LIKE ? OR service LIKE ? OR supporting_evidence LIKE ?)"
        )
        params.extend([like, like, like, like])

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""

    conn = _get_db_conn()
    try:
        total = conn.execute(
            f"SELECT COUNT(*) FROM anomalies {where_sql}", params
        ).fetchone()[0]
        rows = conn.execute(
            f"""
            SELECT * FROM anomalies {where_sql}
            ORDER BY
                CASE severity
                    WHEN 'Critical' THEN 0
                    WHEN 'High' THEN 1
                    WHEN 'Medium' THEN 2
                    ELSE 3
                END,
                anomaly_score DESC,
                timestamp ASC
            LIMIT ? OFFSET ?
            """,
            [*params, limit, offset],
        ).fetchall()

        all_types = [
            r[0]
            for r in conn.execute(
                "SELECT DISTINCT anomaly_type FROM anomalies ORDER BY anomaly_type"
            ).fetchall()
        ]
        items = [_row_to_anomaly(r) for r in rows]
        return {
            "total": int(total),
            "limit": limit,
            "offset": offset,
            "available_anomaly_types": all_types,
            "items": items,
        }
    finally:
        conn.close()


@app.get("/api/anomalies/{anomaly_id}")
def get_anomaly_detail(anomaly_id: str) -> dict[str, Any]:
    conn = _get_db_conn()
    try:
        row = conn.execute(
            "SELECT * FROM anomalies WHERE anomaly_id = ?", (anomaly_id,)
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail=f"Anomaly '{anomaly_id}' not found")
        anomaly = _row_to_anomaly(row)

        cached_row = conn.execute(
            "SELECT generated_by, payload, created_at FROM ai_insights_cache WHERE anomaly_id = ?",
            (anomaly_id,),
        ).fetchone()
        cached_insight = json.loads(cached_row["payload"]) if cached_row else None
    finally:
        conn.close()

    # Fetch contextual raw logs from structured_df
    cache = _load_cache()
    df = cache["structured_df"]
    ts_start = pd.Timestamp(anomaly["timestamp"])
    ts_end = pd.Timestamp(anomaly["window_end"])
    instance_id = anomaly["supporting_evidence"].get("instance_id")

    if instance_id:
        ctx_logs = df[
            (df["source"] == anomaly["source"])
            & (df["run_type"] == anomaly["run_type"])
            & (df["message"].str.contains(str(instance_id), regex=False, na=False))
        ].sort_values("raw_timestamp")
    else:
        win_start = ts_start.floor("1min")
        win_end = max(ts_end, win_start + pd.Timedelta(minutes=1))
        ctx_logs = df[
            (df["source"] == anomaly["source"])
            & (df["service"] == anomaly["service"])
            & (df["run_type"] == anomaly["run_type"])
            & (df["raw_timestamp"] >= win_start)
            & (df["raw_timestamp"] < win_end)
        ].sort_values(
            ["is_error", "is_auth_failure", "is_slow_request", "raw_timestamp"],
            ascending=[False, False, False, True],
        )

    raw_snippets = [
        {
            "timestamp": pd.Timestamp(r["raw_timestamp"]).isoformat(),
            "level": str(r["level"]),
            "service": str(r["service"]),
            "latency_ms": round(float(r["latency_ms"]), 2),
            "status_code": int(r["status_code"]),
            "message": str(r["message"]),
        }
        for _, r in ctx_logs.head(25).iterrows()
    ]

    return {
        "anomaly": anomaly,
        "raw_log_snippets": raw_snippets,
        "cached_insight": cached_insight,
    }


@app.post("/api/anomalies/{anomaly_id}/explain")
def explain_anomaly(
    anomaly_id: str,
    use_llm: bool = Query(True),
    force: bool = Query(False),
) -> dict[str, Any]:
    conn = _get_db_conn()
    try:
        row = conn.execute(
            "SELECT * FROM anomalies WHERE anomaly_id = ?", (anomaly_id,)
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail=f"Anomaly '{anomaly_id}' not found")
        anomaly = _row_to_anomaly(row)

        if not force:
            cached = conn.execute(
                "SELECT generated_by, payload FROM ai_insights_cache WHERE anomaly_id = ?",
                (anomaly_id,),
            ).fetchone()
            if cached is not None:
                payload = json.loads(cached["payload"])
                # Re-generate if LLM is now requested & configured while cached was deterministic
                if not (use_llm and is_llm_configured() and payload.get("generated_by") == "deterministic"):
                    payload["cached"] = True
                    return payload
    finally:
        conn.close()

    insight = generate_anomaly_insight(anomaly, use_llm=use_llm)
    insight["cached"] = False

    conn = _get_db_conn()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO ai_insights_cache (anomaly_id, generated_by, payload, created_at) VALUES (?, ?, ?, ?)",
            (
                anomaly_id,
                str(insight.get("generated_by", "deterministic")),
                json.dumps(insight),
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        conn.commit()
    finally:
        conn.close()

    return insight


@app.get("/api/evaluation")
def get_evaluation() -> dict[str, Any]:
    cache = _load_cache()
    return cache["evaluation"]


def _ensure_agents_ready() -> None:
    _load_cache()
    need_files = not (DAY1_INSIGHTS_JSON.exists() and DAY2_INCIDENTS_JSON.exists())
    need_table = False
    if not need_files and DB_PATH.exists():
        conn = sqlite3.connect(DB_PATH)
        try:
            row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='incidents'"
            ).fetchone()
            need_table = row is None
        finally:
            conn.close()
    if need_files or need_table:
        with _PIPELINE_LOCK:
            run_agent_pipeline(use_llm=False)


@app.get("/api/agents/summary")
def get_agents_summary() -> dict[str, Any]:
    _ensure_agents_ready()
    day1 = json.loads(DAY1_INSIGHTS_JSON.read_text(encoding="utf-8"))
    day2 = json.loads(DAY2_INCIDENTS_JSON.read_text(encoding="utf-8"))
    return {
        "day1": day1,
        "day2": day2,
        "llm_configured": is_llm_configured(),
        "llm_model": DEFAULT_GROQ_MODEL if is_llm_configured() else None,
    }


@app.get("/api/incidents")
def list_incidents(
    source: str | None = Query(None),
    service: str | None = Query(None),
    min_risk: int | None = Query(None, ge=0, le=100),
    max_risk: int | None = Query(None, ge=0, le=100),
    risk_category: str | None = Query(None),
    trajectory: str | None = Query(None),
    correlation_scope: str | None = Query(None),
    search: str | None = Query(None),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    _ensure_agents_ready()
    clauses: list[str] = []
    params: list[Any] = []

    if source:
        clauses.append("(',' || sources_csv || ',') LIKE ?")
        params.append(f"%,{source},%")
    if service:
        clauses.append("(',' || services_csv || ',') LIKE ?")
        params.append(f"%,{service},%")
    if min_risk is not None:
        clauses.append("risk_score >= ?")
        params.append(min_risk)
    if max_risk is not None:
        clauses.append("risk_score <= ?")
        params.append(max_risk)
    if risk_category:
        clauses.append("risk_category = ?")
        params.append(risk_category)
    if trajectory:
        clauses.append("trajectory = ?")
        params.append(trajectory)
    if correlation_scope:
        clauses.append("correlation_scope = ?")
        params.append(correlation_scope)
    if search:
        like = f"%{search}%"
        clauses.append(
            "(chain_id LIKE ? OR observed_issue LIKE ? OR root_cause_service LIKE ? OR payload LIKE ?)"
        )
        params.extend([like, like, like, like])

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    conn = _get_db_conn()
    try:
        total = conn.execute(
            f"SELECT COUNT(*) FROM incidents {where_sql}", params
        ).fetchone()[0]
        rows = conn.execute(
            f"""
            SELECT payload FROM incidents {where_sql}
            ORDER BY risk_score DESC, anomaly_count DESC, start_timestamp ASC
            LIMIT ? OFFSET ?
            """,
            [*params, limit, offset],
        ).fetchall()
        all_services = sorted(
            {
                svc
                for r in conn.execute("SELECT services_csv FROM incidents").fetchall()
                for svc in str(r[0]).split(",")
                if svc
            }
        )
        items = [json.loads(r["payload"]) for r in rows]
        return {
            "total": int(total),
            "limit": limit,
            "offset": offset,
            "available_services": all_services,
            "items": items,
        }
    finally:
        conn.close()


@app.get("/api/incidents/{chain_id}")
def get_incident_detail(chain_id: str) -> dict[str, Any]:
    _ensure_agents_ready()
    conn = _get_db_conn()
    try:
        row = conn.execute(
            "SELECT payload FROM incidents WHERE chain_id = ?", (chain_id,)
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail=f"Incident '{chain_id}' not found")
        incident = json.loads(row["payload"])

        anom_ids = incident.get("related_anomaly_ids") or [
            a["anomaly_id"] for a in incident.get("anomalies", [])
        ]
        associated_anomalies: list[dict[str, Any]] = []
        if anom_ids:
            placeholders = ",".join("?" for _ in anom_ids)
            arows = conn.execute(
                f"SELECT * FROM anomalies WHERE anomaly_id IN ({placeholders})",
                anom_ids,
            ).fetchall()
            associated_anomalies = [_row_to_anomaly(ar) for ar in arows]
    finally:
        conn.close()

    return {
        "incident": incident,
        "associated_anomalies": associated_anomalies,
        "correlation_evidence": incident.get("correlation_evidence", []),
        "preventive_recommendations": {
            "priority": incident.get("priority"),
            "observed_issue": incident.get("observed_issue"),
            "supporting_evidence": incident.get("supporting_evidence", []),
            "investigation_steps": incident.get("investigation_steps", []),
            "preventive_actions": incident.get("preventive_actions", []),
            "generated_by": incident.get("prevention_generated_by"),
        },
    }


@app.post("/api/agents/run")
def trigger_agents_run(
    use_llm: bool = Query(True),
    llm_budget: int = Query(4, ge=0, le=12),
) -> dict[str, Any]:
    _load_cache()
    with _PIPELINE_LOCK:
        res = run_agent_pipeline(use_llm=use_llm, llm_budget=llm_budget)
    return {
        "status": "completed",
        **res,
    }


@app.post("/api/pipeline/refresh")
def refresh_pipeline() -> dict[str, Any]:
    with _PIPELINE_LOCK:
        result = run_milestone2_pipeline()
        _load_cache(force=True)
    return {
        "status": "refreshed",
        "summary": result["summary"],
    }


# Serve built frontend SPA if present
if FRONTEND_DIST.exists() and (FRONTEND_DIST / "index.html").exists():
    assets_dir = FRONTEND_DIST / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

    @app.get("/{full_path:path}")
    def serve_spa(full_path: str) -> FileResponse:
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API route not found")
        candidate = FRONTEND_DIST / full_path
        if full_path and candidate.exists() and candidate.is_file():
            return FileResponse(candidate)
        return FileResponse(FRONTEND_DIST / "index.html")
