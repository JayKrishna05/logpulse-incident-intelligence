"""Milestone 2 - End-to-end anomaly detection orchestrator and SQLite/JSON persistence."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd

from src.m2_apache_detector import detect_apache_anomalies
from src.m2_data_loader import (
    M2_WINDOWED_PARQUET,
    STRUCTURED_PARQUET,
    compute_clean_windowed_metrics,
    load_deduplicated_logs,
)
from src.m2_metrics_detector import detect_numerical_anomalies
from src.m2_openssh_detector import detect_openssh_anomalies
from src.m2_openstack_detector import detect_openstack_anomalies
from src.m2_schema import AnomalyRecord

PROJECT_ROOT = Path(__file__).resolve().parent.parent
OUTPUTS_DIR = PROJECT_ROOT / "outputs"
DB_PATH = OUTPUTS_DIR / "logpulse.db"
ANOMALIES_JSON = OUTPUTS_DIR / "m2_anomalies.json"
DETECTED_ANOMALIES_PARQUET = OUTPUTS_DIR / "detected_anomalies.parquet"
EVALUATION_JSON = OUTPUTS_DIR / "m2_evaluation.json"
SUMMARY_JSON = OUTPUTS_DIR / "m2_summary.json"
ENRICHED_TS_PARQUET = OUTPUTS_DIR / "m2_enriched_timeseries.parquet"

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def _persist_sqlite(
    db_path: Path,
    anomalies: list[dict[str, Any]],
    summary: dict[str, Any],
    evaluation: dict[str, Any],
) -> None:
    """Persist structured anomalies, metadata, and cached insights table in SQLite."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    try:
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS anomalies (
                anomaly_id TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                source_type TEXT NOT NULL,
                run_type TEXT NOT NULL,
                service TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                aligned_timestamp TEXT NOT NULL,
                window_end TEXT NOT NULL,
                anomaly_type TEXT NOT NULL,
                affected_metric_or_template TEXT NOT NULL,
                observed_value REAL NOT NULL,
                baseline_value REAL,
                anomaly_score REAL NOT NULL,
                score_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                signal_class TEXT NOT NULL,
                detector TEXT NOT NULL,
                supporting_evidence TEXT NOT NULL,
                explanation TEXT NOT NULL,
                investigation_steps TEXT NOT NULL,
                preventive_actions TEXT NOT NULL
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS pipeline_metadata (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS ai_insights_cache (
                anomaly_id TEXT PRIMARY KEY,
                generated_by TEXT NOT NULL,
                payload TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        cur.execute("DELETE FROM anomalies")
        for item in anomalies:
            cur.execute(
                """
                INSERT INTO anomalies VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    item["anomaly_id"],
                    item["source"],
                    item["source_type"],
                    item["run_type"],
                    item["service"],
                    item["timestamp"],
                    item["aligned_timestamp"],
                    item["window_end"],
                    item["anomaly_type"],
                    item["affected_metric_or_template"],
                    float(item["observed_value"]),
                    float(item["baseline_value"]) if item["baseline_value"] is not None else None,
                    float(item["anomaly_score"]),
                    item["score_type"],
                    item["severity"],
                    item["signal_class"],
                    item["detector"],
                    json.dumps(item["supporting_evidence"]),
                    item["explanation"],
                    json.dumps(item["investigation_steps"]),
                    json.dumps(item["preventive_actions"]),
                ),
            )
        now_iso = datetime.now(timezone.utc).isoformat()
        cur.execute(
            "INSERT OR REPLACE INTO pipeline_metadata (key, value, updated_at) VALUES (?, ?, ?)",
            ("summary", json.dumps(summary), now_iso),
        )
        cur.execute(
            "INSERT OR REPLACE INTO pipeline_metadata (key, value, updated_at) VALUES (?, ?, ?)",
            ("evaluation", json.dumps(evaluation), now_iso),
        )
        conn.commit()
    finally:
        conn.close()


def _deduplicate_overlapping_anomalies(
    records: list[AnomalyRecord],
) -> list[AnomalyRecord]:
    """Keep distinct detector signals while merging overlapping same-minute window hits."""
    by_key: dict[tuple[str, str, str, str], AnomalyRecord] = {}
    for rec in records:
        kind_bucket = "instance" if rec.anomaly_type == "vm_spawn_build_stall" else "window"
        key = (rec.source, rec.service, rec.timestamp[:16], kind_bucket)
        prev = by_key.get(key)
        if prev is None:
            by_key[key] = rec
            continue
        # Merge detector names & choose higher-priority record as primary
        detectors = sorted(set(f"{prev.detector}+{rec.detector}".split("+")))
        winner, loser = (rec, prev) if rec.anomaly_score > prev.anomaly_score else (prev, rec)
        winner.detector = "+".join(detectors)
        if SEVERITY_ORDER.get(loser.severity, 9) < SEVERITY_ORDER.get(winner.severity, 9):
            winner.severity = loser.severity
        for k, v in loser.supporting_evidence.items():
            if k not in winner.supporting_evidence:
                winner.supporting_evidence[k] = v
        by_key[key] = winner

    merged = list(by_key.values())
    merged.sort(
        key=lambda r: (
            SEVERITY_ORDER.get(r.severity, 9),
            -r.anomaly_score,
            r.timestamp,
        )
    )
    return merged


def run_milestone2_pipeline(
    structured_parquet: Path = STRUCTURED_PARQUET,
) -> dict[str, Any]:
    """Execute Milestone 2 detection across all independent sources and persist results."""
    OUTPUTS_DIR.mkdir(parents=True, exist_ok=True)
    if not structured_parquet.exists():
        from run_milestone1 import main as run_m1

        run_m1()

    structured_df, load_meta = load_deduplicated_logs(structured_parquet)
    windowed_df = compute_clean_windowed_metrics(structured_df, M2_WINDOWED_PARQUET)

    # 1. Numerical time-series anomaly detection (Rolling Z-score + Isolation Forest)
    num_records, enriched_ts = detect_numerical_anomalies(windowed_df, structured_df)

    # 2. Independent source log-template & domain detectors
    apache_records, apache_summary = detect_apache_anomalies(structured_df)
    openssh_records, openssh_summary = detect_openssh_anomalies(structured_df)
    openstack_records, openstack_eval = detect_openstack_anomalies(structured_df)

    all_records = _deduplicate_overlapping_anomalies(
        [*num_records, *apache_records, *openssh_records, *openstack_records]
    )
    anomaly_dicts = [r.to_dict() for r in all_records]

    if not enriched_ts.empty:
        enriched_ts.to_parquet(ENRICHED_TS_PARQUET, index=False, engine="pyarrow")

    if anomaly_dicts:
        anom_df = pd.DataFrame(anomaly_dicts).copy()
        anom_df["supporting_evidence_json"] = anom_df["supporting_evidence"].map(json.dumps)
        anom_df["investigation_steps_json"] = anom_df["investigation_steps"].map(json.dumps)
        anom_df["preventive_actions_json"] = anom_df["preventive_actions"].map(json.dumps)
        anom_df = anom_df.drop(
            columns=["supporting_evidence", "investigation_steps", "preventive_actions"]
        )
        anom_df.to_parquet(DETECTED_ANOMALIES_PARQUET, index=False, engine="pyarrow")

    # Summary counts
    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    source_counts: dict[str, int] = {"openstack": 0, "apache": 0, "openssh": 0}
    signal_counts: dict[str, int] = {
        "confirmed_labelled_disturbance": 0,
        "observed_anomaly": 0,
        "warning_signal": 0,
    }
    for item in anomaly_dicts:
        sev = item["severity"]
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        src = item["source"]
        source_counts[src] = source_counts.get(src, 0) + 1
        sig = item["signal_class"]
        signal_counts[sig] = signal_counts.get(sig, 0) + 1

    evaluation = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "data_integrity_note": (
            "Each dataset is analyzed independently. No cross-source causal correlations are inferred. "
            "There is no separate OS-Metrics CSV in data/; numerical time-series detection runs on "
            "real 1-minute metrics and OpenStack request/VM durations extracted from the logs."
        ),
        "openstack_ground_truth_validation": openstack_eval,
        "apache_exploratory_validation": apache_summary,
        "openssh_exploratory_validation": openssh_summary,
    }

    summary = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "dataset_loading": load_meta,
        "total_anomalies": len(anomaly_dicts),
        "severity_counts": severity_counts,
        "source_counts": source_counts,
        "signal_class_counts": signal_counts,
        "window_rows_analyzed": int(len(windowed_df)),
        "enriched_metric_rows": int(len(enriched_ts)),
        "datasets": [
            {
                "source": "openstack",
                "source_type": "infra_cloud",
                "label_status": "Ground-truth run labels (normal1 vs abnormal)",
                "rows_analyzed": load_meta["by_source"].get("openstack", {}).get("rows", 0),
                "anomalies_detected": source_counts.get("openstack", 0),
                "status": "processed",
            },
            {
                "source": "apache",
                "source_type": "web_app",
                "label_status": "Unsupervised / heuristic (no label file)",
                "rows_analyzed": load_meta["by_source"].get("apache", {}).get("rows", 0),
                "anomalies_detected": source_counts.get("apache", 0),
                "status": "processed",
            },
            {
                "source": "openssh",
                "source_type": "auth_security",
                "label_status": "Unsupervised / heuristic (no label file)",
                "rows_analyzed": load_meta["by_source"].get("openssh", {}).get("rows", 0),
                "anomalies_detected": source_counts.get("openssh", 0),
                "status": "processed",
            },
        ],
    }

    with ANOMALIES_JSON.open("w", encoding="utf-8") as fh:
        json.dump(anomaly_dicts, fh, indent=2)
    with EVALUATION_JSON.open("w", encoding="utf-8") as fh:
        json.dump(evaluation, fh, indent=2)
    with SUMMARY_JSON.open("w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)

    _persist_sqlite(DB_PATH, anomaly_dicts, summary, evaluation)

    from src.m2_agent import run_agent_pipeline

    agent_results = run_agent_pipeline(use_llm=False)

    return {
        "summary": summary,
        "evaluation": evaluation,
        "anomalies": anomaly_dicts,
        "agent_results": agent_results,
    }
