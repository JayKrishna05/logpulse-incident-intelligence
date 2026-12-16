"""Milestone 2 - Apache (web_app) log-template & event-frequency anomaly detector."""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd
from scipy.spatial.distance import jensenshannon
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler

from src.m2_schema import AnomalyRecord, assign_severity, build_deterministic_insight


def detect_apache_anomalies(
    structured_df: pd.DataFrame,
    random_state: int = 42,
) -> tuple[list[AnomalyRecord], dict[str, Any]]:
    """Detect abnormal error bursts and template-distribution shifts in Apache logs.

    Operates strictly independently on source == 'apache'.
    Since Apache_2k.log has no ground-truth anomaly labels, detections are explicitly
    tagged as unsupervised/heuristic ('observed_anomaly' or 'warning_signal').
    """
    ap_df = structured_df[structured_df["source"] == "apache"].copy()
    if ap_df.empty:
        return [], {"status": "empty", "total_logs": 0}

    ap_df["window_ts"] = ap_df["raw_timestamp"].dt.floor("1min")

    # Build per-active-window Drain3 template frequency matrix
    tmpl_pivot = (
        ap_df.pivot_table(
            index="window_ts",
            columns="template_id",
            values="message",
            aggfunc="count",
            fill_value=0,
        )
        .sort_index()
    )
    tmpl_cols = [f"tmpl_{c}" for c in tmpl_pivot.columns]
    tmpl_pivot.columns = tmpl_cols

    win_stats = (
        ap_df.groupby("window_ts")
        .agg(
            log_volume=("message", "size"),
            error_count=("is_error", "sum"),
            warn_count=("is_warn", "sum"),
            http_5xx=("is_http_5xx", "sum"),
            timeout_restart_count=("is_timeout_or_restart", "sum"),
            aligned_ts=("timestamp", "min"),
        )
        .sort_index()
    )
    win_stats["error_rate"] = win_stats["error_count"] / win_stats["log_volume"].clip(lower=1)

    feat_df = win_stats.join(tmpl_pivot, how="left").fillna(0.0)

    # Chronological baseline: first 50% of active windows (causal, no future leakage)
    n_win = len(feat_df)
    split_idx = max(int(n_win * 0.50), min(n_win, 20))

    # Baseline template probability distribution from chronological baseline windows
    base_tmpl_counts = feat_df[tmpl_cols].iloc[:split_idx].sum(axis=0).to_numpy(dtype=float)
    base_prob = (base_tmpl_counts + 1e-6) / (base_tmpl_counts.sum() + 1e-6 * len(tmpl_cols))

    js_divs: list[float] = []
    for _, row in feat_df[tmpl_cols].iterrows():
        vec = row.to_numpy(dtype=float)
        p = (vec + 1e-6) / (vec.sum() + 1e-6 * len(tmpl_cols))
        js_divs.append(float(jensenshannon(p, base_prob)))
    feat_df["template_js_div"] = np.round(js_divs, 4)

    # Robust MAD Z-score on error_count against baseline active windows
    base_err = feat_df["error_count"].iloc[:split_idx].to_numpy(dtype=float)
    med_err = float(np.median(base_err))
    mad_err = float(np.median(np.abs(base_err - med_err)))
    scale_err = max(1.4826 * mad_err, float(np.std(base_err)), 1.0)
    feat_df["err_robust_z"] = np.round((feat_df["error_count"] - med_err) / scale_err, 4)

    # Isolation Forest over window volume, error metrics, JS divergence, and template counts
    model_cols = [
        "log_volume",
        "error_count",
        "error_rate",
        "timeout_restart_count",
        "template_js_div",
        *tmpl_cols,
    ]
    X = feat_df[model_cols].to_numpy(dtype=float)
    scaler = RobustScaler()
    X_train = scaler.fit_transform(X[:split_idx])
    X_all = scaler.transform(X)

    iso = IsolationForest(
        n_estimators=150,
        contamination=0.05,
        random_state=random_state,
        n_jobs=1,
    )
    iso.fit(X_train)
    if_scores = -iso.decision_function(X_all)
    if_preds = iso.predict(X_all) == -1
    feat_df["if_score"] = np.round(if_scores, 4)
    feat_df["if_flag"] = if_preds

    # Flag genuine error/pattern anomalies (avoid flagging normal 1-2 sporadic notice/error windows)
    is_anom = (
        (feat_df["error_count"] >= 5)
        & ((feat_df["err_robust_z"] >= 2.5) | feat_df["if_flag"])
    ) | (
        (feat_df["if_flag"])
        & (feat_df["template_js_div"] >= 0.45)
        & (feat_df["error_count"] >= 3)
    )
    feat_df["is_anomaly"] = is_anom

    records: list[AnomalyRecord] = []
    for win_ts, row in feat_df[feat_df["is_anomaly"]].iterrows():
        win_logs = ap_df[ap_df["window_ts"] == win_ts]
        err_logs = win_logs[win_logs["is_error"] == 1]

        top_templates = [
            {"template_id": str(tid), "template": str(tmpl), "count": int(cnt)}
            for (tid, tmpl), cnt in win_logs.groupby(["template_id", "template"])
            .size()
            .sort_values(ascending=False)
            .head(3)
            .items()
        ]
        dom_tmpl = top_templates[0]["template"] if top_templates else "apache_error_burst"
        top_ips = [
            (str(ip), int(cnt))
            for ip, cnt in win_logs[win_logs["req_id"] != ""]["req_id"]
            .value_counts()
            .head(3)
            .items()
        ]
        sample_msgs = (
            err_logs["message"].head(4).tolist()
            if not err_logs.empty
            else win_logs["message"].head(4).tolist()
        )

        err_cnt = int(row["error_count"])
        err_z = float(row["err_robust_z"])
        if_val = float(row["if_score"])
        js_val = float(row["template_js_div"])
        consensus = int(err_z >= 2.5) + int(bool(row["if_flag"]))
        has_dir_scan = any("Directory index forbidden" in m for m in sample_msgs)
        has_worker_err = any("workerEnv in error state" in m for m in sample_msgs)

        atype = (
            "apache_worker_error_burst"
            if has_worker_err and err_cnt >= 6
            else ("apache_directory_forbidden_scan" if has_dir_scan else "apache_template_shift_burst")
        )
        severity = assign_severity(
            deviation_ratio=err_cnt / max(med_err, 1.0),
            z_score=err_z,
            consensus_count=consensus,
            has_critical_event=(err_cnt >= 10),
            is_error_or_security=True,
        )
        ts_end = pd.Timestamp(win_ts) + pd.Timedelta(minutes=1)
        aid = f"log_apache_{pd.Timestamp(win_ts).strftime('%Y%m%d%H%M')}"
        score = round(max(err_z, 0.0) + max(if_val, 0.0) * 10.0 + js_val * 2.0, 3)

        rec_dict: dict[str, Any] = {
            "anomaly_id": aid,
            "source": "apache",
            "source_type": "web_app",
            "run_type": "normal",
            "service": "apache-httpd",
            "timestamp": pd.Timestamp(win_ts).isoformat(),
            "aligned_timestamp": pd.Timestamp(row["aligned_ts"]).isoformat(),
            "window_end": ts_end.isoformat(),
            "anomaly_type": atype,
            "affected_metric_or_template": dom_tmpl,
            "observed_value": float(err_cnt),
            "baseline_value": round(med_err, 4),
            "anomaly_score": score,
            "score_type": "unsupervised_mad_if_js_score",
            "severity": severity,
            "signal_class": "observed_anomaly" if consensus >= 2 or err_cnt >= 7 else "warning_signal",
            "detector": "Drain3TemplateFreq+MAD+IsolationForest",
            "supporting_evidence": {
                "z_score": err_z,
                "if_score": if_val,
                "template_js_div": js_val,
                "log_volume": int(row["log_volume"]),
                "error_count": err_cnt,
                "error_rate": round(float(row["error_rate"]), 4),
                "top_templates": top_templates,
                "top_ips": top_ips,
                "sample_messages": sample_msgs,
                "validation_note": "Heuristic unsupervised detection (Apache_2k.log has no ground-truth anomaly labels).",
            },
        }
        insight = build_deterministic_insight(rec_dict)
        records.append(
            AnomalyRecord(
                **rec_dict,
                explanation=insight["summary"],
                investigation_steps=insight["investigation_steps"],
                preventive_actions=insight["preventive_actions"],
            )
        )

    summary = {
        "source": "apache",
        "validation_mode": "exploratory_unsupervised (no ground-truth labels)",
        "total_logs": int(len(ap_df)),
        "active_windows": int(n_win),
        "baseline_windows": int(split_idx),
        "flagged_windows": int(len(records)),
        "baseline_median_errors_per_active_min": round(med_err, 2),
        "total_errors": int(ap_df["is_error"].sum()),
        "unique_templates": int(ap_df["template_id"].nunique()),
    }
    return records, summary
