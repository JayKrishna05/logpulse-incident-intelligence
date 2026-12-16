"""Milestone 2 - OpenSSH (auth_security) brute-force & template-frequency anomaly detector."""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd
from scipy.spatial.distance import jensenshannon
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler

from src.m2_schema import AnomalyRecord, assign_severity, build_deterministic_insight


def detect_openssh_anomalies(
    structured_df: pd.DataFrame,
    random_state: int = 42,
) -> tuple[list[AnomalyRecord], dict[str, Any]]:
    """Detect SSH authentication bursts and break-in pattern shifts in OpenSSH_2k.log.

    Analyzed strictly independently under source == 'openssh'.
    """
    ssh_df = structured_df[structured_df["source"] == "openssh"].copy()
    if ssh_df.empty:
        return [], {"status": "empty", "total_logs": 0}

    ssh_df["window_ts"] = ssh_df["raw_timestamp"].dt.floor("1min")
    ssh_df["is_critical"] = (ssh_df["level"] == "CRITICAL").astype(int)

    tmpl_pivot = (
        ssh_df.pivot_table(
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
        ssh_df.groupby("window_ts")
        .agg(
            log_volume=("message", "size"),
            error_count=("is_error", "sum"),
            warn_count=("is_warn", "sum"),
            critical_count=("is_critical", "sum"),
            auth_failure_count=("is_auth_failure", "sum"),
            timeout_restart_count=("is_timeout_or_restart", "sum"),
            aligned_ts=("timestamp", "min"),
        )
        .sort_index()
    )
    win_stats["error_rate"] = win_stats["error_count"] / win_stats["log_volume"].clip(lower=1)
    feat_df = win_stats.join(tmpl_pivot, how="left").fillna(0.0)

    # Chronological baseline: first 45% of active windows (causal)
    n_win = len(feat_df)
    split_idx = max(int(n_win * 0.45), min(n_win, 15))

    base_tmpl_counts = feat_df[tmpl_cols].iloc[:split_idx].sum(axis=0).to_numpy(dtype=float)
    base_prob = (base_tmpl_counts + 1e-6) / (base_tmpl_counts.sum() + 1e-6 * len(tmpl_cols))
    js_divs = []
    for _, row in feat_df[tmpl_cols].iterrows():
        vec = row.to_numpy(dtype=float)
        p = (vec + 1e-6) / (vec.sum() + 1e-6 * len(tmpl_cols))
        js_divs.append(float(jensenshannon(p, base_prob)))
    feat_df["template_js_div"] = np.round(js_divs, 4)

    base_auth = feat_df["auth_failure_count"].iloc[:split_idx].to_numpy(dtype=float)
    med_auth = float(np.median(base_auth))
    mad_auth = float(np.median(np.abs(base_auth - med_auth)))
    scale_auth = max(1.4826 * mad_auth, float(np.std(base_auth)), 3.0)
    feat_df["auth_robust_z"] = np.round((feat_df["auth_failure_count"] - med_auth) / scale_auth, 4)

    model_cols = [
        "log_volume",
        "error_count",
        "critical_count",
        "auth_failure_count",
        "timeout_restart_count",
        "template_js_div",
    ]
    X = feat_df[model_cols].to_numpy(dtype=float)
    scaler = RobustScaler()
    X_train = scaler.fit_transform(X[:split_idx])
    X_all = scaler.transform(X)

    iso = IsolationForest(
        n_estimators=150,
        contamination=0.10,
        random_state=random_state,
        n_jobs=1,
    )
    iso.fit(X_train)
    feat_df["if_score"] = np.round(-iso.decision_function(X_all), 4)
    feat_df["if_flag"] = iso.predict(X_all) == -1

    feat_df["is_anomaly"] = (
        (feat_df["auth_failure_count"] >= 25)
        & ((feat_df["auth_robust_z"] >= 2.2) | feat_df["if_flag"])
    ) | ((feat_df["critical_count"] >= 5) & (feat_df["auth_failure_count"] >= 10))

    records: list[AnomalyRecord] = []
    for win_ts, row in feat_df[feat_df["is_anomaly"]].iterrows():
        win_logs = ssh_df[ssh_df["window_ts"] == win_ts]
        top_templates = [
            {"template_id": str(tid), "template": str(tmpl), "count": int(cnt)}
            for (tid, tmpl), cnt in win_logs.groupby(["template_id", "template"])
            .size()
            .sort_values(ascending=False)
            .head(3)
            .items()
        ]
        top_ips = [
            (str(ip), int(cnt))
            for ip, cnt in win_logs[win_logs["req_id"] != ""]["req_id"]
            .value_counts()
            .head(4)
            .items()
        ]
        prio = win_logs.sort_values(["is_critical", "is_auth_failure"], ascending=False)
        sample_msgs = prio["message"].head(4).tolist()

        auth_cnt = int(row["auth_failure_count"])
        crit_cnt = int(row["critical_count"])
        auth_z = float(row["auth_robust_z"])
        if_val = float(row["if_score"])
        consensus = int(auth_z >= 2.2) + int(bool(row["if_flag"]))

        atype = "ssh_break_in_and_brute_force" if crit_cnt > 0 else "ssh_auth_failure_burst"
        severity = assign_severity(
            deviation_ratio=auth_cnt / max(med_auth, 1.0),
            z_score=auth_z,
            consensus_count=consensus,
            has_critical_event=(crit_cnt >= 3 or auth_cnt >= 60),
            is_error_or_security=True,
        )
        ts_end = pd.Timestamp(win_ts) + pd.Timedelta(minutes=1)
        aid = f"log_openssh_{pd.Timestamp(win_ts).strftime('%Y%m%d%H%M')}"
        score = round(max(auth_z, 0.0) + max(if_val, 0.0) * 10.0 + crit_cnt * 0.5, 3)

        rec_dict: dict[str, Any] = {
            "anomaly_id": aid,
            "source": "openssh",
            "source_type": "auth_security",
            "run_type": "normal",
            "service": "openssh-sshd",
            "timestamp": pd.Timestamp(win_ts).isoformat(),
            "aligned_timestamp": pd.Timestamp(row["aligned_ts"]).isoformat(),
            "window_end": ts_end.isoformat(),
            "anomaly_type": atype,
            "affected_metric_or_template": (
                top_templates[0]["template"] if top_templates else "auth_failure_count"
            ),
            "observed_value": float(auth_cnt),
            "baseline_value": round(med_auth, 4),
            "anomaly_score": score,
            "score_type": "unsupervised_mad_if_score",
            "severity": severity,
            "signal_class": "observed_anomaly" if auth_cnt >= 40 or crit_cnt > 0 else "warning_signal",
            "detector": "Drain3TemplateFreq+MAD+IsolationForest",
            "supporting_evidence": {
                "z_score": auth_z,
                "if_score": if_val,
                "template_js_div": float(row["template_js_div"]),
                "log_volume": int(row["log_volume"]),
                "error_count": int(row["error_count"]),
                "critical_count": crit_cnt,
                "auth_failure_count": auth_cnt,
                "top_templates": top_templates,
                "top_ips": top_ips,
                "sample_messages": sample_msgs,
                "validation_note": "Unsupervised security detection (OpenSSH_2k.log has no external anomaly label file).",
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
        "source": "openssh",
        "validation_mode": "exploratory_unsupervised (no external label file)",
        "total_logs": int(len(ssh_df)),
        "active_windows": int(n_win),
        "baseline_windows": int(split_idx),
        "flagged_windows": int(len(records)),
        "baseline_median_auth_failures_per_active_min": round(med_auth, 2),
        "total_auth_failures": int(ssh_df["is_auth_failure"].sum()),
        "total_critical_breakin_alerts": int(ssh_df["is_critical"].sum()),
        "unique_templates": int(ssh_df["template_id"].nunique()),
    }
    return records, summary
