"""Milestone 2 - Numerical time-series anomaly detection (Causal Rolling Z-score + Isolation Forest)."""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler

from src.m2_schema import AnomalyRecord, assign_severity, build_deterministic_insight

# Primary metrics monitored per source/service (all strictly from real dataset columns)
SERVICE_METRIC_CONFIG: dict[tuple[str, str], dict[str, Any]] = {
    ("openstack", "nova-api"): {
        "primary_metric": "p95_latency_ms",
        "feature_cols": [
            "avg_latency_ms",
            "p95_latency_ms",
            "slow_request_count",
            "log_volume",
            "error_count",
            "http_5xx",
        ],
        "active_only": False,
        "z_floor": 12.0,
    },
    ("openstack", "nova-compute"): {
        "primary_metric": "log_volume",
        "feature_cols": [
            "log_volume",
            "error_count",
            "warn_count",
            "timeout_restart_count",
        ],
        "active_only": False,
        "z_floor": 2.0,
    },
    ("apache", "apache-httpd"): {
        "primary_metric": "error_count",
        "feature_cols": [
            "log_volume",
            "error_count",
            "http_5xx",
            "timeout_restart_count",
            "error_rate",
        ],
        "active_only": True,
        "z_floor": 1.0,
    },
    ("openssh", "openssh-sshd"): {
        "primary_metric": "auth_failure_count",
        "feature_cols": [
            "log_volume",
            "error_count",
            "warn_count",
            "auth_failure_count",
            "timeout_restart_count",
            "error_rate",
        ],
        "active_only": True,
        "z_floor": 2.0,
    },
}


def _compute_causal_features(
    grp: pd.DataFrame,
    metric: str,
    window: int = 15,
    z_floor: float = 1.0,
) -> pd.DataFrame:
    """Compute strictly causal rolling mean, std, diff, rate of change, and rolling Z-score."""
    out = grp.sort_values("timestamp").copy()
    s = out[metric].astype(float)

    # Shift by 1 so observation t is compared ONLY against past windows [t-window .. t-1]
    shifted = s.shift(1)
    roll_mean = shifted.rolling(window=window, min_periods=5).mean()
    roll_std = shifted.rolling(window=window, min_periods=5).std(ddof=0)

    # Backfill earliest warm-up rows with expanding causal mean/std where available (min 3 prior)
    exp_mean = shifted.expanding(min_periods=3).mean()
    exp_std = shifted.expanding(min_periods=3).std(ddof=0)
    roll_mean = roll_mean.fillna(exp_mean).fillna(s.iloc[0] if len(s) else 0.0)
    roll_std = roll_std.fillna(exp_std).fillna(0.0)

    denom = np.maximum(roll_std.to_numpy(dtype=float), float(z_floor))
    z_scores = (s.to_numpy(dtype=float) - roll_mean.to_numpy(dtype=float)) / denom

    out["rolling_mean"] = roll_mean
    out["rolling_std"] = roll_std
    out["rolling_upper"] = roll_mean + 3.0 * np.maximum(roll_std, z_floor)
    out["diff_1"] = s.diff().fillna(0.0)
    out["pct_change"] = (s.diff() / np.maximum(shifted.abs(), 1.0)).fillna(0.0)
    out["rolling_zscore"] = np.round(z_scores, 4)
    return out


def detect_numerical_anomalies(
    windowed_df: pd.DataFrame,
    structured_df: pd.DataFrame,
    z_threshold: float = 3.0,
    contamination: float = 0.04,
    random_state: int = 42,
) -> tuple[list[AnomalyRecord], pd.DataFrame]:
    """Run causal rolling Z-score + Isolation Forest per independent source/service series.

    Returns:
        (anomalies, enriched_timeseries_df)
    """
    all_records: list[AnomalyRecord] = []
    enriched_chunks: list[pd.DataFrame] = []

    for (source, service), cfg in SERVICE_METRIC_CONFIG.items():
        sub = windowed_df[
            (windowed_df["source"] == source) & (windowed_df["service"] == service)
        ].copy()
        if sub.empty:
            continue

        primary = cfg["primary_metric"]
        feature_cols = [c for c in cfg["feature_cols"] if c in sub.columns]

        # Compute causal rolling stats strictly within each run_type so runs never bridge
        run_frames: list[pd.DataFrame] = []
        for _, run_grp in sub.groupby("run_type", sort=True):
            if cfg.get("active_only"):
                active = run_grp[run_grp["log_volume"] > 0].copy()
                if len(active) < 8:
                    active = run_grp.copy()
                feat_grp = _compute_causal_features(
                    active, primary, window=15, z_floor=cfg["z_floor"]
                )
            else:
                feat_grp = _compute_causal_features(
                    run_grp, primary, window=15, z_floor=cfg["z_floor"]
                )
            run_frames.append(feat_grp)

        df_feat = pd.concat(run_frames, ignore_index=True).sort_values(
            ["run_type", "timestamp"]
        ).reset_index(drop=True)

        # Build feature matrix for Isolation Forest (current values + causal diffs + rolling mean)
        model_cols = list(dict.fromkeys([*feature_cols, "diff_1", "rolling_mean"]))
        X = df_feat[model_cols].fillna(0.0).to_numpy(dtype=float)

        # Chronological baseline split for Isolation Forest training (no future leakage)
        if source == "openstack" and (df_feat["run_type"] == "normal").any():
            norm_idx = df_feat.index[df_feat["run_type"] == "normal"].to_numpy()
            split_cut = max(int(len(norm_idx) * 0.60), min(len(norm_idx), 20))
            train_idx = norm_idx[:split_cut]
        else:
            split_cut = max(int(len(df_feat) * 0.50), min(len(df_feat), 15))
            train_idx = np.arange(split_cut)

        scaler = RobustScaler()
        X_train = scaler.fit_transform(X[train_idx])
        X_all = scaler.transform(X)

        iso = IsolationForest(
            n_estimators=150,
            contamination=contamination,
            random_state=random_state,
            n_jobs=1,
        )
        iso.fit(X_train)

        # Invert decision_function so higher score = more anomalous (0+ = outlier)
        raw_df_score = -iso.decision_function(X_all)
        preds = iso.predict(X_all)  # -1 = anomaly, 1 = normal

        df_feat["if_score"] = np.round(raw_df_score, 4)
        df_feat["if_flag"] = preds == -1
        df_feat["z_flag"] = df_feat["rolling_zscore"].abs() >= z_threshold

        # Flag window if strong Z-score, or both IF & mild elevation, or strong IF outlier
        if_cutoff = float(np.quantile(raw_df_score[train_idx], 0.98)) if len(train_idx) >= 10 else 0.05
        df_feat["is_anomaly"] = (
            df_feat["z_flag"]
            | (df_feat["if_flag"] & (df_feat["rolling_zscore"].abs() >= 1.8))
            | (df_feat["if_score"] > max(if_cutoff + 0.04, 0.08))
        )

        # Suppress zero-value false positives on error/auth metrics
        if primary in ("error_count", "auth_failure_count", "p95_latency_ms"):
            df_feat["is_anomaly"] = df_feat["is_anomaly"] & (df_feat[primary] > 0)

        # Consecutive persistence count
        anom_flags = df_feat["is_anomaly"].to_numpy()
        streak = np.zeros(len(df_feat), dtype=int)
        for i, flag in enumerate(anom_flags):
            if flag:
                streak[i] = (streak[i - 1] + 1) if i > 0 else 1
        df_feat["streak_len"] = streak
        enriched_chunks.append(df_feat)

        # Build AnomalyRecords for flagged windows
        flagged_rows = df_feat[df_feat["is_anomaly"]]
        for _, row in flagged_rows.iterrows():
            ts = pd.Timestamp(row["timestamp"])
            ts_end = ts + pd.Timedelta(minutes=1)
            obs_val = float(row[primary])
            base_val = float(row["rolling_mean"])
            z_val = float(row["rolling_zscore"])
            if_val = float(row["if_score"])
            consensus = int(bool(row["z_flag"])) + int(bool(row["if_flag"]))
            dev_ratio = obs_val / max(abs(base_val), 1.0)

            has_crit = bool(
                (row.get("error_count", 0) >= 10)
                or (row.get("auth_failure_count", 0) >= 40)
                or (row.get("http_5xx", 0) >= 5)
                or (primary == "p95_latency_ms" and obs_val >= 480.0)
            )
            severity = assign_severity(
                deviation_ratio=dev_ratio,
                z_score=z_val,
                consensus_count=consensus,
                has_critical_event=has_crit,
                duration_windows=int(row["streak_len"]),
                is_error_or_security=primary in ("error_count", "auth_failure_count"),
            )

            # Extract supporting raw log snippets from the exact 1-minute window
            win_logs = structured_df[
                (structured_df["source"] == source)
                & (structured_df["service"] == service)
                & (structured_df["run_type"] == row["run_type"])
                & (structured_df["raw_timestamp"] >= ts)
                & (structured_df["raw_timestamp"] < ts_end)
            ]
            priority_logs = win_logs.sort_values(
                ["is_error", "is_auth_failure", "is_slow_request", "latency_ms"],
                ascending=False,
            )
            sample_msgs = priority_logs["message"].head(4).tolist()
            top_templates = [
                {
                    "template_id": str(tid),
                    "template": str(tmpl),
                    "count": int(cnt),
                }
                for (tid, tmpl), cnt in win_logs.groupby(["template_id", "template"])
                .size()
                .sort_values(ascending=False)
                .head(3)
                .items()
            ]

            signal_class = (
                "confirmed_labelled_disturbance"
                if row["run_type"] == "abnormal"
                else ("observed_anomaly" if consensus >= 2 or abs(z_val) >= 3.5 else "warning_signal")
            )
            anomaly_type = f"numerical_{primary}_spike"
            aid = f"num_{source}_{service}_{row['run_type']}_{ts.strftime('%Y%m%d%H%M')}"
            composite_score = round(max(abs(z_val), 0.0) + max(if_val, 0.0) * 10.0, 3)

            rec_dict: dict[str, Any] = {
                "anomaly_id": aid,
                "source": source,
                "source_type": str(row["source_type"]),
                "run_type": str(row["run_type"]),
                "service": service,
                "timestamp": ts.isoformat(),
                "aligned_timestamp": pd.Timestamp(row["aligned_timestamp"]).isoformat(),
                "window_end": ts_end.isoformat(),
                "anomaly_type": anomaly_type,
                "affected_metric_or_template": primary,
                "observed_value": round(obs_val, 4),
                "baseline_value": round(base_val, 4),
                "anomaly_score": composite_score,
                "score_type": "composite_z_and_if_score",
                "severity": severity,
                "signal_class": signal_class,
                "detector": "RollingZScore+IsolationForest",
                "supporting_evidence": {
                    "z_score": round(z_val, 3),
                    "if_score": round(if_val, 4),
                    "rolling_std": round(float(row["rolling_std"]), 4),
                    "log_volume": int(row["log_volume"]),
                    "error_count": int(row["error_count"]),
                    "warn_count": int(row["warn_count"]),
                    "slow_request_count": int(row["slow_request_count"]),
                    "avg_latency_ms": round(float(row["avg_latency_ms"]), 2),
                    "p95_latency_ms": round(float(row["p95_latency_ms"]), 2),
                    "streak_windows": int(row["streak_len"]),
                    "top_templates": top_templates,
                    "sample_messages": sample_msgs,
                },
            }
            insight = build_deterministic_insight(rec_dict)
            all_records.append(
                AnomalyRecord(
                    **rec_dict,
                    explanation=insight["summary"],
                    investigation_steps=insight["investigation_steps"],
                    preventive_actions=insight["preventive_actions"],
                )
            )

    enriched_df = (
        pd.concat(enriched_chunks, ignore_index=True)
        if enriched_chunks
        else pd.DataFrame()
    )
    return all_records, enriched_df
