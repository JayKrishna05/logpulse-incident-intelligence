"""Day 2 - Heuristic Failure Predictor with transparent factor scoring and OpenStack validation."""

from __future__ import annotations

from typing import Any, Literal

import numpy as np
import pandas as pd

TrajectoryType = Literal["ESCALATING", "PERSISTENT", "STABILIZING", "ISOLATED"]
RiskCategory = Literal["Critical", "High", "Moderate", "Low"]


def _risk_category(score: int) -> RiskCategory:
    if score >= 75:
        return "Critical"
    if score >= 55:
        return "High"
    if score >= 30:
        return "Moderate"
    return "Low"


def _classify_trajectory(
    *,
    anomaly_count: int,
    duration_min: float,
    err_rate_slope: float,
    err_count_slope: float,
    lat_slope: float,
    auth_slope: float,
    recent_vs_prior_ratio: float,
    has_recovery_drop: bool,
) -> TrajectoryType:
    """Classify chain trajectory into ESCALATING, PERSISTENT, STABILIZING, or ISOLATED."""
    if anomaly_count <= 1 and duration_min <= 1.5 and err_count_slope <= 0.1 and auth_slope <= 0.5 and lat_slope <= 10.0:
        return "ISOLATED"

    upward_trend = (
        err_rate_slope > 0.015
        or err_count_slope > 0.4
        or lat_slope > 12.0
        or auth_slope > 1.5
        or recent_vs_prior_ratio >= 1.25
    )
    if upward_trend and not has_recovery_drop:
        return "ESCALATING"

    downward_trend = (
        has_recovery_drop
        or err_rate_slope < -0.015
        or err_count_slope < -0.4
        or lat_slope < -12.0
        or auth_slope < -1.5
        or recent_vs_prior_ratio <= 0.8
    )
    if downward_trend:
        return "STABILIZING"

    if anomaly_count >= 2 or duration_min >= 2.0:
        return "PERSISTENT"

    return "ISOLATED"


def score_incident_chain(
    chain: dict[str, Any],
    vol_stats: pd.DataFrame,
) -> dict[str, Any]:
    """Compute heuristic 0-100 Risk Score, trajectory, trend measurements, and factor breakdown."""
    root = chain["root_cause_anomaly"]
    src_type = str(root["source_type"])
    run_type = str(root.get("run_type", "normal"))
    svc = str(root["service"])
    start_ts = pd.Timestamp(chain["start_timestamp"])
    end_ts = pd.Timestamp(chain["end_timestamp"])
    duration_min = max((end_ts - start_ts).total_seconds() / 60.0, 1.0)

    ts_slice = (
        vol_stats[
            (vol_stats["source_type"] == src_type)
            & (vol_stats["run_type"] == run_type)
            & (vol_stats["service"] == svc)
            & (vol_stats["timestamp"] <= end_ts.floor("1min"))
        ]
        .sort_values("timestamp")
        .tail(8)
    )

    if len(ts_slice) >= 2:
        x = np.arange(len(ts_slice), dtype=float)
        err_count_slope = float(np.polyfit(x, ts_slice["error_count"].to_numpy(dtype=float), 1)[0])
        err_rate_slope = float(np.polyfit(x, ts_slice["error_rate"].to_numpy(dtype=float), 1)[0])
        lat_slope = float(np.polyfit(x, ts_slice["p95_latency_ms"].to_numpy(dtype=float), 1)[0])
        auth_slope = float(np.polyfit(x, ts_slice["auth_failure_count"].to_numpy(dtype=float), 1)[0])
        rolling_err_mean = float(ts_slice["error_count"].mean())
        rolling_err_rate = float(ts_slice["error_rate"].mean())
        rolling_p95_lat = float(ts_slice["p95_latency_ms"].mean())
        rolling_auth_mean = float(ts_slice["auth_failure_count"].mean())

        half = max(len(ts_slice) // 2, 1)
        prior = ts_slice.iloc[:half]
        recent = ts_slice.iloc[half:]
        prior_sig = float((prior["error_count"] + prior["auth_failure_count"]).mean())
        recent_sig = float((recent["error_count"] + recent["auth_failure_count"]).mean())
        if prior_sig == 0.0 and recent_sig == 0.0:
            prior_sig = max(float(prior["p95_latency_ms"].mean()), 1.0)
            recent_sig = float(recent["p95_latency_ms"].mean())
        recent_vs_prior = recent_sig / max(prior_sig, 1.0)
        has_recovery_drop = (
            len(ts_slice) >= 4
            and (
                (ts_slice["error_count"].iloc[-1] < ts_slice["error_count"].iloc[-2] * 0.6)
                or (ts_slice["auth_failure_count"].iloc[-1] < ts_slice["auth_failure_count"].iloc[-2] * 0.6)
            )
            and err_count_slope <= 0.0
        )
    else:
        err_count_slope = err_rate_slope = lat_slope = auth_slope = 0.0
        rolling_err_mean = rolling_err_rate = rolling_p95_lat = rolling_auth_mean = 0.0
        recent_vs_prior = 1.0
        has_recovery_drop = False

    anoms = chain["anomalies"]
    anomaly_count = len(anoms)
    repeat_freq = anomaly_count / max(duration_min, 1.0)

    # Factor 1: Peak Severity & Detector Agreement (0..35 pts)
    sev_weights = {"Critical": 28, "High": 20, "Medium": 12, "Low": 6}
    peak_sev_pts = max(sev_weights.get(a.get("severity", "Low"), 6) for a in anoms)
    detector_str = str(root.get("detector", ""))
    detector_count = len([d for d in detector_str.split("+") if d])
    agreement_pts = min(max(detector_count - 1, 0) * 4 + (3 if chain.get("evidence_strength") == "Strong" else 0), 7)
    factor_sev_pts = min(peak_sev_pts + agreement_pts, 35)

    # Factor 2: Persistence & Repeated Frequency (0..25 pts)
    persistence_pts = min(int(round(min(anomaly_count, 8) * 2.5 + min(duration_min, 10.0) * 0.5)), 25)

    # Factor 3: Error-Rate & Auth-Failure Trend / Level (0..25 pts)
    trend_pressure = (
        max(err_count_slope, 0.0) * 2.5
        + max(err_rate_slope, 0.0) * 60.0
        + max(auth_slope, 0.0) * 1.2
        + min(rolling_err_mean * 0.4, 8.0)
        + min(rolling_err_rate * 15.0, 8.0)
    )
    factor_err_trend_pts = min(int(round(trend_pressure)), 25)

    # Factor 4: Latency / VM Stall Pressure (0..15 pts)
    is_vm_stall = any("vm_spawn_build_stall" in str(a.get("anomaly_type")) for a in anoms)
    lat_pressure = max(lat_slope / 15.0, 0.0) + (6.0 if rolling_p95_lat >= 400.0 else 0.0) + (12.0 if is_vm_stall else 0.0)
    factor_lat_pts = min(int(round(lat_pressure)), 15)

    trajectory = _classify_trajectory(
        anomaly_count=anomaly_count,
        duration_min=duration_min,
        err_rate_slope=err_rate_slope,
        err_count_slope=err_count_slope,
        lat_slope=lat_slope,
        auth_slope=auth_slope,
        recent_vs_prior_ratio=recent_vs_prior,
        has_recovery_drop=has_recovery_drop,
    )

    # Slight damping for stabilizing or simulated cross-source groupings so risk stays honest
    raw_sum = factor_sev_pts + persistence_pts + factor_err_trend_pts + factor_lat_pts
    if trajectory == "STABILIZING":
        raw_sum = max(int(round(raw_sum * 0.88)), 5)
    if chain.get("correlation_scope") == "aligned_timeline_simulation_only":
        raw_sum = min(raw_sum, 60)

    risk_score = int(max(0, min(raw_sum, 100)))
    risk_category = _risk_category(risk_score)

    if trajectory == "ESCALATING" and risk_score >= 70:
        lead_cat = "Immediate (0-5 min)"
    elif trajectory == "ESCALATING":
        lead_cat = "Near-Term (10-20 min)"
    elif trajectory == "PERSISTENT" and risk_score >= 55:
        lead_cat = "Sustained Watch (15-30 min)"
    else:
        lead_cat = "Not Projected (Stabilizing / Isolated)"

    contributing_factors = [
        {
            "factor": "Severity & Detector Agreement",
            "points": factor_sev_pts,
            "max_points": 35,
            "raw_value": f"{root.get('severity')} ({detector_count} detector signals, strength={chain.get('evidence_strength')})",
            "rationale": "Reflects peak verified severity and agreement across independent statistical/ML detectors.",
        },
        {
            "factor": "Persistence & Repeat Frequency",
            "points": persistence_pts,
            "max_points": 25,
            "raw_value": f"{anomaly_count} anomalies over {duration_min:.1f} min ({repeat_freq:.2f}/min)",
            "rationale": "Measures sustained episode duration and repeated anomalous windows.",
        },
        {
            "factor": "Error-Rate & Auth-Failure Trend",
            "points": factor_err_trend_pts,
            "max_points": 25,
            "raw_value": f"err_rate_slope={err_rate_slope:+.3f}/min, err_slope={err_count_slope:+.2f}/min, auth_slope={auth_slope:+.2f}/min",
            "rationale": "Captures upward acceleration in error rates, error counts, and authentication failures.",
        },
        {
            "factor": "Latency & Provisioning Stall Pressure",
            "points": factor_lat_pts,
            "max_points": 15,
            "raw_value": f"lat_slope={lat_slope:+.1f}ms/min, rolling_p95={rolling_p95_lat:.1f}ms, vm_stall={is_vm_stall}",
            "rationale": "Accounts for P95 API latency drift or OpenStack VM build stalls.",
        },
    ]

    explanation = (
        f"Heuristic risk index {risk_score}/100 ({risk_category}, trajectory={trajectory}) driven by "
        f"{anomaly_count} verified {root.get('service')} anomaly event(s) over {duration_min:.1f} min. "
        f"Note: This score is a transparent heuristic trend/severity index, not a calibrated probability of outage."
    )

    trend_measurements = {
        "err_slope": round(err_count_slope, 3),
        "error_rate_slope": round(err_rate_slope, 4),
        "latency_slope_ms_per_min": round(lat_slope, 3),
        "auth_failure_slope": round(auth_slope, 3),
        "rolling_err_mean": round(rolling_err_mean, 3),
        "rolling_error_rate_mean": round(rolling_err_rate, 4),
        "rolling_p95_latency_ms": round(rolling_p95_lat, 2),
        "rolling_auth_failure_mean": round(rolling_auth_mean, 3),
        "recent_vs_prior_ratio": round(recent_vs_prior, 3),
        "duration_min": round(duration_min, 2),
        "repeat_frequency_per_min": round(repeat_freq, 3),
    }

    return {
        **chain,
        "risk_score": risk_score,
        "risk_category": risk_category,
        "trajectory": trajectory,
        "risk_score_note": "Heuristic severity/trend momentum index (0-100), not a calibrated outage probability.",
        "trend_slopes": trend_measurements,  # backwards-compatible alias
        "trend_measurements": trend_measurements,
        "contributing_factors": contributing_factors,
        "explanation": explanation,
        "failure_trajectory_summary": f"{trajectory}: {explanation}",
        "projected_lead_time_category": lead_cat,
        "projected_lead_time": lead_cat,
    }


def validate_openstack_risk_scoring(
    predicted_incidents: list[dict[str, Any]],
    structured_df: pd.DataFrame,
    train_frac: float = 0.60,
    risk_threshold: int = 45,
) -> dict[str, Any]:
    """Chronologically validate Day 2 risk scores on OpenStack holdout normal vs abnormal disturbance chains."""
    os_norm = structured_df[
        (structured_df["source_type"] == "infra_cloud") & (structured_df["run_type"] == "normal")
    ].sort_values("raw_timestamp")
    if os_norm.empty:
        return {"status": "unavailable"}

    split_idx = int(len(os_norm) * train_frac)
    holdout_cutoff = pd.Timestamp(os_norm.iloc[split_idx]["raw_timestamp"])

    os_dom_chains = [
        c
        for c in predicted_incidents
        if c["correlation_scope"] == "same_domain_causal_candidate"
        and c["root_cause_source"] == "openstack"
    ]

    eval_rows: list[tuple[int, int, str]] = []
    holdout_scores: list[int] = []
    abnormal_disturbance_scores: list[int] = []

    for c in os_dom_chains:
        root = c["root_cause_anomaly"]
        run_type = root.get("run_type", "normal")
        ts = pd.Timestamp(c["start_timestamp"])
        has_stall = any("vm_spawn_build_stall" in str(a.get("anomaly_type")) for a in c["anomalies"])

        if run_type == "normal":
            # Strictly evaluate only on unseen chronological holdout normal window (after 60% split)
            if ts >= holdout_cutoff:
                holdout_scores.append(int(c["risk_score"]))
                eval_rows.append((0, int(c["risk_score"] >= risk_threshold), c["chain_id"]))
        elif run_type == "abnormal" and has_stall:
            abnormal_disturbance_scores.append(int(c["risk_score"]))
            eval_rows.append((1, int(c["risk_score"] >= risk_threshold), c["chain_id"]))

    if not eval_rows:
        return {"status": "insufficient_eval_chains"}

    y_true = np.array([r[0] for r in eval_rows])
    y_pred = np.array([r[1] for r in eval_rows])
    tp = int(np.sum((y_true == 1) & (y_pred == 1)))
    fp = int(np.sum((y_true == 0) & (y_pred == 1)))
    tn = int(np.sum((y_true == 0) & (y_pred == 0)))
    fn = int(np.sum((y_true == 1) & (y_pred == 0)))
    precision = tp / max(tp + fp, 1)
    recall = tp / max(tp + fn, 1)
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / max(fp + tn, 1)

    return {
        "validation_mode": "chronological_holdout_normal_vs_abnormal_disturbance_chains",
        "holdout_start_timestamp": holdout_cutoff.isoformat(),
        "risk_threshold_evaluated": risk_threshold,
        "abnormal_disturbance_chains": len(abnormal_disturbance_scores),
        "holdout_normal_chains": len(holdout_scores),
        "mean_abnormal_risk_score": round(float(np.mean(abnormal_disturbance_scores)), 2)
        if abnormal_disturbance_scores
        else None,
        "mean_holdout_normal_risk_score": round(float(np.mean(holdout_scores)), 2)
        if holdout_scores
        else None,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "note": "Holdout normal chain in openstack_normal1.log includes the real localized InvalidDiskInfo traceback & HTTP 503 incident.",
    }
