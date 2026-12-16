"""Milestone 2 Pipeline Runner & Verification Report."""

from __future__ import annotations

import json

from src.m2_agent import DAY1_INSIGHTS_JSON, DAY2_INCIDENTS_JSON
from src.m2_pipeline import (
    ANOMALIES_JSON,
    DB_PATH,
    DETECTED_ANOMALIES_PARQUET,
    ENRICHED_TS_PARQUET,
    EVALUATION_JSON,
    SUMMARY_JSON,
    run_milestone2_pipeline,
)


def main() -> None:
    print("=" * 72)
    print("LogPulse — Milestone 2 Anomaly Detection & Validation Pipeline")
    print("=" * 72)

    result = run_milestone2_pipeline()
    summary = result["summary"]
    evaluation = result["evaluation"]
    anomalies = result["anomalies"]

    print(f"Analysed rows (deduped): {summary['dataset_loading']['deduplicated_rows']:,} "
          f"(removed {summary['dataset_loading']['removed_duplicate_rows']:,} OpenStack_2k duplicate rows)")
    print(f"Total anomalies        : {summary['total_anomalies']}")
    print(f"Severity distribution  : {summary['severity_counts']}")
    print(f"Source distribution    : {summary['source_counts']}")
    print(f"Signal classes         : {summary['signal_class_counts']}")

    os_eval = evaluation["openstack_ground_truth_validation"]
    inst_eval = os_eval["instance_disturbance_evaluation"]
    print("\n--- OpenStack Ground-Truth Validation (Chronological Split) ---")
    print(f"Train baseline build median : {os_eval['train_baseline_build_median_sec']}s "
          f"(max {os_eval['train_baseline_build_max_sec']}s, cutoff {os_eval['learned_duration_cutoff_sec']}s)")
    print(f"Instance disturbance eval   : P={inst_eval['precision']}, R={inst_eval['recall']}, "
          f"F1={inst_eval['f1_score']}, FPR={inst_eval['false_positive_rate']} "
          f"(TP={inst_eval['tp']}, FP={inst_eval['fp']}, TN={inst_eval['tn']}, FN={inst_eval['fn']})")
    print(f"Holdout normal window check : {os_eval['holdout_normal_window_check']}")
    print(f"Run-level detection         : {os_eval['run_level_detection']}")

    print("\n--- Top 8 Detected Anomalies ---")
    for item in anomalies[:8]:
        print(
            f"  [{item['severity']:<8}] {item['source']:<9} | {item['service']:<14} | "
            f"{item['anomaly_type']:<32} | obs={item['observed_value']} (base={item['baseline_value']}) "
            f"| score={item['anomaly_score']} | {item['timestamp']}"
        )

    day1 = result["agent_results"]["day1"]["summary"]
    day2 = result["agent_results"]["day2"]["summary"]
    print("\n--- LangGraph Multi-Agent Verification (Day 1 & Day 2) ---")
    print(f"Day 1 Investigator + Critic : investigated={day1['total_investigated']}, "
          f"REAL_ANOMALY={day1['real_anomalies']}, "
          f"BENIGN_TRAFFIC_SPIKE={day1['benign_traffic_spikes_filtered']}, "
          f"stripped_hallucinations={day1['hallucinated_snippets_stripped']}")
    print(f"Day 2 Correlator+Predictor  : chains={day2['total_correlated_chains']} "
          f"(same_domain={day2['same_domain_chains']}, aligned_sim={day2['aligned_simulation_chains']}), "
          f"high_risk(>=70)={day2['high_risk_chains_ge_70']}")

    for path in (
        ANOMALIES_JSON,
        DETECTED_ANOMALIES_PARQUET,
        EVALUATION_JSON,
        SUMMARY_JSON,
        DB_PATH,
        ENRICHED_TS_PARQUET,
        DAY1_INSIGHTS_JSON,
        DAY2_INCIDENTS_JSON,
    ):
        if not path.exists() or path.stat().st_size == 0:
            raise RuntimeError(f"Expected non-empty M2 artifact missing: {path}")

    print("\nSaved M2 artifacts successfully:")
    print(f"  - {ANOMALIES_JSON}")
    print(f"  - {DETECTED_ANOMALIES_PARQUET}")
    print(f"  - {EVALUATION_JSON}")
    print(f"  - {SUMMARY_JSON}")
    print(f"  - {DB_PATH}")
    print(f"  - {ENRICHED_TS_PARQUET}")
    print(f"  - {DAY1_INSIGHTS_JSON}")
    print(f"  - {DAY2_INCIDENTS_JSON}")


if __name__ == "__main__":
    main()
