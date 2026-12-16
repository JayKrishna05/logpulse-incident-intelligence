"""Milestone 2 automated test suite for detection pipeline, evaluation, and FastAPI backend."""

from __future__ import annotations

from fastapi.testclient import TestClient

from src.api import app
from src.m2_data_loader import load_deduplicated_logs
from src.m2_pipeline import run_milestone2_pipeline


def test_deduplicated_loader_excludes_openstack_2k_prefix() -> None:
    df, meta = load_deduplicated_logs()
    assert meta["removed_duplicate_rows"] == 2000
    assert meta["deduplicated_rows"] == 74745
    assert "OpenStack_2k.log" not in df["source_file"].unique()
    assert set(df["source"].unique()) == {"openstack", "apache", "openssh"}
    assert df["template_id"].astype(str).str.startswith("T").all()


def test_pipeline_and_ground_truth_validation() -> None:
    result = run_milestone2_pipeline()
    summary = result["summary"]
    evaluation = result["evaluation"]
    anomalies = result["anomalies"]

    assert summary["total_anomalies"] > 0
    assert sum(summary["severity_counts"].values()) == summary["total_anomalies"]
    assert set(summary["source_counts"].keys()) == {"openstack", "apache", "openssh"}

    inst_eval = evaluation["openstack_ground_truth_validation"]["instance_disturbance_evaluation"]
    assert inst_eval["precision"] == 1.0
    assert inst_eval["recall"] == 1.0
    assert inst_eval["f1_score"] == 1.0
    assert inst_eval["false_positive_rate"] == 0.0

    # Check required structured fields on every anomaly
    required_keys = {
        "anomaly_id",
        "source",
        "service",
        "timestamp",
        "anomaly_type",
        "affected_metric_or_template",
        "observed_value",
        "baseline_value",
        "anomaly_score",
        "severity",
        "signal_class",
        "supporting_evidence",
        "explanation",
    }
    for item in anomalies:
        assert required_keys.issubset(item.keys())
        assert item["severity"] in {"Critical", "High", "Medium", "Low"}


def test_api_endpoints_and_frontend_serving() -> None:
    with TestClient(app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        overview = client.get("/api/overview")
        assert overview.status_code == 200
        assert overview.json()["summary"]["total_anomalies"] > 0

        for src in ("openstack", "apache", "openssh"):
            m = client.get(f"/api/metrics?source={src}")
            assert m.status_code == 200
            assert len(m.json()["series"]) > 0

            l = client.get(f"/api/logs/summary?source={src}")
            assert l.status_code == 200
            assert l.json()["total_logs"] > 0

        anoms = client.get("/api/anomalies?severity=Critical")
        assert anoms.status_code == 200
        items = anoms.json()["items"]
        assert len(items) > 0

        first_id = items[0]["anomaly_id"]
        detail = client.get(f"/api/anomalies/{first_id}")
        assert detail.status_code == 200
        assert detail.json()["anomaly"]["anomaly_id"] == first_id

        explain = client.post(f"/api/anomalies/{first_id}/explain?use_llm=false&force=true")
        assert explain.status_code == 200
        assert explain.json()["generated_by"] == "deterministic"
        assert len(explain.json()["investigation_steps"]) >= 2

        ev = client.get("/api/evaluation")
        assert ev.status_code == 200
        assert "openstack_ground_truth_validation" in ev.json()

        # Verify LangGraph Day 1 & Day 2 multi-agent endpoints
        ag = client.get("/api/agents/summary")
        assert ag.status_code == 200
        ag_json = ag.json()
        assert ag_json["day1"]["summary"]["real_anomalies"] > 0
        assert ag_json["day1"]["summary"]["benign_traffic_spikes_filtered"] > 0
        assert ag_json["day1"]["summary"]["hallucinated_snippets_stripped"] == 0
        assert ag_json["day2"]["summary"]["total_correlated_chains"] > 0

        ag_run = client.post("/api/agents/run?use_llm=false")
        assert ag_run.status_code == 200
        assert ag_run.json()["status"] == "completed"

        # Verify built SPA index.html is served
        spa = client.get("/")
        assert spa.status_code == 200
        assert "LogPulse" in spa.text
