"""Comprehensive Day 2 unit and integration tests for Correlator, Predictor, Prevention, Critic, and API."""

from __future__ import annotations

import pandas as pd
from fastapi.testclient import TestClient

from src.api import app
from src.m2_agent import _build_agent_graph
from src.m2_correlator import correlate_real_anomalies
from src.m2_predictor import score_incident_chain
from src.m2_prevention import generate_incident_prevention


def _make_item(
    aid: str,
    *,
    source: str = "openstack",
    source_type: str = "infra_cloud",
    service: str = "nova-compute",
    ts: str = "2017-05-14T21:08:00",
    aligned_ts: str = "2026-12-01T01:29:00",
    anomaly_type: str = "vm_spawn_build_stall",
    severity: str = "High",
    score: float = 12.0,
    evidence: dict | None = None,
    templates: list[str] | None = None,
) -> dict:
    ev = evidence or {}
    if templates:
        ev["top_templates"] = [{"template_id": t, "template": t, "count": 3} for t in templates]
    return {
        "anomaly_id": aid,
        "verdict": "REAL_ANOMALY",
        "source": source,
        "source_type": source_type,
        "run_type": "abnormal" if source == "openstack" else "normal",
        "service": service,
        "timestamp": ts,
        "aligned_timestamp": aligned_ts,
        "anomaly_type": anomaly_type,
        "severity": severity,
        "detector": "RollingZScore+IsolationForest",
        "observed_value": 42.0,
        "baseline_value": 20.0,
        "anomaly_score": score,
        "verified_snippets": [
            {"timestamp": ts, "level": "INFO", "template_id": (templates or ["T0001"])[0], "message": "sample log"}
        ],
        "supporting_evidence": ev,
    }


def test_same_domain_correlation_and_root_cause_selection() -> None:
    a1 = _make_item(
        "a_api",
        service="nova-api",
        ts="2017-05-14T21:07:00",
        anomaly_type="numerical_p95_latency_ms_spike",
        severity="Medium",
        score=5.0,
    )
    a2 = _make_item(
        "a_comp",
        service="nova-compute",
        ts="2017-05-14T21:08:30",
        anomaly_type="vm_spawn_build_stall",
        severity="Critical",
        score=36.0,
        evidence={"instance_id": "inst-123"},
    )
    chains = correlate_real_anomalies([a1, a2])
    dom = [c for c in chains if c["correlation_scope"] == "same_domain_causal_candidate"]
    assert len(dom) == 1
    assert dom[0]["related_anomaly_ids"] == ["a_api", "a_comp"]
    assert dom[0]["evidence_strength"] == "Strong"
    assert any(e["type"] == "service_dependency_sequence" for e in dom[0]["correlation_evidence"])
    # Root cause candidate picks earliest/strongest candidate cleanly
    assert dom[0]["root_cause_candidate"]["anomaly_id"] in {"a_api", "a_comp"}
    assert "rationale" in dom[0]["root_cause_candidate"]


def test_unrelated_events_close_in_time_are_not_merged() -> None:
    # Two unrelated events ~11 minutes apart, different services with no dependency or shared IDs/templates
    e1 = _make_item(
        "u1",
        source="openstack",
        service="nova-scheduler",
        ts="2017-05-14T20:00:00",
        aligned_ts="2026-12-01T00:21:00",
        anomaly_type="numerical_log_volume_spike",
        templates=["T0099"],
    )
    e2 = _make_item(
        "u2",
        source="openstack",
        service="nova-api",
        ts="2017-05-14T20:11:00",
        aligned_ts="2026-12-01T00:32:00",
        anomaly_type="numerical_p95_latency_ms_spike",
        templates=["T0001"],
    )
    chains = correlate_real_anomalies([e1, e2])
    dom = [c for c in chains if c["correlation_scope"] == "same_domain_causal_candidate"]
    assert len(dom) == 2


def test_cross_source_simulated_alignment_label() -> None:
    os_item = _make_item(
        "os1",
        source="openstack",
        source_type="infra_cloud",
        service="nova-compute",
        ts="2017-05-14T20:00:00",
        aligned_ts="2026-12-01T00:20:00",
    )
    ap_item = _make_item(
        "ap1",
        source="apache",
        source_type="web_app",
        service="apache-httpd",
        ts="2005-12-04T05:07:00",
        aligned_ts="2026-12-01T00:20:30",
        anomaly_type="apache_worker_error_burst",
    )
    chains = correlate_real_anomalies([os_item, ap_item])
    sim = [c for c in chains if c["correlation_scope"] == "aligned_timeline_simulation_only"]
    assert len(sim) == 1
    assert sim[0]["evidence_strength"] == "Weak / Simulated"
    assert "independent datasets" in sim[0]["scope_note"]


def test_escalating_and_stabilizing_trajectories_and_risk_bounds() -> None:
    times = pd.date_range("2026-12-10 09:00:00", periods=8, freq="1min")
    # Escalating series: error_count climbs steadily from 1 to 55
    esc_df = pd.DataFrame(
        {
            "source_type": ["auth_security"] * 8,
            "run_type": ["normal"] * 8,
            "service": ["openssh-sshd"] * 8,
            "timestamp": times,
            "log_volume": [10, 15, 22, 30, 40, 50, 60, 75],
            "error_count": [1, 3, 8, 15, 25, 35, 45, 55],
            "warn_count": [0] * 8,
            "error_rate": [0.1, 0.2, 0.36, 0.5, 0.62, 0.7, 0.75, 0.73],
            "p95_latency_ms": [0.0] * 8,
            "auth_failure_count": [1, 3, 8, 15, 25, 35, 45, 55],
            "http_5xx": [0] * 8,
        }
    )
    # Stabilizing series: error_count peaks early then drops sharply
    stab_df = pd.DataFrame(
        {
            "source_type": ["web_app"] * 8,
            "run_type": ["normal"] * 8,
            "service": ["apache-httpd"] * 8,
            "timestamp": times,
            "log_volume": [20, 22, 24, 20, 15, 10, 6, 4],
            "error_count": [10, 12, 11, 8, 5, 3, 1, 0],
            "warn_count": [0] * 8,
            "error_rate": [0.5, 0.55, 0.45, 0.4, 0.33, 0.3, 0.16, 0.0],
            "p95_latency_ms": [0.0] * 8,
            "auth_failure_count": [0] * 8,
            "http_5xx": [10, 12, 11, 8, 5, 3, 1, 0],
        }
    )
    vol_stats = pd.concat([esc_df, stab_df], ignore_index=True)

    esc_chain = correlate_real_anomalies(
        [
            _make_item("e1", source="openssh", source_type="auth_security", service="openssh-sshd", ts="2026-12-10T09:05:00", anomaly_type="ssh_break_in_and_brute_force", severity="Critical"),
            _make_item("e2", source="openssh", source_type="auth_security", service="openssh-sshd", ts="2026-12-10T09:07:00", anomaly_type="ssh_break_in_and_brute_force", severity="Critical"),
        ]
    )[0]
    scored_esc = score_incident_chain(esc_chain, vol_stats)
    assert scored_esc["trajectory"] == "ESCALATING"
    assert 0 <= scored_esc["risk_score"] <= 100
    assert len(scored_esc["contributing_factors"]) == 4

    stab_chain = correlate_real_anomalies(
        [
            _make_item("s1", source="apache", source_type="web_app", service="apache-httpd", ts="2026-12-10T09:02:00", anomaly_type="apache_worker_error_burst", severity="High"),
            _make_item("s2", source="apache", source_type="web_app", service="apache-httpd", ts="2026-12-10T09:07:00", anomaly_type="apache_worker_error_burst", severity="Medium"),
        ]
    )[0]
    scored_stab = score_incident_chain(stab_chain, vol_stats)
    assert scored_stab["trajectory"] == "STABILIZING"
    assert 0 <= scored_stab["risk_score"] <= 100


def test_preventive_action_relevance_and_missing_groq_key(monkeypatch) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setattr("src.m2_prevention._load_groq_api_key", lambda: None)

    for src, svc, atype, keyword in [
        ("apache", "apache-httpd", "apache_worker_error_burst", "mod_jk"),
        ("openssh", "openssh-sshd", "ssh_break_in_and_brute_force", "fail2ban"),
        ("openstack", "nova-compute", "vm_spawn_build_stall", "nova-compute"),
    ]:
        root = _make_item(f"id_{src}", source=src, service=svc, anomaly_type=atype)
        chain = {
            "chain_id": f"CHAIN-{src}",
            "correlation_scope": "same_domain_causal_candidate",
            "risk_score": 78,
            "risk_category": "Critical",
            "trajectory": "ESCALATING",
            "trend_measurements": {"err_slope": 1.0},
            "root_cause_anomaly": root,
        }
        rec = generate_incident_prevention(chain, use_llm=True)
        assert rec["prevention_generated_by"] == "deterministic_prevention_agent"
        assert rec["priority"] in {"P0", "P1", "P2", "P3"}
        assert len(rec["preventive_actions"]) >= 2
        joined = " ".join(a["action"] + " " + a["rationale"] for a in rec["preventive_actions"]).lower()
        assert keyword in joined


def test_critic_handles_missing_and_invalid_log_evidence() -> None:
    # Empty structured_df + fabricated snippet should be stripped cleanly without crashing
    empty_logs = pd.DataFrame(
        columns=[
            "raw_timestamp", "timestamp", "source_type", "run_type", "source_file",
            "line_no", "service", "level", "latency_ms", "message", "template_id",
        ]
    )
    empty_win = pd.DataFrame(
        {
            "source_type": ["web_app"],
            "run_type": ["normal"],
            "service": ["apache-httpd"],
            "timestamp": [pd.Timestamp("2005-12-04 04:47:00")],
            "log_volume": [12],
            "error_count": [0],
            "warn_count": [0],
            "error_rate": [0.0],
            "p95_latency_ms": [0.0],
            "auth_failure_count": [0],
            "http_5xx": [0],
        }
    )
    graph = _build_agent_graph(empty_logs, empty_win)
    fake_anom = {
        "anomaly_id": "fake_vol_spike",
        "source": "apache",
        "source_type": "web_app",
        "run_type": "normal",
        "service": "apache-httpd",
        "timestamp": "2005-12-04T04:47:00",
        "aligned_timestamp": "2026-12-01T00:00:00",
        "anomaly_type": "numerical_log_volume_spike",
        "severity": "Low",
        "detector": "RollingZScore",
        "observed_value": 12.0,
        "baseline_value": 2.0,
        "anomaly_score": 4.0,
        "supporting_evidence_json": '{"z_score": 3.5, "error_count": 0}',
    }
    res = graph.invoke({"use_llm": False, "anomalies_df": [fake_anom]})
    assert res["day1_insights"][0]["verdict"] == "BENIGN_TRAFFIC_SPIKE"
    assert res["day1_insights"][0]["verified_snippets"] == []
    assert res["day1_summary"]["hallucinated_snippets_stripped"] == 0


def test_day2_incidents_api_filtering_and_detail() -> None:
    with TestClient(app) as client:
        lst = client.get("/api/incidents?correlation_scope=same_domain_causal_candidate&limit=20")
        assert lst.status_code == 200
        body = lst.json()
        assert body["total"] > 0
        assert all(i["correlation_scope"] == "same_domain_causal_candidate" for i in body["items"])

        first_id = body["items"][0]["chain_id"]
        det = client.get(f"/api/incidents/{first_id}")
        assert det.status_code == 200
        djson = det.json()
        assert djson["incident"]["chain_id"] == first_id
        assert len(djson["associated_anomalies"]) >= 1
        assert len(djson["correlation_evidence"]) >= 1
        assert len(djson["preventive_recommendations"]["preventive_actions"]) >= 2

        # Filter by trajectory
        esc = client.get("/api/incidents?trajectory=ESCALATING")
        assert esc.status_code == 200
        assert all(i["trajectory"] == "ESCALATING" for i in esc.json()["items"])
