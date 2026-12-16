"""Milestone 2 - Structured anomaly schema, severity rules, and deterministic explanations."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

SeverityLevel = Literal["Critical", "High", "Medium", "Low"]
SignalClass = Literal[
    "confirmed_labelled_disturbance",
    "observed_anomaly",
    "warning_signal",
]


@dataclass
class AnomalyRecord:
    """Canonical anomaly record consumed by the backend API and dashboard."""

    anomaly_id: str
    source: str  # Human-readable source: "openstack", "apache", "openssh"
    source_type: str  # M1 source_type: "infra_cloud", "web_app", "auth_security"
    run_type: str  # "normal" or "abnormal"
    service: str
    timestamp: str  # ISO timestamp (raw source timestamp)
    aligned_timestamp: str  # M1 aligned timeline timestamp
    window_end: str
    anomaly_type: str
    affected_metric_or_template: str
    observed_value: float
    baseline_value: float | None
    anomaly_score: float  # Uncalibrated detector score (higher = more anomalous)
    score_type: str  # e.g., "rolling_zscore", "isolation_forest_score", "composite_z_if"
    severity: SeverityLevel
    signal_class: SignalClass
    detector: str
    supporting_evidence: dict[str, Any] = field(default_factory=dict)
    explanation: str = ""
    investigation_steps: list[str] = field(default_factory=list)
    preventive_actions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def assign_severity(
    *,
    deviation_ratio: float,
    z_score: float,
    consensus_count: int = 1,
    has_critical_event: bool = False,
    duration_windows: int = 1,
    is_error_or_security: bool = False,
) -> SeverityLevel:
    """Assign explainable severity from deviation magnitude, duration, and consensus.

    Criteria:
    - Critical: severe critical pattern (e.g. >40s VM stall, traceback burst, >=60 SSH auth burst)
      backed by strong statistical deviation (z >= 5.0) or multi-detector consensus (z >= 4.0);
      or extreme error/security surge (z >= 8.0).
    - High: confirmed critical event, or strong error/security/multi-detector anomaly (z >= 4.5).
    - Medium: moderate deviation (z >= 3.0), sustained >= 2 windows, or dual-detector agreement (z >= 2.2).
    - Low: mild localized deviation or single-detector early warning signal.
    """
    az = abs(z_score)

    if has_critical_event and (az >= 5.0 or (consensus_count >= 2 and az >= 4.0) or duration_windows >= 2):
        return "Critical"
    if is_error_or_security and az >= 8.0 and consensus_count >= 2:
        return "Critical"
    if has_critical_event or (az >= 4.5 and (consensus_count >= 2 or is_error_or_security)) or az >= 6.0:
        return "High"
    if az >= 3.0 or (consensus_count >= 2 and az >= 2.2) or duration_windows >= 2 or deviation_ratio >= 2.2:
        return "Medium"
    return "Low"


def build_deterministic_insight(record: dict[str, Any]) -> dict[str, Any]:
    """Build deterministic explanation, investigation steps, and preventive actions."""
    source = str(record.get("source", "unknown"))
    service = str(record.get("service", "unknown"))
    atype = str(record.get("anomaly_type", "anomaly"))
    metric = str(record.get("affected_metric_or_template", "metric"))
    obs = record.get("observed_value", 0)
    base = record.get("baseline_value")
    severity = str(record.get("severity", "Medium"))
    evidence = record.get("supporting_evidence", {}) or {}

    base_text = f" vs baseline {base:.2f}" if isinstance(base, (int, float)) else ""
    summary = (
        f"[{severity}] {source.upper()} ({service}) exhibited {atype.replace('_', ' ')} on "
        f"`{metric}` with observed value {obs:.2f}{base_text} "
        f"(detector score {record.get('anomaly_score', 0):.2f}, {record.get('score_type', 'score')})."
    )

    evidence_points: list[str] = []
    if "z_score" in evidence:
        evidence_points.append(f"Causal rolling Z-score reached {evidence['z_score']:.2f}.")
    if "if_score" in evidence:
        evidence_points.append(
            f"Isolation Forest anomaly score: {evidence['if_score']:.3f} (uncalibrated relative outlier score)."
        )
    if "top_templates" in evidence and evidence["top_templates"]:
        top_t = evidence["top_templates"][0]
        evidence_points.append(
            f"Dominant template (#{top_t.get('template_id')}): \"{top_t.get('template')}\" ({top_t.get('count')} events)."
        )
    if "top_ips" in evidence and evidence["top_ips"]:
        ips = ", ".join(f"{ip} ({cnt})" for ip, cnt in evidence["top_ips"][:3])
        evidence_points.append(f"Top source IPs in window: {ips}.")
    if "instance_id" in evidence:
        evidence_points.append(f"Affected OpenStack instance: {evidence['instance_id']}.")
    if "sample_messages" in evidence and evidence["sample_messages"]:
        evidence_points.append(f"Sample log: {evidence['sample_messages'][0][:160]}")

    steps: list[str]
    actions: list[str]
    if source == "openstack":
        if "vm_" in atype or "duration" in metric.lower():
            steps = [
                f"Inspect nova-compute hypervisor host load and libvirt/KVM I/O wait around {record.get('timestamp')}.",
                "Trace the affected instance UUID across nova-api, nova-scheduler, and nova-compute logs.",
                "Verify glance image caching and neutron VIF plug timings during instance spawn.",
            ]
            actions = [
                "Enable per-stage spawn duration alerting when build time exceeds 25s (baseline max 22.91s).",
                "Pre-warm base VM images in `/var/lib/nova/instances/_base` on compute nodes.",
                "Configure scheduler host-filtering weights to avoid I/O-contended compute hosts.",
            ]
        elif "traceback" in atype or "error" in atype:
            steps = [
                "Inspect the full Python stack trace in nova-compute logs and verify missing disk files.",
                "Check instance storage integrity under `/var/lib/nova/instances/`.",
                "Correlate periodic image-cache task failures with recent instance deletions.",
            ]
            actions = [
                "Add guardrails/cleanup verification for orphaned instance directories before periodic image cache scans.",
                "Alert immediately on `InvalidDiskInfo` or `503` token validation failures.",
            ]
        else:
            steps = [
                f"Check {service} request latency distribution and upstream Keystone token validation latency.",
                "Review concurrent API call volume (`GET /servers/detail`) during the flagged window.",
                "Verify database connection pool saturation on the OpenStack controller.",
            ]
            actions = [
                "Introduce API rate-limiting or pagination defaults on `servers/detail` queries.",
                "Set SLO warning alerts when 1-minute P95 latency exceeds rolling baseline + 3 sigma.",
            ]
    elif source == "apache":
        steps = [
            f"Inspect Apache `mod_jk` / worker connector state and backend Tomcat/AJP health around {record.get('timestamp')}.",
            "Check if `Directory index forbidden` errors correspond to automated path scanning from specific client IPs.",
            "Verify scoreboard slot availability (`jk2_init` child worker slots) under load.",
        ]
        actions = [
            "Tune `workers2.properties` socket timeouts, connection pool size, and worker recovery intervals.",
            "Block or rate-limit repeat client IPs triggering 403/500 bursts.",
            "Add `mod_jk` worker error-state health checks with automated worker recycle.",
        ]
    else:  # openssh
        steps = [
            f"Audit `sshd` authentication logs around {record.get('timestamp')} for offending source IPs.",
            "Check whether any `Accepted password` or session open events occurred from brute-force IPs.",
            "Verify reverse DNS / `POSSIBLE BREAK-IN ATTEMPT` alerts against firewall blocklists.",
        ]
        actions = [
            "Enforce `fail2ban` or iptables/nftables rate limiting on SSH (port 22) after repeated failures.",
            "Disable password authentication (`PasswordAuthentication no`) in favor of SSH keys.",
            "Restrict SSH access via bastion hosts or security-group IP allowlists.",
        ]

    return {
        "anomaly_id": record.get("anomaly_id"),
        "source": source,
        "generated_by": "deterministic",
        "summary": summary,
        "evidence_points": evidence_points,
        "investigation_steps": steps,
        "preventive_actions": actions,
    }
