"""Day 2 - Preventive Action Agent with structured evidence, priority, and Groq fallback."""

from __future__ import annotations

from typing import Any

from src.m2_ai_insights import DEFAULT_GROQ_MODEL, _extract_json_object, _load_groq_api_key


def _call_groq_prevention(payload: dict[str, Any]) -> dict[str, Any] | None:
    api_key = _load_groq_api_key()
    if not api_key:
        return None
    try:
        from groq import Groq

        client = Groq(api_key=api_key, timeout=20.0)
        kwargs: dict[str, Any] = {
            "model": DEFAULT_GROQ_MODEL,
            "temperature": 0.15,
            "max_tokens": 1500,
            "response_format": {"type": "json_object"},
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are the LogPulse Preventive Action Agent. Use ONLY the provided structured findings "
                        "and verified log evidence. NEVER fabricate metrics, log messages, root causes, or "
                        "cross-service causality (especially when correlation_scope is aligned_timeline_simulation_only). "
                        "Return strict JSON with keys: "
                        '"observed_issue" (string), '
                        '"predicted_failure_mode" (string), '
                        '"investigation_steps" (array of 3 domain-specific steps), '
                        '"preventive_actions" (array of 3 objects each with keys "action", "priority" in ["P0","P1","P2"], and "rationale" explaining why it is relevant to the observed Apache/OpenSSH/OpenStack evidence).'
                    ),
                },
                {"role": "user", "content": json_dumps(payload)},
            ],
        }
        if "gpt-oss" in DEFAULT_GROQ_MODEL:
            kwargs["reasoning_effort"] = "low"
        resp = client.chat.completions.create(**kwargs)
        return _extract_json_object(resp.choices[0].message.content or "{}")
    except Exception:
        return None


def json_dumps(obj: dict[str, Any]) -> str:
    import json

    return json.dumps(obj, ensure_ascii=False)


def _overall_priority(risk_score: int, trajectory: str) -> str:
    if risk_score >= 75 or (risk_score >= 65 and trajectory == "ESCALATING"):
        return "P0"
    if risk_score >= 55 or trajectory == "ESCALATING":
        return "P1"
    if risk_score >= 30:
        return "P2"
    return "P3"


def _deterministic_recommendation(chain: dict[str, Any]) -> dict[str, Any]:
    root = chain["root_cause_anomaly"]
    src = str(root["source"])
    svc = str(root["service"])
    atype = str(root["anomaly_type"])
    obs = root.get("observed_value")
    base = root.get("baseline_value")
    risk_score = int(chain.get("risk_score", 0))
    trajectory = str(chain.get("trajectory", "ISOLATED"))
    ev = root.get("supporting_evidence") or {}
    snippets = root.get("verified_snippets") or []

    supporting_evidence = [
        f"Root-cause candidate: {src}/{svc} ({atype}, observed={obs} vs baseline={base}).",
        f"Risk score {risk_score}/100 ({chain.get('risk_category')}, trajectory={trajectory}).",
    ]
    if ev.get("instance_id"):
        supporting_evidence.append(f"OpenStack instance UUID: {ev['instance_id']}.")
    if ev.get("top_ips"):
        ip_txt = ", ".join(f"{ip} ({cnt})" for ip, cnt in ev["top_ips"][:3])
        supporting_evidence.append(f"Observed client/source IPs: {ip_txt}.")
    for sn in snippets[:2]:
        supporting_evidence.append(f"[{sn.get('template_id')}] {str(sn.get('message', ''))[:150]}")

    if src == "openstack":
        if "vm_" in atype:
            observed_issue = (
                f"OpenStack {svc} experienced VM spawn/build stalls up to {obs}s "
                f"(baseline median {base}s, learned cutoff 24.41s)."
            )
            investigation_steps = [
                f"Check libvirt/KVM disk I/O wait and host CPU steal on the {svc} host around {root.get('timestamp')}.",
                f"Trace instance {ev.get('instance_id', '<UUID>')} across nova-api, nova-scheduler, and nova-compute logs.",
                "Verify Glance image cache hit/miss and Neutron VIF plug latency during spawn.",
            ]
            preventive_actions = [
                {
                    "action": "Pre-warm base QCOW2/raw images under /var/lib/nova/instances/_base on compute nodes.",
                    "priority": "P0" if risk_score >= 55 else "P1",
                    "rationale": f"Directly addresses observed {obs}s VM build/spawn stall (>2x normal max) caused by slow image/disk staging.",
                },
                {
                    "action": "Add automated alerting when instance build or hypervisor spawn duration exceeds 24.4s.",
                    "priority": "P1",
                    "rationale": "Catches compute-node degradation early using the validated chronological threshold (F1=1.0 on test disturbances).",
                },
                {
                    "action": "Enable scheduler host-weighting against I/O-contended nova-compute nodes.",
                    "priority": "P2",
                    "rationale": "Prevents subsequent VM placements from landing on the stalled hypervisor.",
                },
            ]
        elif "traceback" in atype or "error" in atype or "5xx" in atype:
            observed_issue = (
                f"OpenStack {svc} emitted localized error/traceback bursts (observed={obs}, {atype})."
            )
            investigation_steps = [
                "Inspect the full nova-compute InvalidDiskInfo / qemu-img stack trace and verify missing disk paths.",
                "Audit /var/lib/nova/instances/ for orphaned directories left after instance deletion.",
                "Check Keystone token validation latency if HTTP 503 responses occurred in nova-api.",
            ]
            preventive_actions = [
                {
                    "action": "Add pre-check/cleanup for orphaned instance directories before periodic _run_image_cache_manager_pass.",
                    "priority": "P1",
                    "rationale": "Directly prevents qemu-img No such file or directory tracebacks observed in nova-compute logs.",
                },
                {
                    "action": "Configure retry + circuit-breaker backoff on Keystone token validation.",
                    "priority": "P2",
                    "rationale": "Mitigates transient HTTP 503 token validation failures in nova-api.",
                },
                {
                    "action": "Enable immediate log alerting on ERROR/CRITICAL tracebacks in nova-compute.",
                    "priority": "P1",
                    "rationale": "Prevents silent periodic task failures from accumulating across compute hosts.",
                },
            ]
        else:
            observed_issue = (
                f"OpenStack {svc} showed elevated P95 API latency ({obs}ms vs baseline {base}ms)."
            )
            investigation_steps = [
                "Inspect concurrent GET /v2/.../servers/detail call volume during the elevated latency window.",
                "Check nova-api WSGI worker queue depth and controller DB connection pool wait times.",
                "Verify Keystone auth middleware latency for incoming API requests.",
            ]
            preventive_actions = [
                {
                    "action": "Enforce pagination limits and response caching on GET /servers/detail endpoints.",
                    "priority": "P1",
                    "rationale": "Addresses observed nova-api latency spikes driven by repeated detail polling requests.",
                },
                {
                    "action": "Scale nova-api WSGI worker processes and monitor P95 latency > 450ms.",
                    "priority": "P2",
                    "rationale": "Absorbs API burst concurrency before request queues spill into timeouts.",
                },
                {
                    "action": "Track rolling P95 latency slope alongside nova-compute spawn times.",
                    "priority": "P2",
                    "rationale": "Provides early warning when controller API delays coincide with compute stalls.",
                },
            ]
    elif src == "apache":
        observed_issue = (
            f"Apache {svc} suffered an error burst ({obs} errors vs baseline {base}/active min; {atype})."
        )
        investigation_steps = [
            f"Inspect mod_jk worker status and backend Tomcat/AJP health around {root.get('timestamp')}.",
            "Check workers2.properties scoreboard slot saturation (jk2_init child worker errors).",
            "Audit client IPs triggering 403 Directory index forbidden responses.",
        ]
        preventive_actions = [
            {
                "action": "Tune mod_jk workers2.properties socket timeouts, pool size, and worker recycle intervals.",
                "priority": "P0" if risk_score >= 60 else "P1",
                "rationale": "Directly mitigates repeated `mod_jk child workerEnv in error state` bursts driving Apache 500 errors.",
            },
            {
                "action": "Apply rate-limiting or mod_evasive/WAF rules to client IPs probing `/var/www/html/`.",
                "priority": "P1",
                "rationale": "Blocks automated path scanning responsible for `Directory index forbidden` error spikes.",
            },
            {
                "action": "Configure active health checks on AJP backend workers with automatic worker recovery.",
                "priority": "P2",
                "rationale": "Prevents stalled child workers from exhausting Apache scoreboard slots.",
            },
        ]
    else:  # openssh
        observed_issue = (
            f"OpenSSH {svc} sustained high-rate authentication failure / break-in bursts "
            f"({obs} auth failures vs baseline {base}/active min)."
        )
        investigation_steps = [
            f"Audit sshd logs around {root.get('timestamp')} for offending source IPs and targeted usernames.",
            "Confirm zero `Accepted password` or unauthorized `session opened` lines from attacking IPs.",
            "Check reverse-DNS lookup failures flagged as `POSSIBLE BREAK-IN ATTEMPT!`.",
        ]
        preventive_actions = [
            {
                "action": "Deploy fail2ban / nftables dynamic IP bans for repeated sshd authentication failures.",
                "priority": "P0",
                "rationale": "Immediately stops active brute-force bursts from observed attacking IPs.",
            },
            {
                "action": "Disable PasswordAuthentication in sshd_config and enforce SSH key-based authentication.",
                "priority": "P0" if risk_score >= 70 else "P1",
                "rationale": "Eliminates password-guessing attack surface for root and invalid user probes.",
            },
            {
                "action": "Restrict SSH port 22 ingress to VPN/bastion allowlists and lower MaxAuthTries.",
                "priority": "P1",
                "rationale": "Reduces sshd preauth resource exhaustion during credential-stuffing waves.",
            },
        ]

    if chain.get("correlation_scope") == "aligned_timeline_simulation_only":
        supporting_evidence.append(
            "Scope notice: Cross-source overlap is on Milestone 1's synthetic 2026-12-01 alignment; apply mitigations independently per service."
        )

    return {
        "observed_issue": observed_issue,
        "predicted_failure_mode": atype,
        "supporting_evidence": supporting_evidence,
        "investigation_steps": investigation_steps,
        "preventive_actions": preventive_actions,
        "priority": _overall_priority(risk_score, trajectory),
        "preventive_mitigations": [a["action"] for a in preventive_actions],
        "prevention_generated_by": "deterministic_prevention_agent",
    }


def generate_incident_prevention(
    chain: dict[str, Any],
    *,
    use_llm: bool = False,
) -> dict[str, Any]:
    """Generate structured preventive recommendation for one predicted incident chain."""
    fallback = _deterministic_recommendation(chain)
    if not use_llm:
        return fallback

    root = chain["root_cause_anomaly"]
    llm_payload = {
        "chain_id": chain["chain_id"],
        "correlation_scope": chain["correlation_scope"],
        "root_cause_source": root["source"],
        "root_cause_service": root["service"],
        "anomaly_type": root["anomaly_type"],
        "risk_score": chain["risk_score"],
        "risk_category": chain["risk_category"],
        "trajectory": chain["trajectory"],
        "trend_measurements": chain["trend_measurements"],
        "verified_supporting_evidence": fallback["supporting_evidence"],
        "verified_proof_logs": root.get("verified_snippets", [])[:3],
    }
    parsed = _call_groq_prevention(llm_payload)
    if not parsed:
        return fallback

    raw_actions = parsed.get("preventive_actions")
    cleaned_actions: list[dict[str, str]] = []
    if isinstance(raw_actions, list):
        for item in raw_actions[:4]:
            if isinstance(item, dict) and item.get("action"):
                prio = str(item.get("priority", "P1")).upper()
                if prio not in ("P0", "P1", "P2", "P3"):
                    prio = "P1"
                cleaned_actions.append(
                    {
                        "action": str(item["action"]),
                        "priority": prio,
                        "rationale": str(item.get("rationale") or "Aligned with verified anomaly evidence."),
                    }
                )
    if not cleaned_actions:
        cleaned_actions = fallback["preventive_actions"]

    steps = [
        str(s)
        for s in (parsed.get("investigation_steps") or fallback["investigation_steps"])
    ][:4]

    return {
        "observed_issue": str(parsed.get("observed_issue") or fallback["observed_issue"]),
        "predicted_failure_mode": str(parsed.get("predicted_failure_mode") or fallback["predicted_failure_mode"]),
        "supporting_evidence": fallback["supporting_evidence"],
        "investigation_steps": steps,
        "preventive_actions": cleaned_actions,
        "priority": fallback["priority"],
        "preventive_mitigations": [a["action"] for a in cleaned_actions],
        "prevention_generated_by": f"groq:{DEFAULT_GROQ_MODEL}",
    }
