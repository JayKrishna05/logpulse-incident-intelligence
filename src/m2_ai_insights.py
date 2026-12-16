"""Milestone 2 - AI Insights layer (Groq LLM with deterministic fallback)."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from src.m2_schema import build_deterministic_insight

PROJECT_ROOT = Path(__file__).resolve().parent.parent
GROQ_KEY_FILE = PROJECT_ROOT / "groq keys.txt"
DEFAULT_GROQ_MODEL = os.environ.get("LOGPULSE_GROQ_MODEL", "openai/gpt-oss-120b")


def _load_groq_api_key() -> str | None:
    env_key = os.environ.get("GROQ_API_KEY", "").strip().strip('"').strip("'")
    if env_key:
        return env_key
    if GROQ_KEY_FILE.exists():
        try:
            raw = GROQ_KEY_FILE.read_text(encoding="utf-8").strip()
            for line in raw.splitlines():
                candidate = line.strip().strip('"').strip("'")
                if "=" in candidate and candidate.upper().startswith("GROQ"):
                    candidate = candidate.split("=", 1)[1].strip().strip('"').strip("'")
                if candidate.startswith("gsk_"):
                    return candidate
        except OSError:
            return None
    return None


def is_llm_configured() -> bool:
    return _load_groq_api_key() is not None


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    text = (raw_text or "").strip()
    if not text:
        return {}
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, re.DOTALL)
        if match:
            return json.loads(match.group(0))
        raise


def generate_anomaly_insight(
    record: dict[str, Any],
    use_llm: bool = True,
) -> dict[str, Any]:
    """Generate structured AI explanation for an already-detected anomaly.

    The LLM receives ONLY the structured anomaly record and observed evidence;
    it never detects anomalies or fabricates metrics. Falls back deterministically
    if no API key is configured or the request fails.
    """
    fallback = build_deterministic_insight(record)
    if not use_llm:
        return fallback

    api_key = _load_groq_api_key()
    if not api_key:
        return fallback

    try:
        from groq import Groq

        client = Groq(api_key=api_key, timeout=20.0)
        prompt_payload = {
            "source": record.get("source"),
            "service": record.get("service"),
            "run_type": record.get("run_type"),
            "timestamp": record.get("timestamp"),
            "anomaly_type": record.get("anomaly_type"),
            "affected_metric_or_template": record.get("affected_metric_or_template"),
            "observed_value": record.get("observed_value"),
            "baseline_value": record.get("baseline_value"),
            "anomaly_score": record.get("anomaly_score"),
            "score_type": record.get("score_type"),
            "severity": record.get("severity"),
            "signal_class": record.get("signal_class"),
            "detector": record.get("detector"),
            "supporting_evidence": record.get("supporting_evidence"),
        }

        kwargs: dict[str, Any] = {
            "model": DEFAULT_GROQ_MODEL,
            "temperature": 0.2,
            "max_tokens": 1500,
            "response_format": {"type": "json_object"},
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are LogPulse Incident Analyst. Explain ONLY the provided anomaly JSON. "
                        "Never invent new anomalies, numbers, timestamps, or cross-dataset causal links. "
                        "Do not describe anomaly_score as a probability of failure. "
                        "Return strict JSON with keys: "
                        "summary (string, 2-3 sentences), "
                        "evidence_points (array of 2-4 concise strings citing exact observed numbers/logs), "
                        "investigation_steps (array of 3 actionable steps), "
                        "preventive_actions (array of 2-3 preventive engineering actions)."
                    ),
                },
                {
                    "role": "user",
                    "content": json.dumps(prompt_payload, ensure_ascii=False),
                },
            ],
        }
        if "gpt-oss" in DEFAULT_GROQ_MODEL:
            kwargs["reasoning_effort"] = "low"

        completion = client.chat.completions.create(**kwargs)
        content = completion.choices[0].message.content or "{}"
        parsed = _extract_json_object(content)
        summary = str(parsed.get("summary") or fallback["summary"])
        evidence_points = [
            str(x) for x in (parsed.get("evidence_points") or fallback["evidence_points"])
        ][:5]
        steps = [
            str(x)
            for x in (parsed.get("investigation_steps") or fallback["investigation_steps"])
        ][:5]
        actions = [
            str(x)
            for x in (parsed.get("preventive_actions") or fallback["preventive_actions"])
        ][:5]

        return {
            "anomaly_id": record.get("anomaly_id"),
            "source": record.get("source"),
            "generated_by": f"groq:{DEFAULT_GROQ_MODEL}",
            "summary": summary,
            "evidence_points": evidence_points,
            "investigation_steps": steps,
            "preventive_actions": actions,
        }
    except Exception as exc:
        fallback["fallback_reason"] = f"LLM unavailable ({type(exc).__name__}: {exc}); used deterministic fallback."
        return fallback
