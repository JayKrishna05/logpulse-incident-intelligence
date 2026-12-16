"""M1 step 3 - multi-domain event flags, 1-minute windowed metrics, baseline summary."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    BASELINE_JSON, OUT_DIR, ROOT, SOURCE_TYPES, STRUCTURED_PARQUET, WINDOWED_PARQUET,
)

WINDOW = "1min"
KEYS = ["source_type", "run_type", "service"]

AUTH_FAIL_PAT = r"failed password|invalid user|break-in|authentication failure|unauthorized"
TIMEOUT_RESTART_PAT = (r"timeout|timed out|restart|terminated|failed|exception|refused|"
                       r"unreachable|error state")

COUNT_COLS = {
    "is_error": "error_count",
    "is_warn": "warn_count",
    "is_auth_failure": "auth_failure_count",
    "is_timeout_or_restart": "timeout_restart_count",
    "is_http_5xx": "http_5xx",
    "is_slow_request": "slow_request_count",
}


def flag_events(df: pd.DataFrame) -> pd.DataFrame:
    msg = df["message"].fillna("").astype(str)
    df["is_error"] = df["level"].isin(["ERROR", "CRITICAL"])
    df["is_warn"] = df["level"].eq("WARN")
    df["is_auth_failure"] = msg.str.contains(AUTH_FAIL_PAT, case=False, regex=True)
    df["is_timeout_or_restart"] = msg.str.contains(TIMEOUT_RESTART_PAT, case=False, regex=True)
    df["is_http_5xx"] = df["status_code"] >= 500
    df["is_slow_request"] = df["latency_ms"] > 500
    for c in COUNT_COLS:
        df[c] = df[c].fillna(False).astype(bool)
    return df


def windowed_metrics(df: pd.DataFrame) -> pd.DataFrame:
    """1-minute windows per (source_type, run_type, service). Silent minutes inside each
    group's active span are kept as zero-volume rows so rates/baselines are per real minute."""
    df = df.copy()
    df["window_start"] = df["timestamp"].dt.floor(WINDOW)
    g = df.groupby(KEYS + ["window_start"], observed=True)

    agg = g.size().rename("log_volume").to_frame()
    for flag, col in COUNT_COLS.items():
        agg[col] = g[flag].sum().astype("int64")

    lat = df[df["latency_ms"] > 0].groupby(KEYS + ["window_start"], observed=True)["latency_ms"]
    agg["avg_latency_ms"] = lat.mean()
    agg["p95_latency_ms"] = lat.quantile(0.95)
    agg = agg.reset_index()

    # Fill empty minutes per group
    filled = []
    for key, sub in agg.groupby(KEYS, observed=True):
        full = pd.date_range(sub["window_start"].min(), sub["window_start"].max(), freq=WINDOW)
        sub = sub.set_index("window_start").reindex(full)
        sub.index.name = "window_start"
        for k, v in zip(KEYS, key):
            sub[k] = v
        filled.append(sub.reset_index())
    out = pd.concat(filled, ignore_index=True)

    int_cols = ["log_volume"] + list(COUNT_COLS.values())
    out[int_cols] = out[int_cols].fillna(0).astype("int64")
    out[["avg_latency_ms", "p95_latency_ms"]] = out[["avg_latency_ms", "p95_latency_ms"]].fillna(0.0)
    out["error_rate"] = out["error_count"] / out["log_volume"].clip(lower=1)

    cols = KEYS + ["window_start", "log_volume", "error_count", "warn_count",
                   "auth_failure_count", "timeout_restart_count", "http_5xx",
                   "slow_request_count", "error_rate", "avg_latency_ms", "p95_latency_ms"]
    return out[cols].sort_values(["window_start"] + KEYS, kind="mergesort").reset_index(drop=True)


def _stats(s: pd.Series) -> dict:
    s = s.astype(float)
    if s.empty:
        return {"mean": 0.0, "std": 0.0, "p50": 0.0, "p95": 0.0, "p99": 0.0, "max": 0.0}
    return {
        "mean": round(float(s.mean()), 4),
        "std": round(float(s.std(ddof=0)), 4),
        "p50": round(float(s.quantile(0.50)), 4),
        "p95": round(float(s.quantile(0.95)), 4),
        "p99": round(float(s.quantile(0.99)), 4),
        "max": round(float(s.max()), 4),
    }


def baseline_block(events: pd.DataFrame, win: pd.DataFrame) -> dict:
    lat = events.loc[events["latency_ms"] > 0, "latency_ms"]
    return {
        "total_logs": int(len(events)),
        "window_minutes": int(len(win)),
        "active_minutes": int((win["log_volume"] > 0).sum()),
        "time_span_aligned": [str(events["timestamp"].min()), str(events["timestamp"].max())],
        "totals": {col: int(events[flag].sum()) for flag, col in COUNT_COLS.items()},
        "overall_error_rate": round(float(events["is_error"].mean()), 6) if len(events) else 0.0,
        "level_counts": {k: int(v) for k, v in events["level"].value_counts().items()},
        "per_minute": {
            "log_volume": _stats(win["log_volume"]),
            "error_count": _stats(win["error_count"]),
            "warn_count": _stats(win["warn_count"]),
            "auth_failure_count": _stats(win["auth_failure_count"]),
            "timeout_restart_count": _stats(win["timeout_restart_count"]),
            "error_rate": _stats(win.loc[win["log_volume"] > 0, "error_rate"]),
        },
        "latency_ms": ({"requests_with_latency": int(len(lat)), **_stats(lat)}
                       if len(lat) else None),
    }


def top_error_templates(events: pd.DataFrame, n: int = 5) -> list[dict]:
    err = events[events["is_error"]]
    if err.empty:
        return []
    top = (err.groupby(["template_id", "template"], observed=True).size()
              .sort_values(ascending=False).head(n))
    total = len(err)
    return [{"template_id": tid, "template": tpl, "count": int(c),
             "share_of_errors": round(c / total, 4)} for (tid, tpl), c in top.items()]


def main() -> dict:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    df = pd.read_parquet(STRUCTURED_PARQUET)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df = flag_events(df)

    win = windowed_metrics(df)
    win.to_parquet(WINDOWED_PARQUET, index=False)
    print(f"[metrics] {len(win):,} one-minute windows across "
          f"{win.groupby(KEYS, observed=True).ngroups} (source, run, service) groups")

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "window": WINDOW,
        "notes": "per_minute stats include zero-volume minutes inside each group's active span; "
                 "error_rate stats use only minutes with log_volume > 0; latency stats use rows "
                 "with latency_ms > 0.",
        "event_definitions": {
            "is_error": "level in [ERROR, CRITICAL]",
            "is_warn": "level == WARN",
            "is_auth_failure": AUTH_FAIL_PAT,
            "is_timeout_or_restart": TIMEOUT_RESTART_PAT,
            "is_http_5xx": "status_code >= 500",
            "is_slow_request": "latency_ms > 500",
        },
        "by_source_type": {},
    }
    for st in SOURCE_TYPES:
        ev = df[df["source_type"] == st]
        if ev.empty:
            continue
        w = win[win["source_type"] == st]
        # Source-level per-minute series: sum services first, then compute stats.
        w_src = (w.groupby(["run_type", "window_start"], observed=True)
                   [["log_volume", "error_count", "warn_count", "auth_failure_count",
                     "timeout_restart_count"]].sum().reset_index())
        w_src["error_rate"] = w_src["error_count"] / w_src["log_volume"].clip(lower=1)
        block = baseline_block(ev, w_src)
        block["run_types"] = {}
        for rt, ev_rt in ev.groupby("run_type", observed=True):
            block["run_types"][rt] = baseline_block(ev_rt, w_src[w_src["run_type"] == rt])
        block["services"] = {}
        for svc, ev_svc in ev.groupby("service", observed=True):
            block["services"][svc] = baseline_block(ev_svc, w[w["service"] == svc])
        block["top_error_templates"] = top_error_templates(ev)
        summary["by_source_type"][st] = block

    BASELINE_JSON.write_text(json.dumps(summary, indent=2, default=str))
    for st, b in summary["by_source_type"].items():
        pm = b["per_minute"]
        print(f"[metrics] {st:<14} logs={b['total_logs']:>9,}  errors={b['totals']['error_count']:>7,}  "
              f"err/min mean={pm['error_count']['mean']:.2f} p95={pm['error_count']['p95']:.1f}  "
              f"services={len(b['services'])}")
    print(f"[metrics] wrote {WINDOWED_PARQUET.relative_to(ROOT)}, {BASELINE_JSON.relative_to(ROOT)}")
    return summary


if __name__ == "__main__":
    main()
