"""M1 step 2 - unified multi-format parser + Drain3 template mining + timeline alignment.

Every .log file in data/ is parsed into ONE schema:

    source_type, run_type, source_file, line_no, raw_timestamp, timestamp,
    service, component, level, req_id, status_code, latency_ms, message,
    template_id, template

Malformed lines are skipped and counted, never fatal.
"""
from __future__ import annotations

import json
import re
import sys
import time
from datetime import datetime
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    APACHE_RE, OPENSSH_RE, OPENSTACK_RE, OUT_DIR, PARSE_STATS_JSON, ROOT,
    SOURCE_TYPES, STRUCTURED_PARQUET, STRUCTURED_SAMPLE_CSV, detect_source_type,
    discover_logs, run_type_for,
)

ANCHOR = pd.Timestamp("2026-12-01 00:00:00")
SSH_BASE_YEAR = 2026
SAMPLE_ROWS_PER_SOURCE = 200

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

# --- field extractors -------------------------------------------------------
REQ_ID_RE = re.compile(r"req-[a-f0-9-]+")
STATUS_RE = re.compile(r"status:\s*(\d{3})")
TIME_RE = re.compile(r"time:\s*([\d.]+)")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
APACHE_CLIENT_RE = re.compile(r"client\s+([\d.]+)")

OPENSTACK_LEVELS = {"WARNING": "WARN", "FATAL": "CRITICAL"}
APACHE_LEVELS = {
    "notice": "INFO", "info": "INFO", "debug": "DEBUG",
    "warn": "WARN", "warning": "WARN",
    "error": "ERROR",
    "crit": "CRITICAL", "alert": "CRITICAL", "emerg": "CRITICAL",
}

SSH_CRITICAL = re.compile(r"break-in|fatal|segfault", re.I)
SSH_ERROR = re.compile(
    r"failed password|authentication failure|invalid user|refused|error|bad protocol", re.I)
SSH_WARN = re.compile(r"did not receive|disconnecting|timeout|closed by", re.I)
SSH_AUTH_FAIL = re.compile(
    r"failed password|authentication failure|invalid user|break-in", re.I)

# Apache component: a module / function tag at the start of the message, or a [bracketed] tag.
APACHE_COMPONENT_RES = [
    re.compile(r"^(mod_\w+)"),                 # mod_jk child workerEnv ...
    re.compile(r"^(\w+?)(?:\.\w+)?\(\)"),      # jk2_init() / workerEnv.init()
    re.compile(r"^\[(\w+)"),                   # [client 1.2.3.4] ...
]


def _num(rx: re.Pattern, text: str, cast, default):
    m = rx.search(text)
    if not m:
        return default
    try:
        return cast(m.group(1))
    except ValueError:
        return default


# --- per-format line parsers (return dict or None) ---------------------------
def parse_openstack(line: str, _state: dict) -> dict | None:
    m = OPENSTACK_RE.match(line)
    if not m:
        return None
    g = m.groupdict()
    ts = pd.to_datetime(f"{g['date']} {g['time']}", errors="coerce")
    if pd.isna(ts):
        return None
    content = g["content"].strip()
    addr = g["addr"] or ""
    req = REQ_ID_RE.search(addr) or REQ_ID_RE.search(content)
    level = g["level"].upper()
    latency_s = _num(TIME_RE, content, float, 0.0)
    return {
        "raw_timestamp": ts,
        "service": g["logrecord"].split(".", 1)[0],
        "component": g["component"],
        "level": OPENSTACK_LEVELS.get(level, level),
        "req_id": req.group(0) if req else "",
        "status_code": _num(STATUS_RE, content, int, 0),
        "latency_ms": latency_s * 1000.0,
        "message": content,
    }


def parse_openssh(line: str, state: dict) -> dict | None:
    m = OPENSSH_RE.match(line)
    if not m:
        return None
    g = m.groupdict()
    month = MONTHS.get(g["month"])
    if month is None:
        return None
    # Syslog has no year: start at 2026 and roll the year forward when the month
    # wraps (e.g. Dec -> Jan), so multi-month SSH logs stay monotonic.
    prev = state.get("prev_month")
    if prev is not None and month < prev:
        state["year"] = state.get("year", SSH_BASE_YEAR) + 1
    state["prev_month"] = month
    year = state.setdefault("year", SSH_BASE_YEAR)
    try:
        ts = datetime.strptime(f"{year} {g['month']} {int(g['day']):02d} {g['time']}",
                               "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    content = g["content"].strip()
    if SSH_CRITICAL.search(content):
        level = "CRITICAL"
    elif SSH_ERROR.search(content):
        level = "ERROR"
    elif SSH_WARN.search(content):
        level = "WARN"
    else:
        level = "INFO"
    ip = IP_RE.search(content)
    return {
        "raw_timestamp": pd.Timestamp(ts),
        "service": "openssh-sshd",
        "component": g["host"],
        "level": level,
        "req_id": ip.group(0) if ip else "",
        "status_code": 401 if SSH_AUTH_FAIL.search(content) else 0,
        "latency_ms": 0.0,
        "message": content,
    }


def parse_apache(line: str, _state: dict) -> dict | None:
    m = APACHE_RE.match(line)
    if not m:
        return None
    g = m.groupdict()
    try:
        ts = datetime.strptime(
            f"{g['year']} {g['month']} {int(g['day']):02d} {g['time']}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    content = g["content"].strip()
    level = APACHE_LEVELS.get(g["level"].lower(), g["level"].upper())
    component = "httpd"
    for rx in APACHE_COMPONENT_RES:
        cm = rx.match(content)
        if cm:
            component = cm.group(1)
            break
    client = APACHE_CLIENT_RE.search(content)
    return {
        "raw_timestamp": pd.Timestamp(ts),
        "service": "apache-httpd",
        "component": component,
        "level": level,
        "req_id": client.group(1) if client else "",
        "status_code": 500 if level in ("ERROR", "CRITICAL") else 0,
        "latency_ms": 0.0,
        "message": content,
    }


PARSERS = {
    "infra_cloud": parse_openstack,
    "auth_security": parse_openssh,
    "web_app": parse_apache,
}


# --- Drain3 ------------------------------------------------------------------
def build_miner():
    from drain3 import TemplateMiner
    from drain3.masking import MaskingInstruction
    from drain3.template_miner_config import TemplateMinerConfig

    cfg = TemplateMinerConfig()
    cfg.profiling_enabled = False
    cfg.drain_sim_th = 0.4
    cfg.drain_depth = 4
    cfg.drain_max_children = 100
    cfg.parametrize_numeric_tokens = True
    cfg.masking_instructions = [
        MaskingInstruction(r"req-[a-f0-9-]+", "REQ"),
        MaskingInstruction(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", "UUID"),
        MaskingInstruction(r"\b[0-9a-f]{32}\b", "HEX"),
        MaskingInstruction(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b", "IP"),
        MaskingInstruction(r"(?<=[^A-Za-z0-9])(\-?\+?\d+(?:\.\d+)?)(?=[^A-Za-z0-9]|$)", "NUM"),
    ]
    return TemplateMiner(config=cfg)


def mine_templates(df: pd.DataFrame) -> pd.DataFrame:
    """Run Drain3 over `message`. Identical messages are mined once (big speed-up on
    repetitive logs) and every row gets its cluster's FINAL template, so the same
    template_id always maps to the same template string."""
    miner = build_miner()
    msg_to_cluster: dict[str, int] = {}
    for msg in df["message"].unique():
        res = miner.add_log_message(msg if msg else "<empty>")
        msg_to_cluster[msg] = res["cluster_id"]
    final = {c.cluster_id: c.get_template() for c in miner.drain.clusters}
    cluster_ids = df["message"].map(msg_to_cluster)
    df["template_id"] = cluster_ids.map(lambda c: f"T{int(c):04d}")
    df["template"] = cluster_ids.map(final)
    return df


# --- main --------------------------------------------------------------------
def parse_file(path: Path, source_type: str, run_type: str) -> tuple[list[dict], dict]:
    parser = PARSERS[source_type]
    state: dict = {}
    rows, total, skipped, blank = [], 0, 0, 0
    examples: list[str] = []
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line_no, line in enumerate(fh, 1):
            line = line.rstrip("\r\n")
            if not line.strip():
                blank += 1
                continue
            total += 1
            try:
                rec = parser(line, state)
            except Exception:  # fault tolerant: never crash on a single line
                rec = None
            if rec is None:
                skipped += 1
                if len(examples) < 3:
                    examples.append(line[:200])
                continue
            rec.update(source_type=source_type, run_type=run_type,
                       source_file=path.name, line_no=line_no)
            rows.append(rec)
    stats = {"file": path.name, "source_type": source_type, "run_type": run_type,
             "non_blank_lines": total, "blank_lines": blank, "parsed_rows": len(rows),
             "skipped_lines": skipped, "skipped_examples": examples}
    return rows, stats


def main() -> dict:
    t0 = time.time()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    all_rows: list[dict] = []
    file_stats: list[dict] = []

    for path in discover_logs():
        source_type, method = detect_source_type(path)
        if source_type not in PARSERS:
            print(f"[parse] skip {path.name}: unknown source type")
            file_stats.append({"file": path.name, "source_type": "unknown",
                               "parsed_rows": 0, "skipped_lines": 0, "note": "unclassified"})
            continue
        rows, stats = parse_file(path, source_type, run_type_for(path.name))
        stats["classified_by"] = method
        file_stats.append(stats)
        all_rows.extend(rows)
        print(f"[parse] {path.name:<34} {source_type:<14} parsed={stats['parsed_rows']:>9,} "
              f"skipped={stats['skipped_lines']:>7,}")

    if not all_rows:
        raise SystemExit("[parse] No rows parsed from any file.")

    df = pd.DataFrame(all_rows)
    df["raw_timestamp"] = pd.to_datetime(df["raw_timestamp"])

    # Timeline alignment: each source_type's earliest event -> ANCHOR, offsets preserved.
    src_min = df.groupby("source_type")["raw_timestamp"].transform("min")
    df["timestamp"] = ANCHOR + (df["raw_timestamp"] - src_min)

    print(f"[parse] mining templates with Drain3 over {df['message'].nunique():,} unique messages ...")
    df = mine_templates(df)

    cols = ["timestamp", "raw_timestamp", "source_type", "run_type", "source_file", "line_no",
            "service", "component", "level", "req_id", "status_code", "latency_ms",
            "message", "template_id", "template"]
    df = df[cols].sort_values(["timestamp", "source_type", "source_file", "line_no"],
                              kind="mergesort").reset_index(drop=True)
    df["status_code"] = df["status_code"].astype("int32")
    df["latency_ms"] = df["latency_ms"].astype("float64")
    df["line_no"] = df["line_no"].astype("int64")
    for c in ["source_type", "run_type", "source_file", "service", "component", "level",
              "template_id"]:
        df[c] = df[c].astype("string")

    df.to_parquet(STRUCTURED_PARQUET, index=False)

    # Balanced preview: up to 200 rows per source_type, spread evenly through each timeline.
    parts = []
    for st in SOURCE_TYPES:
        sub = df[df["source_type"] == st]
        if len(sub) > SAMPLE_ROWS_PER_SOURCE:
            idx = pd.Series(range(SAMPLE_ROWS_PER_SOURCE)) * (len(sub) - 1) // (SAMPLE_ROWS_PER_SOURCE - 1)
            sub = sub.iloc[idx.values]
        parts.append(sub)
    sample = pd.concat(parts).sort_values("timestamp", kind="mergesort")
    sample.to_csv(STRUCTURED_SAMPLE_CSV, index=False)

    per_source = {}
    for st in SOURCE_TYPES:
        sub = df[df["source_type"] == st]
        fs = [f for f in file_stats if f.get("source_type") == st]
        per_source[st] = {
            "parsed_rows": int(len(sub)),
            "skipped_lines": int(sum(f.get("skipped_lines", 0) for f in fs)),
            "files": len(fs),
            "raw_start": str(sub["raw_timestamp"].min()) if len(sub) else None,
            "raw_end": str(sub["raw_timestamp"].max()) if len(sub) else None,
            "aligned_start": str(sub["timestamp"].min()) if len(sub) else None,
            "aligned_end": str(sub["timestamp"].max()) if len(sub) else None,
            "services": sorted(sub["service"].dropna().unique().tolist()),
            "levels": {k: int(v) for k, v in sub["level"].value_counts().items()},
            "unique_templates": int(sub["template_id"].nunique()),
        }
    stats = {
        "total_parsed_rows": int(len(df)),
        "total_skipped_lines": int(sum(f.get("skipped_lines", 0) for f in file_stats)),
        "unique_services": sorted(df["service"].unique().tolist()),
        "unique_templates": int(df["template_id"].nunique()),
        "timeline_anchor": str(ANCHOR),
        "per_source_type": per_source,
        "files": file_stats,
        "elapsed_sec": round(time.time() - t0, 2),
    }
    PARSE_STATS_JSON.write_text(json.dumps(stats, indent=2))
    print(f"[parse] rows={len(df):,}  templates={stats['unique_templates']:,}  "
          f"skipped={stats['total_skipped_lines']:,}  ({stats['elapsed_sec']}s)")
    print(f"[parse] wrote {STRUCTURED_PARQUET.relative_to(ROOT)}, "
          f"{STRUCTURED_SAMPLE_CSV.relative_to(ROOT)} ({len(sample)} rows), "
          f"{PARSE_STATS_JSON.relative_to(ROOT)}")
    return stats


if __name__ == "__main__":
    main()
