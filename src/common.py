"""Shared paths, line-format regexes and source classification for LogPulse Milestone 1."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
OUT_DIR = ROOT / "outputs"
CHART_DIR = OUT_DIR / "charts"

PROFILE_JSON = OUT_DIR / "m1_dataset_profile.json"
STRUCTURED_PARQUET = OUT_DIR / "structured_logs.parquet"
STRUCTURED_SAMPLE_CSV = OUT_DIR / "structured_logs_sample.csv"
PARSE_STATS_JSON = OUT_DIR / "m1_parse_stats.json"
WINDOWED_PARQUET = OUT_DIR / "windowed_metrics.parquet"
BASELINE_JSON = OUT_DIR / "m1_baseline_summary.json"

SOURCE_TYPES = ["infra_cloud", "auth_security", "web_app"]
SOURCE_LABELS = {
    "infra_cloud": "OpenStack (infra_cloud)",
    "auth_security": "OpenSSH (auth_security)",
    "web_app": "Apache (web_app)",
}

# ---------------------------------------------------------------------------
# Line formats
# ---------------------------------------------------------------------------
# OpenStack: <Logrecord> <Date> <Time> <Pid> <Level> <Component> [<ADDR>] <Content>
# The [ADDR] block is optional (some nova lines carry "[-]" or nothing at all).
OPENSTACK_RE = re.compile(
    r"^(?P<logrecord>\S+)\s+"
    r"(?P<date>\d{4}-\d{2}-\d{2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+"
    r"(?P<pid>\d+)\s+"
    r"(?P<level>[A-Z]+)\s+"
    r"(?P<component>\S+)\s+"
    r"(?:\[(?P<addr>[^\]]*)\]\s*)?"
    r"(?P<content>.*)$"
)

# OpenSSH: <Month> <Day> <Time> <Host> sshd[<Pid>]: <Content>
OPENSSH_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+"
    r"(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<proc>sshd)\[(?P<pid>\d+)\]:\s*"
    r"(?P<content>.*)$"
)

# Apache: [<Weekday> <Month> <Day> <Time> <Year>] [<Level>] <Content>
APACHE_RE = re.compile(
    r"^\[(?P<weekday>[A-Z][a-z]{2})\s+"
    r"(?P<month>[A-Z][a-z]{2})\s+"
    r"(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<year>\d{4})\]\s+"
    r"\[(?P<level>[a-zA-Z]+)\]\s*"
    r"(?P<content>.*)$"
)

LINE_PATTERNS = {
    "infra_cloud": OPENSTACK_RE,
    "auth_security": OPENSSH_RE,
    "web_app": APACHE_RE,
}


def classify_by_name(name: str) -> str | None:
    n = name.lower()
    if "openstack" in n:
        return "infra_cloud"
    if "openssh" in n or "ssh" in n:
        return "auth_security"
    if "apache" in n:
        return "web_app"
    return None


def classify_by_lines(lines: list[str]) -> str | None:
    """Fallback: whichever format regex matches the most of the sampled lines."""
    best, best_hits = None, 0
    for source_type, rx in LINE_PATTERNS.items():
        hits = sum(1 for ln in lines if rx.match(ln))
        if hits > best_hits:
            best, best_hits = source_type, hits
    return best


def run_type_for(name: str) -> str:
    return "abnormal" if "abnormal" in name.lower() else "normal"


def discover_logs() -> list[Path]:
    return sorted(p for p in DATA_DIR.rglob("*.log") if p.is_file())


def head_lines(path: Path, n: int) -> list[str]:
    out = []
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\r\n")
            if line.strip():
                out.append(line)
            if len(out) >= n:
                break
    return out


def detect_source_type(path: Path) -> tuple[str | None, str]:
    """Return (source_type, method) where method is 'filename' or 'line_pattern'."""
    st = classify_by_name(path.name)
    if st:
        return st, "filename"
    return classify_by_lines(head_lines(path, 50)), "line_pattern"
