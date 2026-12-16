"""LogPulse Milestone 1 runner: explore -> parse -> metrics -> visualize, then verify.

Usage:  python run_milestone1.py
Exit code is non-zero if any step fails, any source parses 0 rows, or any output is
missing/empty.
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
OUT = ROOT / "outputs"
CHARTS = OUT / "charts"

STEPS = ["m1_explore.py", "m1_parse.py", "m1_metrics.py", "m1_visualize.py"]
SOURCE_TYPES = ["infra_cloud", "auth_security", "web_app"]
EXPECTED_OUTPUTS = [
    OUT / "m1_dataset_profile.json",
    OUT / "structured_logs.parquet",
    OUT / "structured_logs_sample.csv",
    OUT / "windowed_metrics.parquet",
    OUT / "m1_baseline_summary.json",
    OUT / "m1_parse_stats.json",
    CHARTS / "01_multisource_error_trends.png",
    CHARTS / "02_openstack_latency_and_auth_spikes.png",
    CHARTS / "03_service_event_breakdown.png",
]


def run_step(script: str) -> float:
    print(f"\n{'=' * 78}\n>> {script}\n{'=' * 78}", flush=True)
    t0 = time.time()
    res = subprocess.run([sys.executable, str(SRC / script)], cwd=ROOT)
    if res.returncode != 0:
        raise SystemExit(f"\n[runner] {script} failed with exit code {res.returncode}")
    return time.time() - t0


def verify() -> bool:
    import pandas as pd

    ok = True
    print(f"\n{'=' * 78}\nMILESTONE 1 VERIFICATION REPORT\n{'=' * 78}")

    stats = json.loads((OUT / "m1_parse_stats.json").read_text())
    df = pd.read_parquet(OUT / "structured_logs.parquet",
                         columns=["source_type", "service", "template_id"])
    counts = df["source_type"].value_counts()

    print("\nParsed rows per source_type")
    print(f"  {'source_type':<15} {'parsed':>10} {'skipped':>9} {'files':>6}  status")
    for st in SOURCE_TYPES:
        n = int(counts.get(st, 0))
        ps = stats["per_source_type"].get(st, {})
        status = "OK" if n > 0 else "FAIL (0 rows)"
        ok &= n > 0
        print(f"  {st:<15} {n:>10,} {ps.get('skipped_lines', 0):>9,} {ps.get('files', 0):>6}  {status}")
        if n == 0:
            bad = [f for f in stats["files"] if f.get("source_type") == st]
            for f in bad:
                for ex in f.get("skipped_examples", []):
                    print(f"      unparsed example ({f['file']}): {ex}")
    print(f"  {'TOTAL':<15} {len(df):>10,} {stats['total_skipped_lines']:>9,}")

    services = sorted(df["service"].unique().tolist())
    print(f"\nUnique services ({len(services)}): {', '.join(services)}")
    print(f"Unique Drain3 templates: {df['template_id'].nunique():,}")
    for st in SOURCE_TYPES:
        print(f"  {st:<15} {stats['per_source_type'].get(st, {}).get('unique_templates', 0):>6,}")

    print("\nOutput files")
    for p in EXPECTED_OUTPUTS:
        exists = p.exists() and p.stat().st_size > 0
        ok &= exists
        size = f"{p.stat().st_size / 1024:,.1f} KB" if p.exists() else "missing"
        print(f"  [{'OK' if exists else 'FAIL'}] {str(p.relative_to(ROOT)):<52} {size}")

    print("\nCharts")
    for p in sorted(CHARTS.glob("*.png")):
        print(f"  {p.relative_to(ROOT)}")

    print(f"\nRESULT: {'PASS' if ok else 'FAIL'}")
    return ok


def main() -> None:
    t0 = time.time()
    timings = {s: run_step(s) for s in STEPS}
    ok = verify()
    print("\nStep timings: " + ", ".join(f"{s.replace('.py', '')}={t:.1f}s"
                                        for s, t in timings.items())
          + f"  | total={time.time() - t0:.1f}s")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()