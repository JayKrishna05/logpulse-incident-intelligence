"""M1 step 1 - multi-source ingestion & exploration.

Discovers every .log file under data/, classifies source_type and run_type,
records size / line counts / sample lines, and writes outputs/m1_dataset_profile.json.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    DATA_DIR, OUT_DIR, PROFILE_JSON, ROOT, detect_source_type, discover_logs,
    head_lines, run_type_for,
)


def count_lines(path: Path) -> int:
    n, last = 0, b""
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            n += chunk.count(b"\n")
            last = chunk[-1:]
    # count a final line without trailing newline
    if last and last != b"\n":
        n += 1
    return n


def main() -> dict:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    files = discover_logs()
    if not files:
        raise SystemExit(f"[explore] No .log files found in {DATA_DIR}")

    records = []
    for path in files:
        source_type, method = detect_source_type(path)
        records.append({
            "file": str(path.relative_to(ROOT)),
            "file_name": path.name,
            "source_type": source_type or "unknown",
            "classified_by": method,
            "run_type": run_type_for(path.name),
            "line_count": count_lines(path),
            "size_mb": round(path.stat().st_size / (1024 * 1024), 4),
            "sample_lines": head_lines(path, 5),
        })

    by_source: dict[str, dict] = {}
    for r in records:
        s = by_source.setdefault(r["source_type"], {"files": 0, "lines": 0, "size_mb": 0.0})
        s["files"] += 1
        s["lines"] += r["line_count"]
        s["size_mb"] = round(s["size_mb"] + r["size_mb"], 4)

    profile = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "data_dir": str(DATA_DIR.relative_to(ROOT)),
        "total_files": len(records),
        "total_lines": sum(r["line_count"] for r in records),
        "total_size_mb": round(sum(r["size_mb"] for r in records), 4),
        "by_source_type": by_source,
        "files": records,
    }
    PROFILE_JSON.write_text(json.dumps(profile, indent=2))

    # Summary table
    hdr = f"{'file':<34} {'source_type':<14} {'run_type':<9} {'by':<12} {'lines':>10} {'MB':>9}"
    print("\n[explore] Dataset profile")
    print(hdr)
    print("-" * len(hdr))
    for r in records:
        print(f"{r['file_name'][:34]:<34} {r['source_type']:<14} {r['run_type']:<9} "
              f"{r['classified_by']:<12} {r['line_count']:>10,} {r['size_mb']:>9.3f}")
    print("-" * len(hdr))
    print(f"{'TOTAL':<34} {'':<14} {'':<9} {'':<12} {profile['total_lines']:>10,} "
          f"{profile['total_size_mb']:>9.3f}")
    unknown = [r["file_name"] for r in records if r["source_type"] == "unknown"]
    if unknown:
        print(f"[explore] WARNING: could not classify {unknown}; they will be skipped by the parser.")
    print(f"[explore] wrote {PROFILE_JSON.relative_to(ROOT)}")
    return profile


if __name__ == "__main__":
    main()
