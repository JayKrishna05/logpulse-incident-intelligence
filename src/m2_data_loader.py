"""Milestone 2 - Data loader that reuses Milestone 1 outputs cleanly without leakage."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pandas as pd

from src.m1_metrics import flag_events, windowed_metrics

PROJECT_ROOT = Path(__file__).resolve().parent.parent
OUTPUTS_DIR = PROJECT_ROOT / "outputs"
STRUCTURED_PARQUET = OUTPUTS_DIR / "structured_logs.parquet"
M2_WINDOWED_PARQUET = OUTPUTS_DIR / "m2_windowed_metrics.parquet"

SOURCE_DISPLAY_MAP = {
    "infra_cloud": "openstack",
    "web_app": "apache",
    "auth_security": "openssh",
}


def load_deduplicated_logs(
    structured_parquet: Path = STRUCTURED_PARQUET,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Load M1 structured logs and remove OpenStack_2k.log duplicate prefix.

    Verification in repository audit showed all 2,000 rows of OpenStack_2k.log
    are an exact prefix of openstack_normal1.log. Removing it in M2 prevents
    double-counting and train/test leakage while preserving M1 outputs unchanged.
    """
    if not structured_parquet.exists():
        raise FileNotFoundError(
            f"Missing M1 structured logs at {structured_parquet}. Run run_milestone1.py first."
        )

    raw_df = pd.read_parquet(structured_parquet)
    raw_count = int(len(raw_df))

    dup_mask = raw_df["source_file"] == "OpenStack_2k.log"
    removed_duplicates = int(dup_mask.sum())
    df = raw_df.loc[~dup_mask].copy()

    df["raw_timestamp"] = pd.to_datetime(df["raw_timestamp"])
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["source"] = df["source_type"].map(SOURCE_DISPLAY_MAP).fillna(df["source_type"])

    flagged_df = flag_events(df.copy())
    flagged_df = flagged_df.sort_values(
        ["source_type", "run_type", "raw_timestamp"], kind="mergesort"
    ).reset_index(drop=True)

    meta = {
        "m1_total_rows": raw_count,
        "deduplicated_rows": int(len(flagged_df)),
        "removed_duplicate_rows": removed_duplicates,
        "duplicate_file_excluded": "OpenStack_2k.log" if removed_duplicates > 0 else None,
        "by_source": {
            str(src): {
                "rows": int(len(grp)),
                "files": sorted(grp["source_file"].unique().tolist()),
                "run_types": sorted(grp["run_type"].unique().tolist()),
                "raw_start": str(grp["raw_timestamp"].min()),
                "raw_end": str(grp["raw_timestamp"].max()),
            }
            for src, grp in flagged_df.groupby("source", sort=True)
        },
    }
    return flagged_df, meta


def compute_clean_windowed_metrics(
    flagged_df: pd.DataFrame,
    output_parquet: Path = M2_WINDOWED_PARQUET,
) -> pd.DataFrame:
    """Compute 1-minute windows using raw_timestamp per independent (source_type, run_type, service).

    Using raw_timestamp avoids M1's cross-run gap artifact inside infra_cloud while also
    preserving aligned_timestamp for reference.
    """
    tmp = flagged_df.copy()
    tmp["aligned_timestamp"] = tmp["timestamp"]
    tmp["timestamp"] = tmp["raw_timestamp"]
    windowed = windowed_metrics(tmp).rename(columns={"window_start": "timestamp"})

    # Map aligned timestamp offset back onto each window for optional reference
    offsets = (
        flagged_df.groupby(["source_type", "run_type"])
        .apply(
            lambda g: g["timestamp"].min() - g["raw_timestamp"].min(),
            include_groups=False,
        )
        .to_dict()
    )
    windowed["source"] = windowed["source_type"].map(SOURCE_DISPLAY_MAP).fillna(windowed["source_type"])
    windowed["aligned_timestamp"] = windowed.apply(
        lambda r: pd.Timestamp(r["timestamp"])
        + offsets.get((r["source_type"], r["run_type"]), pd.Timedelta(0)),
        axis=1,
    )

    output_parquet.parent.mkdir(parents=True, exist_ok=True)
    windowed.to_parquet(output_parquet, index=False, engine="pyarrow")
    return windowed
