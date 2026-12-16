"""M1 step 4 - presentation charts (PNG) in outputs/charts/."""
from __future__ import annotations

import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.dates as mdates  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
import seaborn as sns  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    CHART_DIR, ROOT, SOURCE_LABELS, SOURCE_TYPES, STRUCTURED_PARQUET, WINDOWED_PARQUET,
)

# Validated categorical palette (fixed order, colour follows the entity).
SOURCE_COLORS = {"infra_cloud": "#257de0", "auth_security": "#f47230", "web_app": "#00b894"}
EVENT_COLORS = ["#257de0", "#f47230", "#00b894", "#f2a600"]
TEXT, TEXT_2, GRID = "#191919", "#666666", "#e6e6e6"

CHART_1 = CHART_DIR / "01_multisource_error_trends.png"
CHART_2 = CHART_DIR / "02_openstack_latency_and_auth_spikes.png"
CHART_3 = CHART_DIR / "03_service_event_breakdown.png"


def _style():
    sns.set_theme(style="white", context="notebook")
    plt.rcParams.update({
        "figure.dpi": 110, "savefig.dpi": 160, "savefig.bbox": "tight",
        "font.size": 10, "axes.titlesize": 11, "axes.titleweight": "bold",
        "axes.titlelocation": "left", "axes.labelcolor": TEXT_2, "axes.edgecolor": "#cccccc",
        "xtick.color": TEXT_2, "ytick.color": TEXT_2, "text.color": TEXT,
        "axes.spines.top": False, "axes.spines.right": False,
        "axes.grid": True, "axes.grid.axis": "y", "grid.color": GRID, "grid.linewidth": 0.8,
        "legend.frameon": False,
    })


def _time_axis(ax):
    loc = mdates.AutoDateLocator(minticks=4, maxticks=8)
    ax.xaxis.set_major_locator(loc)
    ax.xaxis.set_major_formatter(mdates.ConciseDateFormatter(loc))


def _empty_note(ax, text):
    ax.text(0.5, 0.5, text, transform=ax.transAxes, ha="center", va="center",
            color=TEXT_2, fontsize=10)


def chart_error_trends(win: pd.DataFrame) -> Path:
    fig, axes = plt.subplots(len(SOURCE_TYPES), 1, figsize=(12, 8.5), constrained_layout=True)
    for ax, st in zip(axes, SOURCE_TYPES):
        sub = win[win["source_type"] == st]
        ax.set_title(SOURCE_LABELS[st])
        ax.set_ylabel("errors / min")
        if sub.empty:
            _empty_note(ax, "no data for this source")
            continue
        series = (sub.groupby(["run_type", "window_start"], observed=True)["error_count"]
                     .sum().reset_index())
        for rt, s in series.groupby("run_type", observed=True):
            ax.plot(s["window_start"], s["error_count"], color=SOURCE_COLORS[st], lw=1.6,
                    ls="-" if rt == "normal" else "--", label=f"{rt} run")
        if series["run_type"].nunique() > 1:
            ax.legend(loc="upper right", fontsize=9)
        total = int(series["error_count"].sum())
        ax.text(0.995, 1.02, f"{total:,} errors total", transform=ax.transAxes,
                ha="right", va="bottom", color=TEXT_2, fontsize=9)
        if total == 0:
            _empty_note(ax, "no ERROR/CRITICAL events in this source")
        ax.set_ylim(bottom=0)
        _time_axis(ax)
    axes[-1].set_xlabel("aligned timeline (each source's first event anchored at 2026-12-01 00:00)")
    fig.suptitle("Error events per minute by log domain", x=0.01, ha="left",
                 fontsize=14, fontweight="bold")
    fig.savefig(CHART_1)
    plt.close(fig)
    return CHART_1


def chart_latency_auth(df: pd.DataFrame, win: pd.DataFrame) -> Path:
    fig, (top, bot) = plt.subplots(2, 1, figsize=(12, 7.5), constrained_layout=True)

    # Top: OpenStack p95 latency per minute, computed across all OpenStack services.
    os_lat = df[(df["source_type"] == "infra_cloud") & (df["latency_ms"] > 0)].copy()
    top.set_title("OpenStack p95 API latency per minute")
    top.set_ylabel("p95 latency (ms)")
    if os_lat.empty:
        _empty_note(top, "no OpenStack rows with latency")
    else:
        os_lat["window_start"] = os_lat["timestamp"].dt.floor("1min")
        p95 = os_lat.groupby("window_start")["latency_ms"].quantile(0.95)
        span = pd.date_range(p95.index.min(), p95.index.max(), freq="1min")
        p95 = p95.reindex(span)  # gaps stay as gaps, not fake zeros
        top.plot(p95.index, p95.values, color=SOURCE_COLORS["infra_cloud"], lw=2,
                 marker="o", ms=4 if len(p95) < 120 else 0)
        top.axhline(500, color=TEXT_2, lw=1, ls=":")
        top.text(p95.index.min(), 500, "  slow-request threshold (500 ms)", va="bottom",
                 color=TEXT_2, fontsize=9)
        top.set_ylim(0, max(float(np.nanmax(p95.values)) * 1.15, 560))
        _time_axis(top)

    # Bottom: OpenSSH auth failures per minute.
    ssh = (win[win["source_type"] == "auth_security"]
           .groupby("window_start")["auth_failure_count"].sum())
    bot.set_title("OpenSSH authentication failures per minute")
    bot.set_ylabel("auth failures / min")
    if ssh.empty:
        _empty_note(bot, "no OpenSSH data")
    else:
        c = SOURCE_COLORS["auth_security"]
        bot.fill_between(ssh.index, ssh.values, step="mid", color=c, alpha=0.18, lw=0)
        bot.plot(ssh.index, ssh.values, color=c, lw=1.6, drawstyle="steps-mid")
        thr = ssh.mean() + 3 * ssh.std(ddof=0)
        bot.axhline(thr, color=TEXT_2, lw=1, ls=":")
        bot.text(ssh.index.min(), thr, f"  mean + 3σ = {thr:.1f}/min", va="bottom",
                 color=TEXT_2, fontsize=9)
        bot.set_ylim(bottom=0)
        _time_axis(bot)
    bot.set_xlabel("aligned timeline")
    fig.suptitle("Infra latency vs. auth-failure spikes", x=0.01, ha="left",
                 fontsize=14, fontweight="bold")
    fig.savefig(CHART_2)
    plt.close(fig)
    return CHART_2


def chart_service_breakdown(win: pd.DataFrame) -> Path:
    metrics = [("error_count", "Errors"), ("warn_count", "Warnings"),
               ("auth_failure_count", "Auth failures"),
               ("timeout_restart_count", "Timeout / restart")]
    tot = (win.groupby(["source_type", "service"], observed=True)[[m for m, _ in metrics]]
              .sum().reset_index())
    order = {st: i for i, st in enumerate(SOURCE_TYPES)}
    tot["o"] = tot["source_type"].map(order)
    tot = tot.sort_values(["o", "service"], ascending=[False, False]).reset_index(drop=True)

    n_svc, n_m = len(tot), len(metrics)
    bar_h = 0.8 / n_m
    fig, ax = plt.subplots(figsize=(12, max(4.5, 0.9 * n_svc + 1.5)), constrained_layout=True)
    y = np.arange(n_svc)
    xmax = float(tot[[m for m, _ in metrics]].to_numpy().max() or 1)
    for i, (col, label) in enumerate(metrics):
        # first metric on top within each group
        pos = y + (n_m - 1 - i - (n_m - 1) / 2) * bar_h
        bars = ax.barh(pos, tot[col], height=bar_h * 0.85, color=EVENT_COLORS[i], label=label)
        for b, v in zip(bars, tot[col]):
            if v > 0:
                ax.text(b.get_width() + xmax * 0.006, b.get_y() + b.get_height() / 2,
                        f"{int(v):,}", va="center", fontsize=8, color=TEXT_2)
    ax.set_yticks(y)
    ax.set_yticklabels([f"{r.service}\n({r.source_type})" for r in tot.itertuples()], fontsize=9)
    ax.set_xlim(0, xmax * 1.12)
    ax.grid(axis="x", color=GRID)
    ax.grid(axis="y", visible=False)
    ax.set_xlabel("total events")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, 1.06), ncol=n_m, fontsize=9)
    fig.suptitle("Event breakdown by service", x=0.01, ha="left", fontsize=14,
                 fontweight="bold")
    fig.savefig(CHART_3)
    plt.close(fig)
    return CHART_3


def main() -> list[Path]:
    CHART_DIR.mkdir(parents=True, exist_ok=True)
    _style()
    win = pd.read_parquet(WINDOWED_PARQUET)
    df = pd.read_parquet(STRUCTURED_PARQUET, columns=["timestamp", "source_type", "latency_ms"])
    paths = [chart_error_trends(win), chart_latency_auth(df, win), chart_service_breakdown(win)]
    for p in paths:
        print(f"[visualize] wrote {p.relative_to(ROOT)}")
    return paths


if __name__ == "__main__":
    main()
