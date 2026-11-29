"""Slide-ready figures from a benchmark results directory (design spec S4).

Static PNG (300 dpi) + SVG (text kept as text) per figure. Styling rules: colour-blind-checked
categorical palette in fixed order, one axis per panel (small multiples instead of dual axes),
recessive grid, value labels on bars, legend for ≥ 2 series, and a run_id label. Figures drawn
from FAKE sample data are watermarked.
"""

from __future__ import annotations

import math
import statistics
from collections import defaultdict
from collections.abc import Callable
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402
from matplotlib.ticker import FuncFormatter, MaxNLocator, NullFormatter  # noqa: E402

from pqc_sign.algorithms import ALGORITHMS  # noqa: E402
from pqc_sign.csv_schema import SAMPLE_RUN_ID, read_csv  # noqa: E402

# --------------------------------------------------------------------------- style tokens

FAMILY_COLORS = {  # colour-blind-checked palette, fixed order
    "classical": "#2a78d6",
    "ml-dsa": "#eb6834",
    "slh-dsa": "#1baf7a",
    "hybrid": "#eda100",
}
FAMILY_LABELS = {
    "classical": "Classical (RSA / ECDSA)",
    "ml-dsa": "ML-DSA (FIPS 204)",
    "slh-dsa": "SLH-DSA (FIPS 205)",
    "hybrid": "Hybrid / composite ECDSA + ML-DSA",
}
SERIES = ("#2a78d6", "#eb6834")  # two-series charts: slots 1-2
INK, INK_2, GRID, SURFACE = "#0b0b0b", "#52514e", "#e4e3df", "#fcfcfb"
MODE_LABELS = {
    "pure": "pure",
    "app-prehash": "app pre-hash",
    "hash-slh-dsa": "HashSLH-DSA",
    "app-prehash-stream": "app pre-hash (stream)",
}

plt.rcParams.update(
    {
        "font.family": "DejaVu Sans",
        "font.size": 10,
        "axes.edgecolor": INK_2,
        "axes.labelcolor": INK,
        "axes.titlesize": 12,
        "axes.titleweight": "bold",
        "axes.titlecolor": INK,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.grid": True,
        "axes.axisbelow": True,
        "grid.color": GRID,
        "grid.linewidth": 0.8,
        "xtick.color": INK_2,
        "ytick.color": INK,
        "legend.frameon": False,
        "figure.facecolor": SURFACE,
        "axes.facecolor": SURFACE,
        "savefig.facecolor": SURFACE,
        "svg.fonttype": "none",
    }
)

FIGURES: dict[str, str] = {
    "fig1_time_keygen": "exp1_summary.csv",
    "fig1_time_sign": "exp1_summary.csv",
    "fig1_time_verify": "exp1_summary.csv",
    "fig2_sizes": "exp1_summary.csv",
    "fig3_mldsa_histogram": "exp1_mldsa_distribution.csv",
    "fig3_mldsa_boxplot": "exp1_mldsa_distribution.csv",
    "fig3_mldsa_rejections": "exp1_mldsa_rejections.csv",
    "fig4_exp2_sign": "exp2_filesize_impact.csv",
    "fig4_exp2_verify": "exp2_filesize_impact.csv",
    "fig4_exp2_memory": "exp2_memory.csv",
    "fig5_sha2_vs_shake": "exp2_sha2_vs_shake.csv",
    "fig2_sizes_signature": "exp1_summary.csv",
    "fig6_pdf_bloat": "exp3_pdf_bloat.csv",
    "fig6_pdf_bloat_small": "exp3_pdf_bloat.csv",
}

_ORDER = {a.name: i for i, a in enumerate(ALGORITHMS)}


# --------------------------------------------------------------------------- helpers


def _fmt_ms(v: float) -> str:
    if v < 1:
        return f"{v:.3f} ms"
    if v < 100:
        return f"{v:.2f} ms"
    return f"{v:,.0f} ms"


def _fmt_bytes(v: float) -> str:
    return f"{v:,.0f} B"


def _log_axis_formatter(fmt: Callable[[float], str]) -> FuncFormatter:
    return FuncFormatter(lambda v, _: fmt(v) if v > 0 else "")


def _finish(fig, run_id: str, title: str, subtitle: str | None = None, handles=None) -> None:
    """Title block, optional figure-level legend, run_id footer and sample watermark.

    Positions are computed in inches so they never collide, whatever the figure height.
    """
    h = fig.get_figheight()
    fig.text(
        0.01, 1 - 0.18 / h, title, ha="left", va="top", fontsize=14, fontweight="bold", color=INK
    )
    top_in = 0.62
    if subtitle:
        fig.text(0.01, 1 - 0.52 / h, subtitle, ha="left", va="top", fontsize=9.5, color=INK_2)
        top_in = 0.92
    if handles:
        fig.legend(
            handles=handles,
            loc="upper left",
            bbox_to_anchor=(0.01, 1 - top_in / h),
            ncol=len(handles),
            fontsize=9,
            handlelength=1.2,
        )
        top_in += 0.38
    fig.subplots_adjust(top=1 - (top_in + 0.35) / h)
    fig.text(
        0.99,
        1 - 0.22 / h,
        f"run {run_id}",
        ha="right",
        va="top",
        fontsize=8,
        color=INK_2,
    )
    if run_id == SAMPLE_RUN_ID:
        fig.text(
            0.5,
            0.45,
            "SAMPLE DATA — NOT MEASUREMENTS",
            ha="center",
            va="center",
            rotation=20,
            fontsize=34,
            fontweight="bold",
            color="#b3261e",
            alpha=0.18,
        )


def _family_handles(families) -> list[Patch]:
    return [Patch(color=FAMILY_COLORS[f], label=FAMILY_LABELS[f]) for f in dict.fromkeys(families)]


def _save(fig, out_dir: Path, name: str) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    for ext, kw in (("png", {"dpi": 300}), ("svg", {})):
        p = out_dir / f"{name}.{ext}"
        fig.savefig(p, bbox_inches="tight", **kw)
        paths.append(p)
    plt.close(fig)
    return paths


def _hbar(ax, names, values, colors, fmt, errors=None) -> None:
    y = range(len(names))
    ax.barh(
        y,
        values,
        color=colors,
        height=0.62,
        xerr=errors,
        error_kw={"ecolor": INK_2, "elinewidth": 1, "capsize": 2},
    )
    ax.set_yticks(list(y), names)
    ax.invert_yaxis()
    ax.grid(axis="y", visible=False)
    for i, v in enumerate(values):
        right = v + (errors[1][i] if errors is not None else 0)
        ax.text(right * 1.12, i, fmt(v), va="center", fontsize=8.5, color=INK)


# --------------------------------------------------------------------------- figures


def _fig_times(run_dir: Path, out: Path) -> list[Path]:
    rows = read_csv(run_dir / "exp1_summary.csv")
    run_id = rows[0]["run_id"]
    paths = []
    for op, verb in (("keygen", "Key generation"), ("sign", "Signing"), ("verify", "Verification")):
        data = sorted(
            (r for r in rows if r["operation"] == op), key=lambda r: _ORDER[r["algorithm"]]
        )
        names = [r["algorithm"] for r in data]
        med = [float(r["median_ms"]) for r in data]
        lo = [m - float(r["p5_ms"]) for m, r in zip(med, data, strict=True)]
        hi = [float(r["p95_ms"]) - m for m, r in zip(med, data, strict=True)]
        fams = [r["family"] for r in data]
        fig, ax = plt.subplots(figsize=(10, 0.42 * len(names) + 1.6))
        _hbar(ax, names, med, [FAMILY_COLORS[f] for f in fams], _fmt_ms, errors=[lo, hi])
        ax.set_xscale("log")
        ax.xaxis.set_major_formatter(_log_axis_formatter(_fmt_ms))
        ax.set_xlabel("median time per operation (log scale), whiskers = p5–p95")
        ax.set_xlim(right=max(m + h for m, h in zip(med, hi, strict=True)) * 6)
        n = data[0]["n"] if data else "?"
        _finish(
            fig,
            run_id,
            f"{verb} time per algorithm",
            f"32-byte message · n = {n} per algorithm (SLH-DSA fewer, see CSV)",
            handles=_family_handles(fams),
        )
        paths += _save(fig, out, f"fig1_time_{op}")
    return paths


def _fig_sizes(run_dir: Path, out: Path) -> list[Path]:
    rows = read_csv(run_dir / "exp1_summary.csv")
    run_id = rows[0]["run_id"]
    data = sorted(
        (r for r in rows if r["operation"] == "sign"), key=lambda r: _ORDER[r["algorithm"]]
    )
    names = [r["algorithm"] for r in data]
    colors = [FAMILY_COLORS[r["family"]] for r in data]
    paths = []
    for name, column, label in (
        ("fig2_sizes", "pk_bytes", "Public key size"),
        ("fig2_sizes_signature", "sig_bytes", "Signature size"),
    ):
        values = [float(r[column]) for r in data]
        fig, ax = plt.subplots(figsize=(10, 0.42 * len(names) + 1.6))
        _hbar(ax, names, values, colors, _fmt_bytes)
        ax.set_xscale("log")
        ax.xaxis.set_major_formatter(_log_axis_formatter(_fmt_bytes))
        ax.set_xlim(right=max(values) * 8)
        ax.set_xlabel("bytes (log scale)")
        sub = (
            "RSA/ECDSA: DER SubjectPublicKeyInfo · PQC: raw FIPS encoding"
            if column == "pk_bytes"
            else "ECDSA: mean DER length · PQC sizes are fixed by FIPS 204 / 205"
        )
        _finish(
            fig,
            run_id,
            f"{label} per algorithm",
            sub,
            handles=_family_handles(r["family"] for r in data),
        )
        paths += _save(fig, out, name)
    return paths


def _fig_mldsa(run_dir: Path, out: Path) -> list[Path]:
    rows = read_csv(run_dir / "exp1_mldsa_distribution.csv")
    run_id = rows[0]["run_id"]
    by_alg: dict[str, list[float]] = defaultdict(list)
    for r in rows:
        by_alg[r["algorithm"]].append(float(r["sign_time_ms"]))
    algs = sorted(by_alg, key=_ORDER.get)
    color = FAMILY_COLORS["ml-dsa"]
    paths = []

    fig, axes = plt.subplots(1, len(algs), figsize=(4.2 * len(algs), 3.8), squeeze=False)
    for ax, alg in zip(axes[0], algs, strict=True):
        values = by_alg[alg]
        cut = statistics.quantiles(values, n=100)[98] if len(values) >= 100 else max(values)
        shown = [v for v in values if v <= cut]
        ax.hist(shown, bins=50, color=color, edgecolor=SURFACE, linewidth=0.5)
        med = statistics.median(values)
        ax.axvline(med, color=INK, linewidth=1.2, linestyle="--")
        ax.text(
            med,
            ax.get_ylim()[1] * 0.95,
            f"  median {_fmt_ms(med)}",
            color=INK,
            fontsize=9,
            va="top",
        )
        ax.set_title(alg)
        ax.yaxis.set_major_locator(MaxNLocator(integer=True))
        ax.set_xlabel("signing time (ms)")
        ax.grid(axis="x", visible=False)
        hidden = len(values) - len(shown)
        if hidden:
            ax.text(
                0.98,
                0.70,
                f"{hidden} samples > p99 not shown",
                transform=ax.transAxes,
                ha="right",
                fontsize=8,
                color=INK_2,
            )
    axes[0][0].set_ylabel("samples")
    _finish(
        fig,
        run_id,
        "ML-DSA signing time distribution",
        f"{len(rows) // max(len(algs), 1)} signatures per parameter set, each on a different "
        "random message · right tail = extra rejection-sampling iterations (plus OS noise)",
    )
    fig.subplots_adjust(wspace=0.25)
    paths += _save(fig, out, "fig3_mldsa_histogram")

    fig, ax = plt.subplots(figsize=(8, 4.2))
    ax.boxplot(
        [by_alg[a] for a in algs],
        tick_labels=algs,
        orientation="horizontal",
        widths=0.5,
        patch_artist=True,
        boxprops={"facecolor": color, "edgecolor": INK_2},
        medianprops={"color": INK, "linewidth": 1.5},
        flierprops={
            "marker": "o",
            "markersize": 3,
            "markerfacecolor": INK_2,
            "markeredgecolor": "none",
            "alpha": 0.5,
        },
        whiskerprops={"color": INK_2},
        capprops={"color": INK_2},
    )
    ax.invert_yaxis()
    ax.set_xlabel("signing time (ms); dots = outliers beyond 1.5 × IQR")
    ax.grid(axis="y", visible=False)
    _finish(fig, run_id, "ML-DSA signing time: spread and outliers")
    paths += _save(fig, out, "fig3_mldsa_boxplot")
    return paths


def _fig_rejections(run_dir: Path, out: Path) -> list[Path]:
    rows = read_csv(run_dir / "exp1_mldsa_rejections.csv")
    run_id = rows[0]["run_id"]
    by_alg: dict[str, list[int]] = defaultdict(list)
    expected: dict[str, float] = {}
    for r in rows:
        by_alg[r["algorithm"]].append(int(r["iterations"]))
        expected[r["algorithm"]] = float(r["expected_iterations"])
    algs = sorted(by_alg, key=_ORDER.get)
    cap = 15  # last bar collects every count >= cap
    fig, axes = plt.subplots(1, len(algs), figsize=(4.4 * len(algs), 4.0), squeeze=False)
    for ax, alg in zip(axes[0], algs, strict=True):
        counts = by_alg[alg]
        n = len(counts)
        ks = list(range(1, cap + 1))
        observed = [sum(1 for c in counts if c == k) / n for k in ks[:-1]]
        observed.append(sum(1 for c in counts if c >= cap) / n)
        p = 1 / expected[alg]
        theory = [(1 - p) ** (k - 1) * p for k in ks[:-1]] + [(1 - p) ** (cap - 1)]
        ax.bar(ks, observed, color=FAMILY_COLORS["ml-dsa"], width=0.75, label="observed")
        ax.plot(ks, theory, color=INK, marker="o", markersize=3.5, linewidth=1.2, label="theory")
        mean = statistics.fmean(counts)
        ax.text(
            0.97,
            0.95,
            f"mean {mean:.2f}\nexpected {expected[alg]:g}",
            transform=ax.transAxes,
            ha="right",
            va="top",
            fontsize=9,
            color=INK,
        )
        ax.set_title(alg)
        ax.set_xticks([1, 5, 10, cap], ["1", "5", "10", f"≥{cap}"])
        ax.set_xlabel("signing-loop iterations")
        ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:.0%}"))
        ax.grid(axis="x", visible=False)
    axes[0][0].set_ylabel("share of signatures")
    handles = [
        Patch(color=FAMILY_COLORS["ml-dsa"], label="observed"),
        plt.Line2D(
            [], [], color=INK, marker="o", markersize=4, label="geometric, p = 1 / expected"
        ),
    ]
    _finish(
        fig,
        run_id,
        "ML-DSA rejection sampling: iterations per signature",
        f"{len(rows) // max(len(algs), 1)} signatures per parameter set · counted with the "
        "dilithium-py reference implementation · expected values from FIPS 204 Table 1",
        handles=handles,
    )
    fig.subplots_adjust(wspace=0.25)
    return _save(fig, out, "fig3_mldsa_rejections")


def _cells(rows) -> list[tuple[str, str]]:
    seen = dict.fromkeys((r["algorithm"], r["mode"]) for r in rows)
    return list(seen)


_SHORT_ALG = {
    "ML-DSA-65": "ML-DSA-65",
    "SLH-DSA-SHA2-128f": "SLH-128f",
    "HashSLH-DSA-SHA2-128f": "SLH-128f",
}
_SHORT_MODE = {
    "pure": "pure",
    "app-prehash": "pre-hash",
    "hash-slh-dsa": "HashSLH",
    "app-prehash-stream": "stream",
}


def _cell_label(alg: str, mode: str) -> str:
    return f"{_SHORT_ALG.get(alg, alg)}\n{_SHORT_MODE.get(mode, mode)}"


def _fig_exp2(run_dir: Path, out: Path) -> list[Path]:
    rows = read_csv(run_dir / "exp2_filesize_impact.csv")
    run_id = rows[0]["run_id"]
    files = list(dict.fromkeys(r["file_label"] for r in rows))
    cells = _cells(rows)
    paths = []
    for op in ("sign", "verify"):
        fig, axes = plt.subplots(1, len(files), figsize=(5.6 * len(files), 5.0), squeeze=False)
        for ax, label in zip(axes[0], files, strict=True):
            hashes, cryptos = [], []
            for alg, mode in cells:
                sel = [
                    r
                    for r in rows
                    if (r["algorithm"], r["mode"], r["operation"], r["file_label"])
                    == (alg, mode, op, label)
                ]
                hashes.append(statistics.median(float(r["t_hash_ms"]) for r in sel))
                cryptos.append(statistics.median(float(r["t_crypto_ms"]) for r in sel))
            x = range(len(cells))
            ax.bar(
                x,
                hashes,
                color=SERIES[0],
                width=0.62,
                label="application hash (hashlib)",
                edgecolor=SURFACE,
                linewidth=1,
            )
            ax.bar(
                x,
                cryptos,
                bottom=hashes,
                color=SERIES[1],
                width=0.62,
                label="library call (incl. internal hashing)",
                edgecolor=SURFACE,
                linewidth=1,
            )
            for i, (h, c) in enumerate(zip(hashes, cryptos, strict=True)):
                ax.text(i, h + c, _fmt_ms(h + c), ha="center", va="bottom", fontsize=8, color=INK)
            ax.set_xticks(list(x), [_cell_label(a, m) for a, m in cells], fontsize=8)
            ax.set_title(label)
            ax.set_ylim(top=max(h + c for h, c in zip(hashes, cryptos, strict=True)) * 1.15)
            ax.grid(axis="x", visible=False)
        axes[0][0].set_ylabel(f"median {op} time (ms)")
        handles = [
            Patch(color=SERIES[0], label="application hash (hashlib / OpenSSL)"),
            Patch(color=SERIES[1], label="library call (incl. liboqs internal hashing)"),
        ]
        _finish(
            fig,
            run_id,
            f"Document size vs. {'signing' if op == 'sign' else 'verification'} time: "
            "pure vs pre-hash",
            "each panel has its own scale · file read from RAM (disk I/O excluded) · app pre-hash "
            "uses OpenSSL via hashlib, library hashing is liboqs portable C",
            handles=handles,
        )
        fig.subplots_adjust(wspace=0.22)
        paths += _save(fig, out, f"fig4_exp2_{op}")
    return paths


def _fig_memory(run_dir: Path, out: Path) -> list[Path]:
    rows = read_csv(run_dir / "exp2_memory.csv")
    run_id = rows[0]["run_id"]
    files = list(dict.fromkeys(r["file_label"] for r in rows))
    cells = _cells(rows)
    fig, axes = plt.subplots(1, len(files), figsize=(7.0 * len(files), 5.0), squeeze=False)
    for ax, label in zip(axes[0], files, strict=True):
        values = []
        for alg, mode in cells:
            sel = [
                r
                for r in rows
                if (r["algorithm"], r["mode"], r["file_label"]) == (alg, mode, label)
            ]
            values.append(int(sel[0]["delta_rss_bytes"]) / 1e6 if sel else 0.0)  # MB (decimal)
        x = range(len(cells))
        ax.bar(x, values, color=SERIES[0], width=0.62)
        for i, v in enumerate(values):
            text = f"{v:,.1f} MB" if v >= 1 else f"{v * 1000:,.0f} KB"
            ax.text(i, v, text, ha="center", va="bottom", fontsize=8, color=INK)
        ax.set_xticks(list(x), [_cell_label(a, m) for a, m in cells], fontsize=7.5)
        ax.set_title(label)
        ax.set_ylim(top=max(values + [0.1]) * 1.18)
        ax.grid(axis="x", visible=False)
    axes[0][0].set_ylabel("peak memory growth (MB)")
    _finish(
        fig,
        run_id,
        "Peak memory growth while signing a file from disk",
        "one child process per bar · pure / HashSLH hold two copies of the file (liboqs-python "
        "copies the message into a C buffer) · values < 100 KB are page-granularity noise",
    )
    fig.subplots_adjust(wspace=0.22)
    return _save(fig, out, "fig4_exp2_memory")


def _fig_sha2_vs_shake(run_dir: Path, out: Path) -> list[Path]:
    rows = read_csv(run_dir / "exp2_sha2_vs_shake.csv")
    run_id = rows[0]["run_id"]
    ops = ("keygen", "sign", "verify")
    fig, axes = plt.subplots(1, 3, figsize=(13, 4.2))
    for ax, op in zip(axes, ops, strict=True):
        for j, family in enumerate(("SHA2", "SHAKE")):
            vals = []
            for variant in ("s", "f"):
                sel = [
                    r
                    for r in rows
                    if (r["operation"], r["hash_family"], r["variant"]) == (op, family, variant)
                ]
                vals.append(float(sel[0]["median_ms"]) if sel else 0.0)
            x = [i + (j - 0.5) * 0.36 for i in range(2)]
            ax.bar(
                x,
                vals,
                width=0.34,
                color=SERIES[j],
                label=f"SLH-DSA-{family}-128",
                edgecolor=SURFACE,
                linewidth=1,
            )
            for xi, v in zip(x, vals, strict=True):
                ax.text(xi, v, _fmt_ms(v), ha="center", va="bottom", fontsize=8, color=INK)
        ax.set_xticks([0, 1], ["128s (small)", "128f (fast)"])
        ax.set_title(op)
        ax.grid(axis="x", visible=False)
        top = max(float(r["median_ms"]) for r in rows if r["operation"] == op)
        low = min(float(r["median_ms"]) for r in rows if r["operation"] == op)
        ax.set_yscale("log")
        ax.yaxis.set_major_formatter(_log_axis_formatter(_fmt_ms))
        ax.yaxis.set_minor_formatter(NullFormatter())
        ax.set_ylim(10 ** math.floor(math.log10(low / 3)), top * 3)  # round decade below every bar
    axes[0].set_ylabel("median time (log scale)")
    handles = [
        Patch(color=SERIES[j], label=f"SLH-DSA-{f}-128") for j, f in enumerate(("SHA2", "SHAKE"))
    ]
    _finish(
        fig,
        run_id,
        "SLH-DSA: SHA-2 vs SHAKE instantiations",
        "log scale, each panel its own range · both hash families run in liboqs portable C "
        "(no CPU hash instructions)",
        handles=handles,
    )
    fig.subplots_adjust(wspace=0.25)
    return _save(fig, out, "fig5_sha2_vs_shake")


def _fig_bloat(run_dir: Path, out: Path) -> list[Path]:
    rows = read_csv(run_dir / "exp3_pdf_bloat.csv")
    run_id = rows[0]["run_id"]
    inputs = sorted(
        dict.fromkeys(r["input_file"] for r in rows),
        key=lambda f: int(next(r["original_bytes"] for r in rows if r["input_file"] == f)),
        reverse=True,
    )
    paths = []
    for idx, input_file in enumerate(inputs[:2]):
        sel = [r for r in rows if r["input_file"] == input_file]
        algs = sorted(dict.fromkeys(r["algorithm"] for r in sel), key=_ORDER.get)
        original = int(sel[0]["original_bytes"])
        fig, ax = plt.subplots(figsize=(10, 0.5 * len(algs) + 1.8))
        h = 0.38
        for j, encoding in enumerate(("base64", "binary")):
            vals = []
            for alg in algs:
                r = next(x for x in sel if (x["algorithm"], x["encoding"]) == (alg, encoding))
                vals.append(float(r["bloat_pct"]))
            y = [i + (j - 0.5) * h for i in range(len(algs))]
            ax.barh(
                y, vals, height=h * 0.92, color=SERIES[j], label=f"signature stored as {encoding}"
            )
            for yi, v in zip(y, vals, strict=True):
                ax.text(v * 1.08, yi, f"+{v:,.1f}%", va="center", fontsize=7.5, color=INK)
        ax.set_yticks(range(len(algs)), algs)
        ax.invert_yaxis()
        ax.set_xscale("log")
        ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:g}%"))
        ax.set_xlim(right=max(float(r["bloat_pct"]) for r in sel) * 5)
        ax.set_xlabel("file size increase after signing (log scale)")
        ax.grid(axis="y", visible=False)
        ax.legend(loc="lower right", fontsize=9)
        _finish(
            fig,
            run_id,
            f"PDF size increase after signing — {input_file}",
            f"original {original:,} bytes · signature + public key + incremental-update overhead",
        )
        paths += _save(fig, out, "fig6_pdf_bloat" if idx == 0 else "fig6_pdf_bloat_small")
    return paths


_DRAWERS: list[tuple[str, Callable[[Path, Path], list[Path]]]] = [
    ("exp1_summary.csv", _fig_times),
    ("exp1_summary.csv", _fig_sizes),
    ("exp1_mldsa_distribution.csv", _fig_mldsa),
    ("exp1_mldsa_rejections.csv", _fig_rejections),
    ("exp2_filesize_impact.csv", _fig_exp2),
    ("exp2_memory.csv", _fig_memory),
    ("exp2_sha2_vs_shake.csv", _fig_sha2_vs_shake),
    ("exp3_pdf_bloat.csv", _fig_bloat),
]


def generate(run_dir: Path) -> list[Path]:
    """Draw every figure whose source CSV exists in ``run_dir``; return written paths."""
    run_dir = Path(run_dir)
    if not run_dir.is_dir():
        raise FileNotFoundError(f"results directory not found: {run_dir}")
    out = run_dir / "figures"
    paths: list[Path] = []
    for csv_name, drawer in _DRAWERS:
        if (run_dir / csv_name).exists():
            paths += drawer(run_dir, out)
    return paths
