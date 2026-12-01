"""Write auditable A/B/C scoring traces and readable grouped bar charts."""

import csv
import json
from collections import Counter
from pathlib import Path

from evaluate import metrics_from_counts


COUNTS = ("tp", "tn", "fp", "fn")
VARIANTS = ("A", "B", "C")
COLORS = ("#3470a3", "#b24a26", "#1d7953")
UNIT_LABEL = {"owasp": "test case × CWE", "cwe-bench": "target CVE × revision"}


def _unit_key(unit: dict) -> tuple[str, int]:
    return unit.get("target_id") or unit["test_id"], unit["cwe"]


def write_score_artifacts(directory: Path, dataset: str, results: dict, verdicts: dict) -> list[str]:
    """Reconcile each variant with its scored units before rendering."""
    unit_label = UNIT_LABEL[dataset]
    baseline = {_unit_key(row): row for row in results["A"]["matches"]}
    rows = []
    counts_by_variant = {}
    for variant in VARIANTS:
        result = results[variant]
        matches = result["matches"]
        outcomes = Counter(row["outcome"].lower() for row in matches)
        if (len(matches) != len(baseline) or {_unit_key(row) for row in matches} != set(baseline)
                or set(outcomes).difference(COUNTS)):
            raise ValueError(f"Scored units differ from A for variant {variant}")
        counts = {key: outcomes[key] for key in COUNTS}
        metrics = metrics_from_counts(counts)
        if any(result["overall"].get(name) != value for name, value in metrics.items()):
            raise ValueError(f"Reported metrics differ from scored units for variant {variant}")
        counts_by_variant[variant] = metrics
        for match in matches:
            key = _unit_key(match)
            original = baseline[key]
            ids = original["candidate_ids"]
            decisions = ({identifier: verdicts[variant][identifier] for identifier in ids}
                         if variant != "A" else {})
            rows.append({
                "dataset": dataset, "variant": variant, "unit_id": key[0], "cwe": key[1],
                "revision_role": match.get("revision_role", ""),
                "expected_vulnerable": match.get("vulnerable", match.get("revision_role") == "buggy"),
                "matching_policy": result["matching_policy"], "outcome": match["outcome"],
                "matching_scope": json.dumps(match.get("symbol_ranges", match.get("path_prefixes", []))),
                "baseline_candidate_ids": json.dumps(ids),
                "kept_candidate_ids": json.dumps(match["candidate_ids"]),
                "candidate_verdicts": json.dumps(decisions),
            })
    names = ["abc-unit-scores.csv", "abc-confusion-counts.svg", "abc-precision-recall-f1.svg"]
    fields = ("dataset", "variant", "unit_id", "cwe", "revision_role", "expected_vulnerable",
              "matching_policy", "outcome", "matching_scope", "baseline_candidate_ids",
              "kept_candidate_ids", "candidate_verdicts")
    with (directory / names[0]).open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    subtitle = f"{dataset} | {len(baseline)} scored units per variant ({unit_label})"
    figures = (
        ("Confusion counts", COUNTS, False),
        ("Precision, Recall and F1", ("precision", "recall", "f1"), True),
    )
    for name, (title, keys, percentage) in zip(names[1:], figures):
        with (directory / name).open("xb") as stream:
            _write_bars(stream, title, subtitle, keys, counts_by_variant, percentage)
    return names


def _write_bars(stream, title: str, subtitle: str, keys: tuple[str, ...],
                values: dict, percentage: bool) -> None:
    from matplotlib import rc_context
    from matplotlib.figure import Figure
    from matplotlib.ticker import MaxNLocator, PercentFormatter

    figure = Figure(figsize=(9, 4.8), layout="constrained")
    ax = figure.subplots()
    figure.suptitle(title, fontweight="bold")
    ax.set_title(subtitle, fontsize=10)
    width = 0.24

    for index, (variant, color) in enumerate(zip(VARIANTS, COLORS)):
        series = [values[variant][key] for key in keys]
        positions = [group + (index - 1) * width for group in range(len(keys))]
        bars = ax.bar(positions, [value or 0 for value in series], width, color=color,
                      label=variant)
        labels = ["N/A" if value is None else f"{value:.1%}" if percentage else str(value)
                  for value in series]
        ax.bar_label(bars, labels=labels, padding=3, fontsize=8)

    levels = {"precision": "Precision", "recall": "Recall", "f1": "F1"}
    ax.set_xticks(range(len(keys)), [levels.get(key, key.upper()) for key in keys])
    ax.set_axisbelow(True)
    ax.grid(axis="y", alpha=0.25)
    ax.spines[["top", "right"]].set_visible(False)
    ax.legend(ncols=3, loc="upper center")
    if percentage:
        ax.set_ylim(0, 1.25)
        ax.set_yticks([0, 0.25, 0.5, 0.75, 1])
        ax.yaxis.set_major_formatter(PercentFormatter(xmax=1))
    else:
        maximum = max(1, *(values[variant][key] for variant in VARIANTS for key in keys))
        ax.set_ylim(0, maximum * 1.25)
        ax.yaxis.set_major_locator(MaxNLocator(integer=True))
        ax.set_ylabel("Scored units")

    with rc_context({"svg.fonttype": "none", "svg.hashsalt": "verisast-abc"}):
        figure.savefig(stream, format="svg", metadata={"Title": title, "Date": None})
