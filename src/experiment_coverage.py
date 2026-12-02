"""Reconcile registered evaluation units with snapshot and checkpoint evidence."""

import csv
import json
from pathlib import Path

from colab_stages import StageStore
from experiment import read_labels


def dataset_inventory(dataset: str, source_root: Path) -> dict[str, tuple[str, ...]]:
    if dataset == "owasp":
        labels = read_labels(source_root / "owasp-benchmark-java-v1.2" / "expectedresults-1.2.csv")
        if len(labels) != 2740:
            raise ValueError(f"OWASP snapshot must contain 2740 testcases, found {len(labels)}")
        return {str(row["test_id"]): ("owasp-benchmark-java-v1.2/source",) for row in labels}
    if dataset == "cwe-bench":
        metadata = source_root / "cwe-bench-java-120" / "data" / "project_info.csv"
        with metadata.open(encoding="utf-8-sig", newline="") as stream:
            slugs = [row["project_slug"] for row in csv.DictReader(stream)]
        if len(slugs) != 120 or len(set(slugs)) != 120 or not all(slugs):
            raise ValueError("CWE-Bench snapshot must contain 120 unique project slugs")
        return {slug: (f"{slug}/buggy", f"{slug}/fixed") for slug in slugs}
    raise ValueError(f"unsupported dataset: {dataset}")


def coverage(
    inventory: dict[str, tuple[str, ...]],
    registered: set[str],
    exclusions: dict[str, str],
    evidence: dict[str, dict],
    *,
    source_kind: str = "revision",
) -> dict:
    if (registered | exclusions.keys()) - inventory.keys():
        raise ValueError("unknown unit in registration or exclusions")
    if registered & exclusions.keys():
        raise ValueError("registered and excluded units overlap")
    original_sources = {source for sources in inventory.values() for source in sources}
    selected_sources = {source for unit in registered for source in inventory[unit]}
    if evidence.keys() - selected_sources:
        raise ValueError("checkpoint for unknown or unregistered source")

    def qualify(record: dict, milestone: str) -> bool:
        if milestone == "feasibility":
            return record.get("feasibility") is True
        variants = record.get("variants", [])
        return record.get("feasibility") is True and all(name in variants for name in milestone)

    def summarize(count: int, selected_total: int, original_total: int) -> dict:
        return {"count": count, "registered_total": selected_total, "original_total": original_total,
                "registered_rate": count / selected_total if selected_total else None,
                "original_rate": count / original_total if original_total else None}

    milestones = ("feasibility", "A", "B", "C", "ABC")
    units = []
    for unit_id, sources in inventory.items():
        row = {"unit_id": unit_id, "milestones": [], "sources": []}
        if unit_id not in registered:
            row.update(status="excluded" if unit_id in exclusions else "outside_cohort",
                       reason=exclusions.get(unit_id))
        else:
            records = []
            for source in sources:
                record = {"status": "not_started", **evidence.get(source, {})}
                covered = record.pop("covered_unit_ids", None)
                if covered is not None and unit_id not in covered:
                    record.update(status="missing_extraction", feasibility=False)
                records.append({"source_id": source, **record})
            row["sources"] = records
            row["milestones"] = [stage for stage in milestones
                                 if all(qualify(record, stage) for record in records)]
            pending = next((record for record in records if record["status"] != "complete"), {})
            row.update(status=pending.get("status", "complete"), reason=pending.get("reason"))
        units.append(row)

    counts = {"registered": summarize(len(registered), len(registered), len(inventory))}
    for stage in milestones:
        counts[stage] = summarize(sum(stage in row["milestones"] for row in units),
                                  len(registered), len(inventory))
        counts[f"{source_kind}_{stage}"] = summarize(
            sum(qualify(record, stage) for record in evidence.values()),
            len(selected_sources), len(original_sources),
        )
    return {"counts": counts, "units": units}


def checkpoint_coverage(
    stages: StageStore, inventory: dict[str, tuple[str, ...]], registered: set[str],
    exclusions: dict[str, str], *, source_kind: str = "revision",
) -> dict:
    evidence = {}
    for source_id in sorted({source for unit in registered for source in inventory[unit]}):
        baseline = stages.read("baseline", source_id)
        if baseline is None:
            continue
        record = {**baseline, "stage": "baseline", "variants": list(baseline.get("variants", [])),
                  "repetitions": {}}
        evidence[source_id] = record
        if baseline.get("feasibility") is not True:
            continue
        for variant in ("B", "C"):
            names = [f"{variant}-{index}" for index in (1, 2, 3)]
            for name in names:
                state = stages.read(name, source_id) or {"status": "not_started"}
                record["repetitions"][name] = state
            if all(record["repetitions"][name]["status"] == "complete" for name in names):
                record["variants"].append(variant)
        incomplete = [(name, state) for name, state in record["repetitions"].items()
                      if state["status"] != "complete"]
        if incomplete:
            name, state = next(((name, state) for name, state in incomplete
                                if state["status"] == "failed"), incomplete[0])
            record.update(stage=name, status="failed" if state["status"] == "failed" else "incomplete",
                          reason=state.get("reason"))
    return coverage(inventory, registered, exclusions, evidence, source_kind=source_kind)


def write_coverage(output: Path, report: dict) -> None:
    output.mkdir(parents=True, exist_ok=True)
    with (output / "coverage.json").open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    with (output / "coverage-units.csv").open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, ["unit_id", "status", "reason", "milestones", "sources"])
        writer.writeheader()
        for row in report["units"]:
            writer.writerow({**row, "milestones": ",".join(row["milestones"]),
                             "sources": json.dumps(row["sources"])})
