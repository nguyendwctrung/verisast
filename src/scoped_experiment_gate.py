"""Validate the scoped execution approval for the D-015 technical cohort."""

import json
from pathlib import Path

from cohort_retrieval import COHORT_CONTRACT_ID
from experiment import ExperimentError, sha256


SCOPED_GATE_FORMAT = "d015-scoped-v1"
ScopedInputs = tuple[str, str, dict[str, Path | None], dict[str, Path]]


def _read(path: Path) -> dict:
    data = json.loads(path.read_bytes())
    if not isinstance(data, dict):
        raise ExperimentError(f"{path.name} must contain an object")
    return data


def _pinned(ref: object, parent: Path, label: str, actual: Path | None = None) -> Path:
    if not isinstance(ref, dict) or not isinstance(ref.get("path"), str):
        raise ExperimentError(f"{label} reference is missing")
    path = (parent / ref["path"]).resolve()
    if actual is not None and path != actual.resolve():
        raise ExperimentError(f"{label} points to a different input")
    if not path.is_file() or sha256(path) != ref.get("sha256"):
        raise ExperimentError(f"{label} file is missing or its SHA-256 differs")
    return path


def validate_scoped_gate(path: Path, gate: dict, runtime: ScopedInputs) -> None:
    dataset, mode, inputs, contracts = runtime
    scope = ("cwe-bench", "partial")
    if (dataset, mode) != scope or (gate.get("dataset"), gate.get("mode")) != scope:
        raise ExperimentError("D-015 approval is limited to cwe-bench / partial")
    refs = gate.get("records", {})
    records = {}
    record_paths = {}
    for decision in ("OD-002", "OD-006"):
        record_path = _pinned(refs.get(decision), path.parent, decision)
        record = _read(record_path)
        if record.get("decision") != decision or (record.get("dataset"), record.get("mode")) != scope:
            raise ExperimentError(f"{decision} record has the wrong decision or scope")
        records[decision] = record
        record_paths[decision] = record_path

    cohort, registration = records["OD-002"], records["OD-006"]
    cohort_path, registration_path = record_paths["OD-002"], record_paths["OD-006"]
    for names, record, parent in (
        (("manifest", "reviewed_units", "feasibility", "retrieval_contracts"), cohort, cohort_path.parent),
        (("scan_config", "inference_config", "prompt"), registration, registration_path.parent),
    ):
        for name in names:
            actual = inputs.get(name)
            if actual is None:
                raise ExperimentError(f"{name} CLI input is missing")
            _pinned(record["inputs"].get(name), parent, name, actual)
    slugs = _read(inputs["manifest"])["cwe_bench"]["selected_slugs"]
    feasibility = _read(inputs["feasibility"])["sources"]
    revisions = {f"{row['slug']}/{row['role']}": row["revision"] for row in feasibility}
    keys = {f"{slug}/{role}" for slug in slugs for role in ("buggy", "fixed")}
    if len(slugs) != 4 or len(keys) != 8 or len(feasibility) != 8 or set(revisions) != keys or cohort["revisions"] != revisions:
        raise ExperimentError("OD-002 revisions differ from the selected feasibility revisions")
    units = json.loads(inputs["reviewed_units"].read_bytes())
    if (len(units) != 8 or {unit["target_id"] for unit in units} != keys
            or sum(len(unit["symbol_ranges"]) for unit in units) != 30
            or cohort.get("matching_interval_count") != 30):
        raise ExperimentError("OD-002 requires eight matching units with 30 intervals")
    matching = _read(_pinned(cohort.get("matching_review"), cohort_path.parent, "matching review"))
    if units != matching.get("draft_units"):
        raise ExperimentError("OD-002 matching intervals differ from the D-015 review")
    excluded = cohort.get("excluded_rows", [])
    if len(excluded) != 4 or excluded != matching.get("pending_rows"):
        raise ExperimentError("OD-002 scoring exclusions differ from the four reviewed exceptions")

    required_cwes = {"22", "78", "79", "94"}
    if set(contracts) != required_cwes or set(cohort["contracts"]) != required_cwes:
        raise ExperimentError("OD-002 requires exactly four v4 retrieval contracts")
    for cwe, actual in contracts.items():
        contract = _read(_pinned(cohort["contracts"][cwe], cohort_path.parent, f"CWE-{cwe} contract", actual))
        if (contract.get("contract_id") != COHORT_CONTRACT_ID
                or contract["metadata_filter"]["cwe_id"] != int(cwe)
                or contract["cohort"]["revisions"] != revisions):
            raise ExperimentError(f"CWE-{cwe} v4 contract scope or revisions differ")

    _pinned(registration.get("od002"), registration_path.parent, "OD-006 link to OD-002", cohort_path)
    inference_path = inputs["inference_config"]
    inference = _read(inference_path)
    for name in ("schema", "neutral_contract"):
        _pinned(registration["inputs"].get(name), registration_path.parent, name,
                inference_path.parent / inference[name])
    if registration.get("repetitions") != {"A": 2, "B": 3, "C": 3}:
        raise ExperimentError("OD-006 repetition counts differ from the runner")
    if gate.get("status") != "accepted":
        raise ExperimentError("D-015 gate is awaiting user approval")
    approval = _read(_pinned(gate.get("approval"), path.parent, "user approval"))
    if (approval.get("status") != "accepted" or not str(approval.get("approved_by") or "").strip()
            or approval.get("record_hashes") != {name: refs[name]["sha256"] for name in records}):
        raise ExperimentError("user approval does not cover both exact decision records")
