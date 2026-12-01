"""Audit and paired-input authorization for the four-pair retrieval contract."""

import hashlib
import json
from pathlib import Path

from variant_contract import select_audited_chunks


COHORT_CONTRACT_ID = "variant-c-retrieval-bundle-v4"


class CohortRetrievalError(ValueError):
    pass


def candidate_context_hash(finding: dict[str, object], context: dict[str, object]) -> str:
    payload = json.dumps([finding, context], sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def authorize_candidate(
    contract: dict[str, object], scope: dict[str, object] | None,
    finding: dict[str, object], context: dict[str, object],
) -> None:
    if scope is None:
        raise CohortRetrievalError("cohort retrieval requires verified paired inputs")
    revision = scope.get("source_revision")
    if (not revision or contract["cohort"]["revisions"].get(scope.get("source_key")) != revision
            or finding.get("source_revision") != revision):
        raise CohortRetrievalError("source revision is outside the audited cohort")
    if contract["metadata_filter"]["cwe_id"] not in finding.get("cwes", []):
        raise CohortRetrievalError("candidate CWE is outside the contract")
    if candidate_context_hash(finding, context) not in scope["candidate_context_hashes"]:
        raise CohortRetrievalError("candidate or context differs from the frozen paired inputs")


def pinned_path(record: dict[str, object], label: str) -> Path:
    if not isinstance(record, dict) or not isinstance(record.get("path"), str):
        raise CohortRetrievalError(f"{label} is missing its path")
    path = Path(record["path"])
    if hashlib.sha256(path.read_bytes()).hexdigest() != record.get("sha256"):
        raise CohortRetrievalError(f"{label} hash mismatch")
    return path


def pinned_json(record: dict[str, object], label: str) -> dict[str, object]:
    value = json.loads(pinned_path(record, label).read_bytes())
    if not isinstance(value, dict):
        raise CohortRetrievalError(f"{label} must be an object")
    return value


def validate_run_mode(dataset: str, mode: str) -> None:
    if (dataset, mode) != ("cwe-bench", "partial"):
        raise CohortRetrievalError("v4 retrieval is limited to the partial CWE-Bench technical run")


def validate_cohort_inputs(
    contract: dict[str, object], dataset: str, mode: str,
    inputs: dict[str, Path | None], selected_slugs: list[str],
) -> None:
    validate_run_mode(dataset, mode)
    cohort = contract["cohort"]
    if len(selected_slugs) != 4:
        raise CohortRetrievalError("v4 requires exactly four selected pairs")
    keys = {f"{slug}/{role}" for slug in selected_slugs for role in ("buggy", "fixed")}
    if set(cohort["revisions"]) != keys:
        raise CohortRetrievalError("v4 must cover the eight selected source revisions")
    for label, expected in inputs.items():
        actual = pinned_path(cohort[label], label)
        if expected is None or actual.resolve() != expected.resolve():
            raise CohortRetrievalError(f"{label} is outside the audited cohort")
    feasibility = pinned_json(cohort["feasibility"], "cohort feasibility")
    revisions = {f"{row['slug']}/{row['role']}": row.get("revision") for row in feasibility["sources"]}
    if revisions != cohort["revisions"] or not all(
        isinstance(revision, str) and len(revision) == 40 for revision in revisions.values()
    ):
        raise CohortRetrievalError("v4 revisions do not match feasibility evidence")
    scope = pinned_json(cohort["audit_scope"], "cohort audit scope")
    scope_revisions = {f"{row['slug']}/{row['role']}": row["commit"] for row in scope["revisions"]}
    if scope_revisions != revisions:
        raise CohortRetrievalError("v4 revisions do not match the audit scope")
    for label in ("manifest", "reviewed_units", "feasibility"):
        record = cohort[label]
        if scope["inputs"].get(Path(record["path"]).as_posix()) != record["sha256"]:
            raise CohortRetrievalError(f"{label} does not match the audit scope")
    audit = pinned_json(contract["audit"], "chunk audit")
    if audit.get("scope_sha256") != cohort["audit_scope"]["sha256"]:
        raise CohortRetrievalError("chunk audit was approved under another scope")


def audited_pool(
    chunks: list[dict[str, object]], audit: dict[str, object], corpus: dict[str, object],
) -> list[dict[str, object]]:
    fields = ("chunks_sha256", "documents_sha256")
    if any(not corpus.get(field) or audit.get(field) != corpus[field] for field in fields):
        raise CohortRetrievalError("chunk audit does not match corpus")
    return select_audited_chunks(chunks, audit)
