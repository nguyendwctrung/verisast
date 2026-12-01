import hashlib
import json
from pathlib import Path

import pytest

from cohort_retrieval import (
    CohortRetrievalError, authorize_candidate, candidate_context_hash, validate_cohort_inputs, validate_run_mode,
)


@pytest.mark.parametrize(("dataset", "mode"), [
    ("both", "partial"),
    ("owasp", "partial"),
    ("cwe-bench", "full"),
])
def test_v4_is_rejected_outside_partial_cwe_bench(dataset: str, mode: str) -> None:
    with pytest.raises(CohortRetrievalError, match="partial CWE-Bench"):
        validate_run_mode(dataset, mode)


def test_v4_accepts_partial_cwe_bench_mode() -> None:
    validate_run_mode("cwe-bench", "partial")


def test_preflight_cohort_inputs_pin_all_eight_revisions(tmp_path: Path) -> None:
    def pin(name: str, payload: object) -> dict[str, str]:
        path = tmp_path / f"{name}.json"
        data = json.dumps(payload).encode()
        path.write_bytes(data)
        return {"path": path.as_posix(), "sha256": hashlib.sha256(data).hexdigest()}

    slugs = [f"project-{index}" for index in range(4)]
    revisions = [
        {"slug": slug, "role": role, "commit": f"{index * 2 + offset:040x}"}
        for index, slug in enumerate(slugs) for offset, role in enumerate(("buggy", "fixed"))
    ]
    cohort = {
        "manifest": pin("manifest", {}),
        "reviewed_units": pin("reviewed_units", {}),
        "feasibility": pin("feasibility", {
            "sources": [{**row, "revision": row["commit"]} for row in revisions],
        }),
        "scan_config": pin("scan_config", {}),
    }
    inputs = {key: Path(ref["path"]) for key, ref in cohort.items()}
    cohort["audit_scope"] = pin("audit_scope", {
        "inputs": {ref["path"]: ref["sha256"] for ref in cohort.values()},
        "revisions": revisions,
    })
    cohort["revisions"] = {f"{row['slug']}/{row['role']}": row["commit"] for row in revisions}
    contract = {
        "cohort": cohort,
        "audit": pin("audit", {"scope_sha256": cohort["audit_scope"]["sha256"]}),
    }

    validate_cohort_inputs(contract, "cwe-bench", "partial", inputs, slugs)
    with pytest.raises(CohortRetrievalError, match="eight selected"):
        validate_cohort_inputs(contract, "cwe-bench", "partial", inputs, [*slugs[:3], "other"])
    inputs["reviewed_units"].write_text("[]", encoding="utf-8")
    with pytest.raises(CohortRetrievalError, match="reviewed_units hash mismatch"):
        validate_cohort_inputs(contract, "cwe-bench", "partial", inputs, slugs)


def test_candidate_authorization_binds_role_commit_and_context() -> None:
    finding = {"id": "one", "source_revision": "commit-a", "cwes": [22]}
    context = {"candidate_id": "one", "lines": []}
    contract = {
        "metadata_filter": {"cwe_id": 22},
        "cohort": {"revisions": {"project/buggy": "commit-a"}},
    }
    scope = {
        "source_key": "project/buggy",
        "source_revision": "commit-a",
        "candidate_context_hashes": {candidate_context_hash(finding, context)},
    }
    authorize_candidate(contract, scope, finding, context)
    with pytest.raises(CohortRetrievalError, match="source revision"):
        authorize_candidate(contract, {**scope, "source_revision": "commit-b"}, finding, context)
    with pytest.raises(CohortRetrievalError, match="source revision"):
        authorize_candidate(contract, {**scope, "source_key": "other/buggy"}, finding, context)
    with pytest.raises(CohortRetrievalError, match="paired inputs"):
        authorize_candidate(contract, scope, finding, {**context, "lines": [{"text": "altered"}]})
    with pytest.raises(CohortRetrievalError, match="CWE"):
        authorize_candidate(contract, scope, {**finding, "cwes": [79]}, context)
