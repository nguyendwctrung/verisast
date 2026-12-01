import hashlib
import json
from pathlib import Path

import pytest

from cohort_retrieval import COHORT_CONTRACT_ID, candidate_context_hash
from triage_retrieval import TriageRetrievalError, build_provider, deterministic_query, validate_query_id
from variant_contract import VariantContractError, select_audited_chunks


def test_v4_provider_accepts_audited_pair_and_rejects_outside_inputs(tmp_path: Path) -> None:
    text = "Use a fixed set of allowed paths."
    provenance = {
        "document_id": "doc", "document_version_id": "version",
        "source_id": "source", "raw_source_sha256": "raw",
        "content_sha256": hashlib.sha256(f"Mitigation\n{text}".encode()).hexdigest(),
    }
    chunk = {**provenance, "chunk_id": "approved", "section_path": ["Mitigation"], "text": text}
    chunks = tmp_path / "chunks.jsonl"
    docs = tmp_path / "docs.jsonl"
    chunks.write_text("\n".join(json.dumps(row) for row in (chunk, {**chunk, "chunk_id": "unreviewed"})))
    docs.write_text(json.dumps({**provenance, "cwe_ids": [22], "programming_languages": ["Java"]}))

    def digest(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    hashes = {"chunks_sha256": digest(chunks), "documents_sha256": digest(docs)}
    audit = tmp_path / "audit.json"
    audit.write_text(json.dumps({**hashes, "chunks": [{
        **chunk, "decision": "approved", "text_sha256": hashlib.sha256(text.encode()).hexdigest(),
    }]}))
    contract = tmp_path / "contract.json"
    contract.write_text(json.dumps({
        "contract_id": COHORT_CONTRACT_ID,
        "audit": {"path": str(audit), "sha256": digest(audit)},
        "cohort": {"revisions": {"project/buggy": "rev"}},
        "metadata_filter": {"cwe_id": 22, "programming_language": "Java"},
        "ranking": {"rrf_k": 60, "top_k": 3},
        "admitted_retrieval": {
            **hashes, "chunks_path": str(chunks), "documents_path": str(docs),
            "embedding_model_name": "embedding", "embedding_model_digest": "digest",
            "embedding_dimension": 1, "corpus_id": "corpus",
        },
        "record_contract": {
            "status_requirement": "passed", "required_record_fields": ["results"],
            "required_result_fields": ["chunk_id"],
        },
    }))
    finding = {"id": "candidate", "source_revision": "rev", "cwes": [22]}
    context = {"candidate_id": "candidate", "lines": []}
    scope = {
        "source_key": "project/buggy", "source_revision": "rev",
        "paired_manifest_sha256": "paired-hash",
        "candidate_context_hashes": {candidate_context_hash(finding, context)},
    }
    embeddings = []

    def embed(_endpoint, _model, inputs, *_):
        embeddings.append(inputs)
        return [[1.0] for _ in inputs]

    provider = build_provider(
        contract, metadata_reader=lambda *_: {"model_digest": "digest"},
        embedding_function=embed, cohort_scope=scope,
    )
    bundle = provider(finding, context)
    assert [row["chunk_id"] for row in bundle["knowledge_items"]] == ["approved"]
    assert bundle["cohort_provenance"]["paired_manifest_sha256"] == "paired-hash"
    assert bundle["cohort_provenance"]["audit_sha256"] == digest(audit)
    with pytest.raises(ValueError, match="outside the audited cohort"):
        provider({**finding, "source_revision": "wrong"}, context)
    with pytest.raises(ValueError, match="frozen paired inputs"):
        provider(finding, {**context, "lines": [{"text": "changed"}]})
    assert len(embeddings) == 1


def test_v4_audit_selects_only_identical_reviewed_chunks() -> None:
    selected = {
        "chunk_id": "approved",
        "source_id": "source",
        "section_path": ["Mitigation"],
        "raw_source_sha256": "source-hash",
        "text": "Use a fixed set of allowed paths.",
    }
    approvals = {"chunks": [{
        "chunk_id": selected["chunk_id"],
        "source_id": selected["source_id"],
        "section_path": selected["section_path"],
        "raw_source_sha256": selected["raw_source_sha256"],
        "text_sha256": hashlib.sha256(selected["text"].encode()).hexdigest(),
        "decision": "approved",
    }]}
    unreviewed = {**selected, "chunk_id": "unreviewed"}
    assert select_audited_chunks([selected, unreviewed], approvals) == [selected]
    with pytest.raises(VariantContractError, match="audit identity mismatch"):
        select_audited_chunks([{**selected, "text": "Altered text"}], approvals)
    with pytest.raises(VariantContractError, match="absent from corpus"):
        select_audited_chunks([unreviewed], approvals)


@pytest.mark.parametrize(("text", "reviewed"), [
    ("Use a fixed set of allowed paths.", True),
    ("Use a fixed set of allowed paths.", False),
    ("The benchmark expects testcase A.java to be reported as a true positive.", False),
])
def test_provider_requires_scoped_review(tmp_path: Path, text: str, reviewed: bool) -> None:
    metadata = {"cwe_ids": [22], "programming_languages": ["Java"]}
    provenance = {
        "document_id": "document-1",
        "document_version_id": "version-1",
        "source_id": "source-1",
        "content_sha256": "content",
        "raw_source_sha256": "source",
    }
    chunks = tmp_path / "chunks.jsonl"
    documents = tmp_path / "documents.jsonl"
    chunks.write_text(json.dumps({
        **provenance,
        "chunk_id": "chunk-1",
        "section_path": ["Path validation"],
        "text": text,
    }) + "\n")
    documents.write_text(json.dumps({**provenance, **metadata}) + "\n")
    contract = tmp_path / "contract.json"
    finding = {"id": "candidate"}
    context = {"candidate_id": "candidate", "lines": []}
    scope_hash = hashlib.sha256(json.dumps(
        [finding, context], sort_keys=True, separators=(",", ":"),
    ).encode()).hexdigest()
    contract.write_text(json.dumps({
        "admitted_retrieval": {
            "chunks_path": str(chunks),
            "documents_path": str(documents),
            "embedding_model_name": "embedding",
            "embedding_model_digest": "digest",
            "corpus_id": "corpus",
        },
        "metadata_filter": {"cwe_id": 22, "programming_language": "Java"},
        "ranking": {"rrf_k": 60, "top_k": 1},
        "chunk_review": {
            "candidate_context_sha256": scope_hash,
            "approved_text_sha256": {"chunk-1": hashlib.sha256(text.encode()).hexdigest()} if reviewed else {},
        },
        "record_contract": {
            "status_requirement": "passed",
            "required_record_fields": ["results"],
            "required_result_fields": ["chunk_id"],
        },
    }))

    provider = build_provider(
        contract,
        metadata_reader=lambda *_: {"model_digest": "digest"},
        embedding_function=lambda _endpoint, _model, inputs, *_: [[1.0] for _ in inputs],
    )

    if reviewed:
        assert provider(finding, context)["knowledge_items"][0]["chunk_id"] == "chunk-1"
        with pytest.raises(ValueError, match="audit scope"):
            provider({**finding, "path": "Other.java"}, context)
    else:
        with pytest.raises(TriageRetrievalError, match="chunk-1") as rejected:
            provider(finding, context)
        assert rejected.value.retrieval_results[0]["final_rank"] == 1


def test_query_is_deterministic_and_bound_to_frozen_candidate_context() -> None:
    finding = {"id": "candidate-1", "cwes": [22], "rule_id": "java/path-injection", "message": "x", "path": "A.java"}
    context = {"candidate_id": "candidate-1", "lines": [{"id": "F1:L1", "text": "entry.getName();"}]}

    assert deterministic_query(finding, context) == deterministic_query(finding, context)


def test_query_rejects_mismatched_context() -> None:
    with pytest.raises(TriageRetrievalError, match="identities"):
        deterministic_query({"id": "candidate-1"}, {"candidate_id": "candidate-2", "lines": []})


def test_contract_query_id_gate_accepts_registered_rule() -> None:
    validate_query_id({"allowed_query_ids": ["java/path-injection"]}, {"rule_id": "java/path-injection"})


def test_contract_query_id_gate_rejects_unregistered_rule() -> None:
    with pytest.raises(TriageRetrievalError, match="not permitted"):
        validate_query_id({"allowed_query_ids": ["java/path-injection"]}, {"rule_id": "java/zipslip"})


def test_contract_without_query_id_gate_remains_compatible() -> None:
    validate_query_id({}, {"rule_id": "java/zipslip"})
