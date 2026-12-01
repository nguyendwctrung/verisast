import hashlib
import json
from pathlib import Path
from typing import Callable

from cohort_retrieval import COHORT_CONTRACT_ID, audited_pool, authorize_candidate, pinned_json
from ollama_client import embed, metadata
from retrieval import build_retrieval_record, rank_hybrid
from retrieval_evaluate import load_projected_chunks
from variant_contract import VariantContractError, validate_retrieval_bundle


class TriageRetrievalError(ValueError):
    def __init__(self, message: str, ranked_results: list[dict[str, object]] | None = None) -> None:
        super().__init__(message)
        self.retrieval_results = ranked_results


def build_provider(
    contract_path: Path,
    metadata_reader: Callable[[str, str, int], dict[str, object]] = metadata,
    embedding_function: Callable[[str, str, list[str], int, str], list[list[object]]] = embed,
    *,
    cohort_scope: dict[str, object] | None = None,
) -> Callable[[dict[str, object], dict[str, object]], dict[str, object]]:
    contract_bytes = contract_path.read_bytes()
    contract = json.loads(contract_bytes)
    cohort_contract = contract.get("contract_id") == COHORT_CONTRACT_ID
    admitted = contract["admitted_retrieval"]
    chunks_path = Path(str(admitted["chunks_path"]))
    documents_path = Path(str(admitted["documents_path"]))
    for path in (chunks_path, documents_path):
        if not path.is_file():
            raise TriageRetrievalError(f"missing frozen corpus input: {path}")
    if cohort_contract or contract.get("contract_id") == "variant-c-retrieval-bundle-v3":
        for field, path in (("chunks_sha256", chunks_path), ("documents_sha256", documents_path)):
            if hashlib.sha256(path.read_bytes()).hexdigest() != admitted.get(field):
                raise TriageRetrievalError(f"frozen corpus hash mismatch: {field}")
    observed = metadata_reader("http://127.0.0.1:11434", str(admitted["embedding_model_name"]), 120)
    if observed.get("model_digest") != admitted["embedding_model_digest"]:
        raise TriageRetrievalError("embedding model digest does not match contract")
    chunks = load_projected_chunks(chunks_path, documents_path)
    if cohort_contract:
        audit = pinned_json(contract.get("audit"), "chunk audit")
        chunks = audited_pool(chunks, audit, admitted)
        contract["approved_text_sha256"] = {
            chunk["chunk_id"]: hashlib.sha256(chunk["text"].encode("utf-8")).hexdigest()
            for chunk in chunks
        }
    metadata_filter = contract["metadata_filter"]
    ranking = contract["ranking"]
    model = str(admitted["embedding_model_name"])
    digest = str(admitted["embedding_model_digest"])
    retrieval_config = {"embedding": admitted, "metadata_filter": metadata_filter, "ranking": ranking}
    if cohort_contract:
        retrieval_config["audit_sha256"] = contract["audit"]["sha256"]

    def embed_inputs(inputs: list[str]) -> list[list[object]]:
        vectors = embedding_function("http://127.0.0.1:11434", model, inputs, 120, "0s")
        if cohort_contract and not all(
            isinstance(vector, list) and len(vector) == admitted["embedding_dimension"]
            for vector in vectors
        ):
            raise TriageRetrievalError("embedding dimension does not match contract")
        return vectors

    def provider(finding: dict[str, object], context: dict[str, object]) -> dict[str, object]:
        if cohort_contract:
            authorize_candidate(contract, cohort_scope, finding, context)
        validate_query_id(contract, finding)
        query = deterministic_query(finding, context)
        results = rank_hybrid(
            query, chunks, int(metadata_filter["cwe_id"]), str(metadata_filter["programming_language"]),
            embed_inputs,
            int(ranking["rrf_k"]), int(ranking["top_k"]),
        )
        record = build_retrieval_record(
            str(admitted["corpus_id"]), retrieval_config, model, digest,
            query, metadata_filter, results,
        )
        try:
            bundle = validate_retrieval_bundle(contract, finding, context, record, chunks)
        except VariantContractError as error:
            # Keep ranked provenance available without sending rejected text to the LLM.
            raise TriageRetrievalError(str(error), record["results"]) from error
        if cohort_contract:
            bundle["cohort_provenance"] = {
                "contract_sha256": hashlib.sha256(contract_bytes).hexdigest(),
                "audit_sha256": contract["audit"]["sha256"],
                "chunks_sha256": admitted["chunks_sha256"],
                "documents_sha256": admitted["documents_sha256"],
                "paired_manifest_sha256": cohort_scope["paired_manifest_sha256"],
            }
        return bundle
    return provider


def validate_query_id(contract: dict[str, object], finding: dict[str, object]) -> None:
    """Apply an optional contract-level CodeQL query identity gate."""
    allowed = contract.get("allowed_query_ids")
    if allowed is None:
        return
    if not isinstance(allowed, list) or not allowed or not all(
        isinstance(item, str) and item.strip() for item in allowed
    ):
        raise TriageRetrievalError("allowed_query_ids must be a non-empty string list")
    rule_id = finding.get("rule_id")
    if not isinstance(rule_id, str) or rule_id not in allowed:
        raise TriageRetrievalError("finding rule_id is not permitted by the retrieval contract")


def deterministic_query(finding: dict[str, object], context: dict[str, object]) -> str:
    if not isinstance(finding.get("id"), str) or context.get("candidate_id") != finding["id"]:
        raise TriageRetrievalError("finding and context identities must match")
    lines = context.get("lines")
    if not isinstance(lines, list):
        raise TriageRetrievalError("context lines are required")
    text = " ".join(str(line.get("text", "")) for line in lines if isinstance(line, dict))
    payload = {"cwes": finding.get("cwes", []), "rule_id": finding.get("rule_id", ""), "message": finding.get("message", ""), "path": finding.get("path", ""), "context": text}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))
