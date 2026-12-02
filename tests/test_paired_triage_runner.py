import json
from pathlib import Path

import pytest

from cohort_retrieval import authorize_candidate
from ollama_client import OllamaError
from paired_manifest import create as create_paired_manifest
from triage import TriageError, run_paired


def _inputs(tmp_path: Path) -> tuple[Path, Path, Path, Path, Path]:
    findings = tmp_path / "findings.jsonl"
    contexts = tmp_path / "contexts.jsonl"
    prompt = tmp_path / "prompt.txt"
    config = tmp_path / "config.json"
    schema = tmp_path / "schema.json"
    neutral_contract = tmp_path / "neutral-contract.json"
    findings.write_text(json.dumps({"id": "candidate-1", "cwes": [22]}) + "\n", encoding="utf-8")
    contexts.write_text(json.dumps({"candidate_id": "candidate-1", "lines": [{"id": "F1:L1", "text": "sink();"}], "guards": []}) + "\n", encoding="utf-8")
    prompt.write_text("{guard_packet}\n{finding}\n{context}\n{required_guard_ids}\n{retrieved_knowledge}", encoding="utf-8")
    schema.write_text(json.dumps({"properties": {"knowledge_used": {"maxItems": 4}, "guard_assessments": {"items": {}}}}), encoding="utf-8")
    neutral_contract.write_text(json.dumps({"contract_id": "neutral-triage-interface"}), encoding="utf-8")
    config.write_text(json.dumps({
        "interface": "neutral-triage", "knowledge_slot_max_items": 3,
        "schema": "schema.json", "neutral_contract": "neutral-contract.json",
        "endpoint": "http://x", "model": "m", "model_digest": "digest",
        "timeout_seconds": 1, "max_response_tokens": 1, "context_tokens": 1,
        "keep_alive": "0s",
    }), encoding="utf-8")
    manifest = tmp_path / "paired.json"
    create_paired_manifest(
        findings, contexts, prompt, config, manifest, "source-revision", ["python", "main.py"],
    )
    return findings, contexts, prompt, config, manifest


@pytest.fixture(autouse=True)
def verified_local_model(monkeypatch) -> None:
    monkeypatch.setattr("triage.metadata", lambda *args: {"model_digest": "digest"})
    monkeypatch.setattr("triage.generate", lambda *args: ({"response": "{}"}, "raw"))


def test_b_runner_uses_empty_knowledge_bundle(tmp_path: Path) -> None:
    findings, contexts, prompt, config, manifest = _inputs(tmp_path)

    events = []
    result = run_paired(findings, contexts, prompt, config, tmp_path / "b-run", "B", None,
                        paired_manifest_path=manifest, progress=events.append)

    request = json.loads((tmp_path / "b-run" / "requests" / "candidate-1.json").read_text(encoding="utf-8"))
    assert result["variant"] == "B"
    assert request["retrieved_knowledge"] == []
    assert events == [{"completed": 1, "total": 1, "uncertain": 1,
                       "errors": 1, "retrieval_errors": 0}]


def test_c_runner_writes_validated_retrieval_evidence(tmp_path: Path) -> None:
    findings, contexts, prompt, config, manifest = _inputs(tmp_path)

    result = run_paired(
        findings, contexts, prompt, config, tmp_path / "c-run", "C",
        lambda finding, context: {"knowledge_items": [{"knowledge_id": "chunk-v1:one"}]}, paired_manifest_path=manifest,
    )

    request = json.loads((tmp_path / "c-run" / "requests" / "candidate-1.json").read_text(encoding="utf-8"))
    assert result["variant"] == "C"
    assert request["retrieved_knowledge"] == [{"knowledge_id": "chunk-v1:one"}]
    assert (tmp_path / "c-run" / "retrieval-records.jsonl").exists()
    verdict = json.loads((tmp_path / "c-run" / "verdicts.jsonl").read_text(encoding="utf-8"))
    assert verdict["retrieval_seconds"] >= 0


def test_c_runner_converts_retrieval_failure_to_uncertain(tmp_path: Path) -> None:
    findings, contexts, prompt, config, manifest = _inputs(tmp_path)

    run_paired(
        findings, contexts, prompt, config, tmp_path / "c-failure", "C",
        lambda finding, context: (_ for _ in ()).throw(RuntimeError("digest mismatch")), paired_manifest_path=manifest,
    )

    verdict = json.loads((tmp_path / "c-failure" / "verdicts.jsonl").read_text(encoding="utf-8"))
    error = json.loads((tmp_path / "c-failure" / "retrieval-errors.jsonl").read_text(encoding="utf-8"))
    assert verdict["effective_verdict"] == "UNCERTAIN"
    assert error["candidate_id"] == "candidate-1"


def test_runner_records_raw_response_on_ollama_success(tmp_path: Path, monkeypatch) -> None:
    findings, contexts, prompt, config, manifest = _inputs(tmp_path)
    config_data = json.loads(config.read_text(encoding="utf-8"))
    config_data["model_digest"] = "d"
    config.write_text(json.dumps(config_data), encoding="utf-8")
    manifest.unlink()
    create_paired_manifest(findings, contexts, prompt, config, manifest, "source-revision", ["python", "main.py"])
    monkeypatch.setattr("triage.generate", lambda *args: ({"response": "{}"}, "raw"))
    monkeypatch.setattr("triage.metadata", lambda *args: {"model_digest": "d"})

    run_paired(findings, contexts, prompt, config, tmp_path / "run", "B", None, paired_manifest_path=manifest)

    assert (tmp_path / "run" / "raw" / "candidate-1.json").read_text(encoding="utf-8") == "raw"


def test_runner_returns_uncertain_on_ollama_transport_failure(tmp_path: Path, monkeypatch) -> None:
    findings, contexts, prompt, config, manifest = _inputs(tmp_path)
    config_data = json.loads(config.read_text(encoding="utf-8"))
    config_data["model_digest"] = "digest"
    config.write_text(json.dumps(config_data), encoding="utf-8")
    monkeypatch.setattr("triage.generate", lambda *args: (_ for _ in ()).throw(OllamaError("offline")))
    monkeypatch.setattr("triage.metadata", lambda *args: {"model_digest": "digest"})

    run_paired(findings, contexts, prompt, config, tmp_path / "run", "B", None, paired_manifest_path=manifest)

    row = json.loads((tmp_path / "run" / "verdicts.jsonl").read_text(encoding="utf-8"))
    assert row["effective_verdict"] == "UNCERTAIN"
    assert row["error"] == "transport:offline"


def test_c_manifest_records_contract_hash_and_bundle_snapshot(tmp_path: Path) -> None:
    findings, contexts, prompt, config, manifest = _inputs(tmp_path)
    contract = tmp_path / "retrieval-contract.json"
    contract.write_text("{}", encoding="utf-8")

    run_paired(
        findings, contexts, prompt, config, tmp_path / "run", "C",
        lambda finding, context: {"knowledge_items": [{"knowledge_id": "chunk-v1:one"}]}, contract, manifest,
    )

    run_manifest = json.loads((tmp_path / "run" / "manifest.json").read_text(encoding="utf-8"))
    snapshot = json.loads((tmp_path / "run" / "retrieval-bundles" / "candidate-1.json").read_text(encoding="utf-8"))
    assert run_manifest["contracts"]["retrieval"]["path"] == str(contract)
    assert run_manifest["paired_manifest"]["path"] == str(manifest)
    assert run_manifest["retrieval_bundle_snapshots"] == "retrieval-bundles"
    assert snapshot["knowledge_items"][0]["knowledge_id"] == "chunk-v1:one"


def test_runner_rejects_model_digest_mismatch(tmp_path: Path, monkeypatch) -> None:
    findings, contexts, prompt, config, manifest = _inputs(tmp_path)
    config_data = json.loads(config.read_text(encoding="utf-8"))
    config_data["model_digest"] = "expected"
    config.write_text(json.dumps(config_data), encoding="utf-8")
    manifest.unlink()
    create_paired_manifest(findings, contexts, prompt, config, manifest, "source-revision", ["python", "main.py"])
    monkeypatch.setattr("triage.metadata", lambda *args: {"model_digest": "observed"})

    with pytest.raises(TriageError, match="model digest"):
        run_paired(findings, contexts, prompt, config, tmp_path / "run", "B", None, paired_manifest_path=manifest)


def test_runner_rejects_unimplemented_inference_provider(tmp_path: Path) -> None:
    findings, contexts, prompt, config, manifest = _inputs(tmp_path)
    config_data = json.loads(config.read_text(encoding="utf-8"))
    config_data["provider"] = "future-api"
    config.write_text(json.dumps(config_data), encoding="utf-8")
    with pytest.raises(TriageError, match="provider"):
        run_paired(findings, contexts, prompt, config, tmp_path / "run", "B", paired_manifest_path=manifest)


def test_runner_rejects_missing_neutral_provenance_before_creating_output(tmp_path: Path) -> None:
    findings, contexts, prompt, config, manifest = _inputs(tmp_path)
    config_data = json.loads(config.read_text(encoding="utf-8"))
    del config_data["neutral_contract"]
    config.write_text(json.dumps(config_data), encoding="utf-8")

    with pytest.raises(TriageError, match="neutral_contract"):
        run_paired(findings, contexts, prompt, config, tmp_path / "run", "B", None, paired_manifest_path=manifest)

    assert not (tmp_path / "run").exists()


def test_runner_rejects_changed_manifest_input_before_creating_output(tmp_path: Path) -> None:
    findings, contexts, prompt, config, manifest = _inputs(tmp_path)
    findings.write_text(json.dumps({"id": "candidate-2", "cwes": [22]}) + "\n", encoding="utf-8")

    with pytest.raises(TriageError, match="findings hash"):
        run_paired(findings, contexts, prompt, config, tmp_path / "run", "B", None, paired_manifest_path=manifest)

    assert not (tmp_path / "run").exists()


def test_c_runner_selects_retrieval_contract_by_cwe(tmp_path: Path, monkeypatch) -> None:
    findings, contexts, prompt, config, manifest = _inputs(tmp_path)
    contract = tmp_path / "cwe-22.json"
    contract.write_text("{}", encoding="utf-8")
    monkeypatch.setattr("triage.build_provider", lambda path: (
        lambda finding, context: {"knowledge_items": [{"knowledge_id": "chunk-v1:one"}]}
    ))

    result = run_paired(
        findings, contexts, prompt, config, tmp_path / "c-mapped", "C",
        paired_manifest_path=manifest, retrieval_contract_paths={22: contract},
    )

    assert result["contracts"]["retrieval_by_cwe"]["22"]["path"] == str(contract)
    assert json.loads((tmp_path / "c-mapped" / "requests" / "candidate-1.json").read_text(encoding="utf-8"))["retrieved_knowledge"]


def test_outside_cohort_is_uncertain_without_generation(tmp_path: Path, monkeypatch) -> None:
    findings, contexts, prompt, config, manifest = _inputs(tmp_path)
    contract = tmp_path / "cwe-22.json"
    contract.write_text("{}", encoding="utf-8")
    authorized = {"cohort": {"revisions": {"audited/buggy": "source-revision"}}}
    monkeypatch.setattr("triage.build_provider", lambda path, cohort_scope: (
        lambda finding, context: authorize_candidate(authorized, cohort_scope, finding, context)
    ))
    monkeypatch.setattr("triage.generate", lambda *args: pytest.fail("rejected input reached Qwen"))
    output = tmp_path / "outside"
    run_paired(
        findings, contexts, prompt, config, output, "C", paired_manifest_path=manifest,
        retrieval_contract_paths={22: contract}, cohort_source_key="outside/buggy",
    )

    verdict = json.loads((output / "verdicts.jsonl").read_text(encoding="utf-8"))
    assert verdict["effective_verdict"] == "UNCERTAIN"
    assert "source revision is outside" in (output / "retrieval-errors.jsonl").read_text(encoding="utf-8")
    assert not list((output / "requests").iterdir())
