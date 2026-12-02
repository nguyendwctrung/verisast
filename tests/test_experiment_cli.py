import json
import hashlib
from argparse import Namespace
from pathlib import Path

from run_experiment import _contract_issues, _feasibility_issues, _gate_status, _runtime_issues, inspect_experiment, main


def test_notebook_preflight_is_read_only_and_skips_inference(tmp_path, monkeypatch):
    manifest = tmp_path / "partial.json"
    manifest.write_text('{"schema_version": 1, "mode": "partial", "owasp": {}}')
    monkeypatch.setattr("run_experiment.preflight", lambda *args, **kwargs: {"issues": []})
    monkeypatch.setattr("run_experiment._required_cwes", lambda *args: set())
    monkeypatch.setattr("run_experiment._runtime_issues",
                        lambda *args: (_ for _ in ()).throw(AssertionError("runtime probe")))
    args = Namespace(
        manifest=manifest, dataset="owasp", mode=None, source_root=tmp_path,
        retrieval_contracts=None, gate_evidence=None, reviewed_units=None, feasibility_manifest=None,
        scan_config=tmp_path / "scan.json", inference_config=tmp_path / "inference.json",
        prompt=tmp_path / "prompt.txt",
    )
    selected, contracts, result = inspect_experiment(args, probe_runtime=False)
    assert selected["mode"] == "partial"
    assert contracts == {}
    assert not result["ready"]
    assert any("feasibility" in issue for issue in result["issues"])


def test_preflight_cli_reports_missing_inputs_without_a_run(tmp_path: Path, capsys) -> None:
    manifest = tmp_path / "partial.json"
    manifest.write_text(json.dumps({"schema_version": 1, "mode": "partial",
                                    "owasp": {"expected_count": 2, "selected_ids": {"22": ["a", "b"]}}}), encoding="utf-8")
    output = tmp_path / "results"
    status = main(["preflight", "--manifest", str(manifest), "--source-root", str(tmp_path),
                   "--output-dir", str(output), "--result-name", "sample"])
    assert status == 2
    assert not output.exists()
    assert "OWASP" in capsys.readouterr().out


def test_mock_cli_uses_named_output(tmp_path: Path, capsys) -> None:
    status = main(["mock", "--output-dir", str(tmp_path), "--result-name", "fixture"])
    assert status == 0
    assert "mock_completed" in capsys.readouterr().out


def test_run_cli_stops_at_preflight_without_allocating_result(tmp_path: Path, capsys) -> None:
    manifest = tmp_path / "full.json"
    manifest.write_text(json.dumps({"schema_version": 1, "mode": "full",
                                    "owasp": {"expected_count": 2740}}), encoding="utf-8")
    output = tmp_path / "results"
    status = main(["run", "--manifest", str(manifest), "--source-root", str(tmp_path),
                   "--output-dir", str(output), "--result-name", "no-data"])
    assert status == 2
    assert not output.exists()
    assert "issues" in capsys.readouterr().out


def test_new_cli_run_rejects_legacy_scan_profile(tmp_path, monkeypatch, capsys):
    config = tmp_path / "old-scan.json"
    config.write_text('{"codeql":"codeql"}', encoding="utf-8")
    monkeypatch.setattr("run_experiment.inspect_experiment",
                        lambda *_: ({"mode": "partial"}, {}, {"ready": True}))
    monkeypatch.setattr("run_experiment.execute",
                        lambda *_: (_ for _ in ()).throw(AssertionError("legacy scan executed")))
    assert main(["run", "--manifest", "unused.json", "--scan-config", str(config),
                 "--result-name", "fixture"]) == 1
    assert "manual" in capsys.readouterr().err


def test_contract_check_rejects_wrong_cwe(tmp_path: Path) -> None:
    contract = tmp_path / "retrieval.json"
    contract.write_text(json.dumps({"contract_id": "variant-c-retrieval-bundle-v1",
                                    "metadata_filter": {"cwe_id": 22},
                                    "admitted_retrieval": {"chunks_path": "missing"}}), encoding="utf-8")
    issues = _contract_issues({"78": contract}, {"78"})
    assert any("CWE-78" in item for item in issues)


def test_gate_status_requires_verifiable_evidence(tmp_path: Path) -> None:
    gate = tmp_path / "gate.json"
    gate.write_text(json.dumps({"OD-002": {"status": "accepted"},
                                "OD-006": {"status": "accepted"}}), encoding="utf-8")
    assert _gate_status(gate) == {"OD-002": False, "OD-006": False}


def test_portable_legacy_gate_requires_decision_snapshot(tmp_path, monkeypatch):
    evidence = tmp_path / "approval.json"
    evidence.write_text("{}", encoding="utf-8")
    record = {"status": "accepted", "evidence_path": evidence.name,
              "sha256": hashlib.sha256(evidence.read_bytes()).hexdigest()}
    gate = tmp_path / "gate.json"
    gate.write_text(json.dumps({"OD-002": record, "OD-006": record}), encoding="utf-8")
    monkeypatch.setattr("run_experiment.__file__", str(tmp_path / "src/run_experiment.py"))
    assert _gate_status(gate, require_decisions=True) == {"OD-002": False, "OD-006": False}


def test_runtime_check_rejects_model_digest_mismatch(tmp_path: Path, monkeypatch) -> None:
    scan = tmp_path / "scan.json"
    scan.write_text(json.dumps({"codeql": "codeql", "codeql_version": "2.27.0"}), encoding="utf-8")
    inference = tmp_path / "inference.json"
    inference.write_text(json.dumps({"provider": "ollama", "endpoint": "http://local",
                                     "model": "model", "model_digest": "expected",
                                     "timeout_seconds": 1}), encoding="utf-8")
    monkeypatch.setattr("run_experiment._codeql_version", lambda _: "2.27.0")
    monkeypatch.setattr("run_experiment.metadata", lambda *args: {"model_digest": "different"})
    assert any("digest" in issue for issue in _runtime_issues(scan, inference))


def test_feasibility_requires_hashed_scan_evidence(tmp_path: Path) -> None:
    manifest = tmp_path / "feasibility.json"
    manifest.write_text(json.dumps({"sources": [{"dataset": "owasp",
        "slug": "owasp-benchmark-java-v1.2", "role": "source", "status": "complete",
        "target_file_extracted": True}]}), encoding="utf-8")
    issues = _feasibility_issues(manifest, {"mode": "partial", "owasp": {"commit": "abc"}},
                                "owasp", tmp_path)
    assert any("evidence" in issue for issue in issues)


def test_portable_feasibility_checks_revision_instead_of_host_path(tmp_path: Path) -> None:
    commit = "a" * 40
    scan = tmp_path / "scan.json"
    scan.write_text(json.dumps({"status": "complete", "source": "D:/historical",
                                "source_revision": commit}), encoding="utf-8")
    manifest = tmp_path / "feasibility.json"
    manifest.write_text(json.dumps({"sources": [{
        "dataset": "owasp", "slug": "owasp-benchmark-java-v1.2", "role": "source",
        "status": "complete", "target_file_extracted": True, "revision": commit,
        "evidence_path": "scan.json", "sha256": hashlib.sha256(scan.read_bytes()).hexdigest(),
    }]}), encoding="utf-8")
    selection = {"mode": "partial", "owasp": {"commit": commit}}
    assert _feasibility_issues(manifest, selection, "owasp", tmp_path, portable=True) == []
    selection["owasp"]["commit"] = "b" * 40
    assert any("revision" in issue for issue in
               _feasibility_issues(manifest, selection, "owasp", tmp_path, portable=True))
