import json

import pytest

from colab_checkpoint import CheckpointError
from colab_stages import StageStore
from experiment_execution import ExecutionError, checkpoint_metrics, checkpoint_triage, lock_baseline


def test_checkpoint_restores_baseline_without_repeating_work(tmp_path):
    storage = tmp_path / "drive"
    identity = {"run_id": "r1", "bundle_sha256": "a" * 64, "dataset": "owasp"}
    store = StageStore(tmp_path / "local", storage, identity)

    def operation(target):
        (target / "evidence.json").write_text('{"passed": true}', encoding="utf-8")
        return {"passed": True}

    assert store.run("baseline", "checkout/source", operation) == {"passed": True}
    resumed = StageStore(tmp_path / "resumed", storage, identity)

    def unexpected(target):
        pytest.fail("completed stage must not run again")

    assert resumed.run("baseline", "checkout/source", unexpected) == {"passed": True}
    assert json.loads((tmp_path / "resumed/baseline/checkout/source/evidence.json").read_text())["passed"]

    wrong = StageStore(tmp_path / "wrong", storage, {**identity, "bundle_sha256": "b" * 64})
    with pytest.raises(CheckpointError, match="identity"):
        wrong.run("baseline", "checkout/source", unexpected)


def test_failed_stage_preserves_evidence_and_can_be_read_in_new_session(tmp_path):
    identity = {"run_id": "r1", "bundle_sha256": "a" * 64, "dataset": "cwe-bench"}
    store = StageStore(tmp_path / "local", tmp_path / "drive", identity)

    def failed_source(target):
        (target / "commands.json").write_text("[]", encoding="utf-8")
        raise RuntimeError("build failed")

    assert store.run("baseline", "sample/fixed", failed_source) == {
        "status": "failed", "reason": "RuntimeError: build failed",
    }
    resumed = StageStore(tmp_path / "resumed", tmp_path / "drive", identity)
    assert resumed.read("baseline", "sample/buggy") is None
    assert resumed.read("baseline", "sample/fixed")["status"] == "failed"
    assert (tmp_path / "resumed/baseline/sample/fixed/commands.json").is_file()


def test_lock_rejects_missing_or_changed_baseline(tmp_path, monkeypatch):
    from colab_checkpoint import file_hash

    stages = StageStore(tmp_path / "local", tmp_path / "drive", {"run_id": "r1"})
    source_id = "sample/fixed"
    with pytest.raises(ExecutionError, match="feasibility"):
        lock_baseline(stages, source_id)

    def baseline(target):
        paths = [target / "A-1/normalized/findings.jsonl", target / "A-1/context/contexts.jsonl"]
        for path in paths:
            path.parent.mkdir(parents=True)
            path.write_text("", encoding="utf-8")
        return {"feasibility": True, "revision": "a" * 40,
                "findings_sha256": file_hash(paths[0]), "contexts_sha256": file_hash(paths[1])}

    stages.run("baseline", source_id, baseline)
    assert lock_baseline(stages, source_id)["revision"] == "a" * 40
    calls = []
    monkeypatch.setattr("experiment_execution.create_paired_manifest", lambda *args: None)

    def triage(findings, contexts, prompt, config, target, variant, **kwargs):
        calls.append((variant, file_hash(findings), file_hash(contexts)))
        target.mkdir()
        (target / "verdicts.jsonl").write_text("", encoding="utf-8")
        return {"status": "completed"}

    monkeypatch.setattr("experiment_execution.run_paired", triage)
    for variant in ("B", "C", "B", "C"):
        result = checkpoint_triage(stages, source_id, variant, 1, tmp_path / "prompt",
                                  tmp_path / "config", {"22": tmp_path / "retrieval"}, "cwe-bench")
        assert result["status"] == "complete"
    assert [call[0] for call in calls] == ["B", "C"]
    assert calls[0][1:] == calls[1][1:]
    changed = stages.root / "baseline" / source_id / "A-1/context/contexts.jsonl"
    changed.write_text("changed", encoding="utf-8")
    with pytest.raises(ExecutionError, match="hash"):
        lock_baseline(stages, source_id)


def test_scoring_uses_only_common_units_and_preserves_uncertain(tmp_path):
    stages = StageStore(tmp_path / "local", tmp_path / "drive", {"run_id": "fixture"})
    checkout = "owasp-benchmark-java-v1.2/source"
    cases = [
        {"test_id": "BenchmarkTest00001", "cwe": 22, "vulnerable": True},
        {"test_id": "BenchmarkTest00002", "cwe": 22, "vulnerable": True},
    ]
    baseline = stages.root / "baseline" / checkout / "A-1/normalized"
    baseline.mkdir(parents=True)
    (baseline / "findings.jsonl").write_text(
        '{"id":"f","path":"BenchmarkTest00001.java","cwes":[22]}\n', encoding="utf-8")
    for variant in ("B", "C"):
        for repetition in (1, 2, 3):
            triage = stages.root / f"{variant}-{repetition}" / checkout / "triage"
            triage.mkdir(parents=True)
            (triage / "verdicts.jsonl").write_text(
                '{"candidate_id":"f","effective_verdict":"UNCERTAIN"}\n', encoding="utf-8")
    rows = [{"unit_id": cases[0]["test_id"], "milestones": ["ABC"], "sources": [{"source_id": checkout}]},
            {"unit_id": cases[1]["test_id"], "milestones": [], "sources": []}]
    metrics = checkpoint_metrics(stages, "owasp", cases, rows, tmp_path / "report")
    assert metrics["A"]["overall"]["tp"] == metrics["C"]["overall"]["tp"] == 1
    assert metrics["A"]["overall"]["fn"] == 0
    assert metrics["C"]["uncertain_count"] == 1


def test_cwe_checkpoint_scoring_keeps_complete_pairs_together(tmp_path):
    from experiment_coverage import checkpoint_coverage

    stages = StageStore(tmp_path / "local", tmp_path / "drive", {"run_id": "fixture"})
    pairs = {name: (f"{name}/buggy", f"{name}/fixed") for name in ("p1", "p2")}
    units = [{"target_id": target, "revision_role": target.split("/")[1],
              "cve_id": pair, "cwe": 22, "path_prefixes": ["src/A.java"],
              "symbol_ranges": [{"path": "src/A.java", "start": 1, "end": 3}]}
             for pair, targets in pairs.items() for target in targets]

    def baseline(target):
        output = target / "A-1/normalized/findings.jsonl"
        output.parent.mkdir(parents=True)
        output.write_text("", encoding="utf-8")
        return {"status": "complete", "feasibility": True, "variants": ["A"]}

    def triage(target):
        (target / "triage").mkdir()
        (target / "triage/verdicts.jsonl").write_text("", encoding="utf-8")
        return {"status": "complete"}

    for source_id in (*pairs["p1"], pairs["p2"][0]):
        stages.run("baseline", source_id, baseline)
        for variant in ("B", "C"):
            for repetition in (1, 2, 3):
                stages.run(f"{variant}-{repetition}", source_id, triage)
    report = checkpoint_coverage(stages, pairs, set(pairs), {})
    assert report["counts"]["ABC"]["count"] == 1
    assert report["counts"]["revision_ABC"]["count"] == 3
    metrics = checkpoint_metrics(stages, "cwe-bench", units, report["units"], tmp_path / "report")
    assert metrics["A"]["pair_count"] == 1
    assert {row["target_id"] for row in metrics["A"]["matches"]} == set(pairs["p1"])
