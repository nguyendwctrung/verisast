import json
from argparse import Namespace
from contextlib import nullcontext
from pathlib import Path

import pytest

from colab_workflow import ColabWorkflow
from colab_checkpoint import file_hash


@pytest.mark.parametrize("dataset", ["owasp", "cwe-bench"])
def test_notebook_calls_shared_workflow_in_stage_order(dataset):
    filename = {"owasp": "VeriSAST-OWASP-Colab.ipynb",
                "cwe-bench": "VeriSAST-CWE-Bench-Java-Colab.ipynb"}[dataset]
    notebook = json.loads((Path(__file__).parents[1] / "notebooks" / filename).read_text(encoding="utf-8"))
    cells = ["".join(cell["source"]) for cell in notebook["cells"] if cell["cell_type"] == "code"]
    for cell in cells:
        compile(cell, filename, "exec")
    assert f'DATASET = "{dataset}"' in cells[0]
    assert "ColabWorkflow(" in cells[0]
    assert [cell.split("workflow.", 1)[1].split("(", 1)[0] for cell in cells[1:]] == [
        "preflight", "feasibility", "lock_inputs", "run_abc", "report",
    ]
    assert all(hasattr(ColabWorkflow, method) for method in (
        "preflight", "feasibility", "lock_inputs", "run_abc", "report",
    ))


@pytest.mark.parametrize("interrupted", [True, False])
@pytest.mark.parametrize("dataset", ["owasp", "cwe-bench"])
def test_workflow_exports_checkpoint_coverage(tmp_path, monkeypatch, interrupted, dataset):
    bundle = tmp_path / "bundle.zip"
    bundle.write_bytes(b"fixture")
    registration = tmp_path / "registration"
    registration.mkdir()
    scan = registration / "scan.json"
    scan.write_text('{"build_mode": "manual"}', encoding="utf-8")
    root = tmp_path / "raw"
    units_path = registration / "reviewed-units.json"
    if dataset == "owasp":
        slug, roles, unit = "owasp-benchmark-java-v1.2", ("source",), "BenchmarkTest00001"
        source = root / slug
        source.mkdir(parents=True)
        (source / "expectedresults-1.2.csv").write_text(f"{unit},x,true,22\n", encoding="utf-8")
        manifest = {"mode": "partial", "owasp": {"selected_ids": {"22": [unit]}}}
    else:
        slug, roles, unit = "fixture-cve", ("buggy", "fixed"), "fixture-cve"
        manifest = {"mode": "partial", "cwe_bench": {"selected_slugs": [slug]}}
        units_path.write_text(json.dumps([
            {"target_id": f"{slug}/{role}", "revision_role": role, "cve_id": unit, "cwe": 22,
             "path_prefixes": ["src/A.java"], "symbol_ranges": [{"path": "src/A.java", "start": 1, "end": 2}]}
            for role in roles
        ]), encoding="utf-8")
    source_ids = tuple(f"{slug}/{role}" for role in roles)
    feasibility = registration / "feasibility.json"
    feasibility.write_text(json.dumps({"sources": [{"dataset": dataset,
        "slug": slug, "role": role, "revision": "a" * 40} for role in roles]}),
        encoding="utf-8")
    (registration / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr("colab_workflow.verify_bundle_tree", lambda *_: None)
    monkeypatch.setattr("colab_workflow.inspect_experiment",
                        lambda *args, **kwargs: (manifest, {}, {"ready": True}))
    monkeypatch.setattr("colab_workflow.manual_sources", lambda *args: [{
        "dataset": dataset, "slug": slug, "role": role,
        "revision": "a" * 40, "build_command": "mock build",
    } for role in roles])
    monkeypatch.setattr("colab_workflow.dataset_inventory", lambda *args: {unit: source_ids})
    monkeypatch.setattr("colab_workflow.verify_toolchain", lambda *_: {"java": {"version": "fixture"}})
    monkeypatch.setattr("colab_workflow.verify_codeql_bundle",
                        lambda *_: {"executable": "fixture", "suite_path": "fixture.qls"})
    inputs = Namespace(dataset=dataset, source_root=root, manifest=registration / "manifest.json",
                       scan_config=scan, feasibility_manifest=feasibility, prompt=registration / "prompt.txt",
                       inference_config=registration / "inference.json", reviewed_units=units_path)
    events = []
    monkeypatch.setattr("colab_workflow.ColabProgress", lambda: nullcontext(events.append))
    monkeypatch.setattr("colab_workflow._runtime_issues", lambda *_: [])
    monkeypatch.setattr("experiment_execution.create_paired_manifest", lambda *_: None)
    storage = tmp_path / "drive"
    first = ColabWorkflow(dataset, "test-run", tmp_path / "session1", storage,
                          bundle, file_hash(bundle), inputs)
    assert first.preflight()["toolchain"] == {"java": "fixture"}
    def baseline(target, *args):
        if interrupted:
            raise RuntimeError("fixture build error")
        paths = (target / "A-1/normalized/findings.jsonl", target / "A-1/context/contexts.jsonl")
        for path in paths:
            path.parent.mkdir(parents=True)
            path.write_text("", encoding="utf-8")
        (target / "A-1/extraction-coverage.json").write_text(
            json.dumps({f"src/{unit}.java": True}), encoding="utf-8")
        raw = target / "A-1/raw"
        raw.mkdir()
        (raw / "commands.json").write_text(json.dumps([
            {"stage": "database_create", "duration_seconds": 2.5},
            {"stage": "database_analyze", "duration_seconds": 1.0},
        ]), encoding="utf-8")
        return [{"findings_path": paths[0], "contexts_path": paths[1],
                 "findings": [], "contexts": []}], {"status": "passed"}

    monkeypatch.setattr("experiment_execution.prepare_baseline", baseline)
    runs = []

    def triage(findings, contexts, prompt, config, output, variant, **kwargs):
        runs.append(variant)
        output.mkdir()
        (output / "verdicts.jsonl").write_text("", encoding="utf-8")
        return {"status": "completed"}

    monkeypatch.setattr("experiment_execution.run_paired", triage)
    outcome = first.feasibility()[source_ids[0]]
    assert outcome["status"] == ("failed" if interrupted else "complete")
    if not interrupted:
        assert outcome["build_seconds"] == 2.5
        assert outcome["scan_seconds"] == 1.0
        first.lock_inputs()
        first.run_abc()
        assert runs == ["B", "B", "B", "C", "C", "C"] * len(source_ids)
    else:
        with pytest.raises(ValueError, match="feasibility"):
            first.run_abc()
        assert runs == []

    second = ColabWorkflow(dataset, "test-run", tmp_path / "session2", storage,
                           bundle, file_hash(bundle), inputs)
    second.preflight()
    if interrupted:
        with pytest.raises(ValueError, match="feasibility"):
            second.lock_inputs()
    else:
        assert set(second.lock_inputs()) == set(source_ids)
    counts = second.report(tmp_path / "report")
    assert counts["ABC"]["count"] == int(not interrupted)
    report = json.loads((tmp_path / "report" / "coverage.json").read_text())
    assert report["units"][0]["reason"] == ("RuntimeError: fixture build error" if interrupted else None)
    assert (tmp_path / "report" / "metrics.json").is_file() == (not interrupted)
    manifest_record = json.loads((tmp_path / "report" / "manifest.json").read_text())
    assert manifest_record["identity"]["run_id"] == "test-run"
    assert manifest_record["status"] == ("partial" if interrupted else "completed")
    assert manifest_record["artifacts"]["coverage.json"] == file_hash(tmp_path / "report/coverage.json")
    assert manifest_record["checkpoints"]
    assert (tmp_path / "report.zip").is_file()
