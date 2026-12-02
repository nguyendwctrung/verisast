import hashlib
import json
from pathlib import Path

import pytest

from run_experiment import _gate_status


@pytest.fixture
def scoped(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    def write(name, data):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def ref(path, parent=tmp_path):
        return {"path": path.relative_to(parent).as_posix(),
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}

    slugs = ["one", "two", "three", "four"]
    sources = [{"slug": slug, "role": role, "revision": f"{index:040x}"}
               for index, (slug, role) in enumerate(
                   (slug, role) for slug in slugs for role in ("buggy", "fixed"))]
    revisions = {f"{row['slug']}/{row['role']}": row["revision"] for row in sources}
    contracts = {cwe: write(f"cwe-{cwe}.json", {
        "contract_id": "variant-c-retrieval-bundle-v4", "metadata_filter": {"cwe_id": int(cwe)},
        "cohort": {"revisions": revisions},
    }) for cwe in ("22", "78", "79", "94")}
    paths = {
        "manifest": write("manifest.json", {
            "schema_version": 1, "mode": "partial", "cwe_bench": {"selected_slugs": slugs},
        }),
        "reviewed_units": write("units.json", [
            {"target_id": key, "symbol_ranges": [{}] * (4 if i < 6 else 3)}
            for i, key in enumerate(revisions)
        ]),
        "feasibility": write("feasibility.json", {"sources": sources}),
        "retrieval_contracts": write("mapping.json", {k: p.name for k, p in contracts.items()}),
        "scan_config": write("configs/scan.json", {}),
        "inference_config": write("configs/inference.json", {"schema": "../schema.json",
                                                            "neutral_contract": "../neutral.json"}),
        "prompt": write("prompt.txt", {}),
    }
    matching = write("matching.json", {
        "pending_rows": [{}] * 4, "draft_units": json.loads(paths["reviewed_units"].read_bytes()),
    })
    od002 = write("od002.json", {
        "decision": "OD-002", "dataset": "cwe-bench", "mode": "partial",
        "inputs": {k: ref(paths[k]) for k in ("manifest", "reviewed_units", "feasibility", "retrieval_contracts")},
        "revisions": revisions, "matching_interval_count": 30, "excluded_rows": [{}] * 4,
        "matching_review": ref(matching), "contracts": {k: ref(v) for k, v in contracts.items()},
    })
    od006 = write("od006.json", {
        "decision": "OD-006", "dataset": "cwe-bench", "mode": "partial", "od002": ref(od002),
        "inputs": {**{k: ref(paths[k]) for k in ("scan_config", "inference_config", "prompt")},
                   "schema": ref(write("schema.json", {})), "neutral_contract": ref(write("neutral.json", {}))},
        "repetitions": {"A": 2, "B": 3, "C": 3},
    })
    records = {"OD-002": ref(od002), "OD-006": ref(od006)}
    approval = write("approval.json", {"status": "accepted", "approved_by": "fixture-user",
                                      "record_hashes": {k: v["sha256"] for k, v in records.items()}})
    gate = {"format": "d015-scoped-v1", "dataset": "cwe-bench", "mode": "partial",
            "status": "accepted", "approval": ref(approval), "records": records}
    return write, gate, paths, contracts


@pytest.mark.parametrize(("change", "message"), [
    ("draft", "awaiting user approval"), ("missing", "OD-006"),
    ("revision", "revisions"), ("config", "inference_config"), ("mapping", "retrieval_contracts"),
    ("schema", "schema"), ("full", "partial"), ("owasp", "partial"), ("both", "partial"),
    ("approval", "approval"), ("contract", "CWE-22"),
])
def test_scoped_gate_rejects_mismatches(scoped, change, message):
    write, gate, paths, contracts = scoped
    dataset = change if change in {"owasp", "both"} else "cwe-bench"
    mode = "full" if change == "full" else "partial"
    if change == "draft":
        gate["status"] = "draft"
    elif change == "missing":
        del gate["records"]["OD-006"]
    elif change == "revision":
        od002 = Path("od002.json")
        data = json.loads(od002.read_bytes())
        data["revisions"]["one/buggy"] = "f" * 40
        od002.write_text(json.dumps(data), encoding="utf-8")
        gate["records"]["OD-002"]["sha256"] = hashlib.sha256(od002.read_bytes()).hexdigest()
    elif change in {"config", "mapping", "schema", "approval", "contract"}:
        path = {"config": paths["inference_config"], "mapping": paths["retrieval_contracts"],
                "schema": Path("schema.json"), "approval": Path("approval.json"), "contract": contracts["22"]}[change]
        path.write_text('{"changed":true}', encoding="utf-8")
    issues = []
    status = _gate_status(write("gate.json", gate), (dataset, mode, paths, contracts), issues)
    assert status == {"OD-002": False, "OD-006": False}
    assert any(message in issue for issue in issues)


def test_scoped_gate_accepts_both_decisions_while_global_od002_is_open(scoped):
    write, gate, paths, contracts = scoped
    issues = []
    assert _gate_status(write("gate.json", gate), ("cwe-bench", "partial", paths, contracts), issues) == {
        "OD-002": True, "OD-006": True,
    }
    assert issues == []


def test_legacy_gate_still_requires_project_wide_od002_closure(scoped, tmp_path, monkeypatch):
    write, gate, paths, contracts = scoped
    checkout = tmp_path / "fixture-checkout"
    decisions = checkout / ".agent" / "planning" / "OPEN_DECISIONS.md"
    decisions.parent.mkdir(parents=True)
    decisions.write_text("| OD-002 | Open |\n", encoding="utf-8")
    monkeypatch.setattr("run_experiment.__file__", str(checkout / "src/run_experiment.py"))
    approval = gate["approval"]
    payload = {key: {"status": "accepted", "evidence_path": approval["path"], "sha256": approval["sha256"]}
               for key in ("OD-002", "OD-006")}
    assert _gate_status(write("legacy.json", payload)) == {"OD-002": False, "OD-006": True}


def test_cli_routes_accepted_scope_to_preflight(scoped, monkeypatch, capsys):
    from run_experiment import main

    write, gate, paths, _ = scoped
    gate_path = write("gate.json", gate)

    def preflight(_manifest, *args, approvals):
        assert approvals == {"OD-002": True, "OD-006": True}
        return {"issues": []}

    monkeypatch.setattr("run_experiment.preflight", preflight)
    monkeypatch.setattr("run_experiment.validate_reviewed_units", lambda *_: None)
    monkeypatch.setattr("run_experiment.verify_reviewed_unit_provenance", lambda *_: [])
    monkeypatch.setattr("run_experiment._feasibility_issues", lambda *_, **kwargs: [])
    monkeypatch.setattr("run_experiment._required_cwes", lambda *_: {"22", "78", "79", "94"})
    monkeypatch.setattr("run_experiment._contract_issues", lambda *_: [])
    monkeypatch.setattr("run_experiment._runtime_issues", lambda *_: [])
    assert main([
        "preflight", "--dataset", "cwe-bench", "--mode", "partial", "--result-name", "fixture",
        "--manifest", str(paths["manifest"]), "--gate-evidence", str(gate_path),
        "--reviewed-units", str(paths["reviewed_units"]), "--feasibility-manifest", str(paths["feasibility"]),
        "--retrieval-contracts", str(paths["retrieval_contracts"]), "--scan-config", str(paths["scan_config"]),
        "--inference-config", str(paths["inference_config"]), "--prompt", str(paths["prompt"]),
    ]) == 0
    assert json.loads(capsys.readouterr().out)["ready"] is True
