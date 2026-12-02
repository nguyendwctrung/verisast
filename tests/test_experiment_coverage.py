import csv
import json

import pytest

from experiment_coverage import checkpoint_coverage, coverage, dataset_inventory, write_coverage


def test_cwe_coverage_separates_pairs_revisions_and_common_results():
    inventory = {"one": ("one/buggy", "one/fixed"), "two": ("two/buggy", "two/fixed"),
                 "three": ("three/buggy", "three/fixed"), "four": ("four/buggy", "four/fixed")}
    evidence = {
        "one/buggy": {"status": "complete", "feasibility": True, "variants": ["A", "B", "C"]},
        "one/fixed": {"status": "complete", "feasibility": True, "variants": ["A", "B", "C"]},
        "two/buggy": {"status": "failed", "reason": "build", "log": "raw/commands.json"},
    }
    report = coverage(inventory, {"one", "two"}, {"three": "missing truth"}, evidence)
    assert report["counts"]["ABC"] == {"count": 1, "registered_total": 2, "original_total": 4,
                                       "registered_rate": 0.5, "original_rate": 0.25}
    assert report["counts"]["revision_ABC"]["count"] == 2
    assert report["units"][1]["sources"][1]["status"] == "not_started"
    assert report["units"][2]["status"] == "excluded"
    assert report["units"][3]["status"] == "outside_cohort"


def test_owasp_coverage_keeps_checkout_progress_separate_from_testcases():
    report = coverage({"a": ("checkout",), "b": ("checkout",), "c": ("checkout",)},
                      {"a", "b"}, {}, {"checkout": {"status": "complete",
                      "feasibility": True, "variants": ["A", "B"],
                      "covered_unit_ids": ["a"]}}, source_kind="checkout")
    assert report["counts"]["checkout_A"]["count"] == 1
    assert report["counts"]["A"]["count"] == 1
    assert report["counts"]["ABC"]["count"] == 0
    assert report["units"][1]["status"] == "missing_extraction"


def test_coverage_rejects_unknown_registered_unit():
    with pytest.raises(ValueError, match="unknown"):
        coverage({"a": ("checkout",)}, {"b"}, {}, {})


def test_write_coverage_preserves_all_units_and_never_overwrites(tmp_path):
    report = coverage({"a": ("checkout",), "b": ("checkout",)}, {"a"}, {}, {})
    write_coverage(tmp_path, report)
    assert json.loads((tmp_path / "coverage.json").read_text()) == report
    with (tmp_path / "coverage-units.csv").open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert [(row["unit_id"], row["status"]) for row in rows] == [
        ("a", "not_started"), ("b", "outside_cohort"),
    ]
    with pytest.raises(FileExistsError):
        write_coverage(tmp_path, report)


def test_checkpoint_coverage_counts_completed_repetitions_after_interruption(tmp_path):
    from colab_stages import StageStore

    identity = {"run_id": "r1"}
    storage = tmp_path / "storage"
    stages = StageStore(tmp_path / "local", storage, identity)
    checkout = "owasp-benchmark-java-v1.2/source"
    stages.run("baseline", checkout, lambda _: {
        "status": "complete", "feasibility": True, "variants": ["A"], "covered_unit_ids": ["a"],
    })
    for index in (1, 2, 3):
        stages.run(f"B-{index}", checkout, lambda _: {"status": "complete"})
    stages.run("C-1", checkout, lambda _: {"status": "failed", "reason": "runtime error"})

    resumed = StageStore(tmp_path / "resumed", storage, identity)
    report = checkpoint_coverage(resumed, {"a": (checkout,), "b": (checkout,)}, {"a"}, {},
                                 source_kind="checkout")
    assert report["counts"]["B"]["count"] == 1
    assert report["counts"]["C"]["count"] == report["counts"]["ABC"]["count"] == 0
    record = report["units"][0]["sources"][0]
    assert record["repetitions"]["C-1"]["reason"] == "runtime error"
    assert record["repetitions"]["C-2"]["status"] == "not_started"


def test_dataset_inventory_verifies_original_snapshot_counts(tmp_path):
    owasp = tmp_path / "owasp-benchmark-java-v1.2"
    owasp.mkdir()
    labels = owasp / "expectedresults-1.2.csv"
    labels.write_text("BenchmarkTest00001,x,true,22\n", encoding="utf-8")
    with pytest.raises(ValueError, match="2740"):
        dataset_inventory("owasp", tmp_path)
    labels.write_text("".join(f"BenchmarkTest{i:05},x,true,22\n" for i in range(1, 2741)),
                      encoding="utf-8")
    assert dataset_inventory("owasp", tmp_path)["BenchmarkTest00001"] == (
        "owasp-benchmark-java-v1.2/source",
    )

    cwe = tmp_path / "cwe-bench-java-120" / "data"
    cwe.mkdir(parents=True)
    (cwe / "project_info.csv").write_text(
        "project_slug\n" + "".join(f"project-{i}\n" for i in range(120)), encoding="utf-8")
    inventory = dataset_inventory("cwe-bench", tmp_path)
    assert len(inventory) == 120
    assert inventory["project-0"] == ("project-0/buggy", "project-0/fixed")
