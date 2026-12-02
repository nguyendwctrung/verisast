"""Shared stages for the two manual CodeQL Colab experiment notebooks."""

import json
from argparse import Namespace
from datetime import datetime, timezone
from pathlib import Path

from colab_checkpoint import file_hash, publish
from colab_package import verify_bundle_tree
from colab_progress import ColabProgress
from colab_stages import StageStore
from experiment import read_labels, validate_reviewed_units
from experiment_coverage import checkpoint_coverage, dataset_inventory, write_coverage
from experiment_execution import checkpoint_baseline, checkpoint_metrics, checkpoint_triage, lock_baseline, manual_sources
from experiment_runner import validate_result_name
from manual_build import verify_codeql_bundle, verify_toolchain
from run_experiment import _runtime_issues, inspect_experiment


class ColabWorkflow:
    def __init__(self, dataset: str, run_id: str, local: Path, storage: Path,
                 bundle: Path, expected_sha256: str, inputs: Namespace):
        validate_result_name(run_id)
        if dataset not in {"owasp", "cwe-bench"} or dataset != inputs.dataset:
            raise ValueError("notebook and experiment dataset differ")
        self.dataset = dataset
        self.inputs = inputs
        self.bundle = bundle
        self.expected_sha256 = expected_sha256
        self.stages = StageStore(local / run_id, storage / run_id, {
            "run_id": run_id, "bundle_sha256": expected_sha256, "dataset": dataset,
        })
        self.ready = False

    def preflight(self) -> dict:
        self.ready = False
        if file_hash(self.bundle) != self.expected_sha256:
            raise ValueError("experiment bundle hash mismatch")
        verify_bundle_tree(getattr(self.inputs, "bundle_root", self.inputs.manifest.parent.parent),
                           self.dataset)
        self.manifest, self.contracts, result = inspect_experiment(
            self.inputs, probe_runtime=False, portable=True)
        if not result["ready"]:
            raise ValueError("preflight failed\n" + "\n".join(result["issues"]))
        self.profile = json.loads(self.inputs.scan_config.read_text(encoding="utf-8"))
        self.sources = manual_sources(self.manifest, self.dataset, self.inputs.source_root, self.profile)
        feasibility = json.loads(self.inputs.feasibility_manifest.read_text(encoding="utf-8"))
        revisions = {(row["slug"], row["role"]): row["revision"] for row in feasibility["sources"]
                     if row["dataset"] == self.dataset}
        if any(revisions.get((source["slug"], source["role"])) != source["revision"]
               for source in self.sources):
            raise ValueError("registered feasibility revisions differ from the selected checkouts")
        self.inventory = dataset_inventory(self.dataset, self.inputs.source_root)
        if self.dataset == "owasp":
            labels = self.inputs.source_root / "owasp-benchmark-java-v1.2" / "expectedresults-1.2.csv"
            self.registered = (set(self.inventory) if self.manifest["mode"] == "full" else
                               {item for ids in self.manifest["owasp"]["selected_ids"].values() for item in ids})
            self.units = [row for row in read_labels(labels) if row["test_id"] in self.registered]
        else:
            self.registered = {str(source["slug"]) for source in self.sources}
            self.units = validate_reviewed_units(
                json.loads(self.inputs.reviewed_units.read_text(encoding="utf-8")),
                sorted(self.registered),
            )
        if not self.registered or self.registered - self.inventory.keys():
            raise ValueError("registered cohort differs from the original snapshot")
        diagnostics = verify_toolchain(self.profile)
        codeql = verify_codeql_bundle(self.profile)
        self.profile.update(codeql=codeql["executable"], resolved_suite=codeql["suite_path"])
        codeql_identity = {key: value for key, value in codeql.items() if key not in {"executable", "suite_path"}}
        previous = self.stages.run("preflight", self.dataset, lambda _: {
            "status": "complete", "versions": {name: row["version"] for name, row in diagnostics.items()},
            "diagnostics": diagnostics, "codeql": codeql_identity,
        })
        if (previous.get("versions") != {name: row["version"] for name, row in diagnostics.items()}
                or previous.get("codeql") != codeql_identity):
            raise ValueError("toolchain differs from the saved preflight")
        self.ready = True
        return {**result, "toolchain": previous["versions"]}

    def feasibility(self) -> dict:
        self._require_preflight()
        outcomes = {}
        with ColabProgress() as display:
            total = len(self.sources)
            for index, source in enumerate(self.sources):
                source_id = f"{source['slug']}/{source['role']}"

                def progress(event: dict) -> None:
                    display({**event, "source_id": source_id, "completed": index, "total": total})

                progress({"stage": "source", "status": "running"})
                result = checkpoint_baseline(self.stages, self.manifest, source,
                                             self.profile, self.units, progress)
                outcomes[source_id] = result
                display({**result, "stage": "source", "source_id": source_id,
                         "completed": index + 1, "total": total})
        return outcomes

    def lock_inputs(self) -> dict:
        self._require_preflight()
        source_ids = [f"{source['slug']}/{source['role']}" for source in self.sources]
        if any((self.stages.read("baseline", source_id) or {}).get("feasibility") is not True
               for source_id in source_ids):
            raise ValueError("all registered sources must pass manual feasibility")
        return {source_id: lock_baseline(self.stages, source_id) for source_id in source_ids}

    def run_abc(self) -> None:
        locks = self.lock_inputs()
        issues = _runtime_issues(self.inputs.scan_config, self.inputs.inference_config)
        if issues:
            raise ValueError("runtime verification failed\n" + "\n".join(issues))
        with ColabProgress() as display:
            for source_id in locks:
                for variant in ("B", "C"):
                    for repetition in (1, 2, 3):
                        def progress(event: dict) -> None:
                            display({**event, "stage": "triage", "source_id": source_id,
                                     "variant": variant, "repetition": repetition,
                                     "status": "running"})

                        result = checkpoint_triage(
                            self.stages, source_id, variant, repetition, self.inputs.prompt,
                            self.inputs.inference_config, self.contracts, self.dataset, progress,
                        )
                        display({"completed": 0, "total": 0, **result, "stage": "triage",
                                 "source_id": source_id, "variant": variant, "repetition": repetition})

    def report(self, output: Path | None = None) -> dict:
        self._require_preflight()
        now = datetime.now(timezone.utc)
        if output is None:
            output = self.stages.storage / now.strftime("report-%Y%m%dT%H%M%S%fZ")
        archive = output.with_suffix(".zip")
        if archive.exists():
            raise FileExistsError(archive)
        output.mkdir(parents=True)
        exclusions = self.manifest["owasp" if self.dataset == "owasp" else "cwe_bench"].get("exclusions", {})
        report = checkpoint_coverage(self.stages, self.inventory, self.registered, exclusions,
                                     source_kind="checkout" if self.dataset == "owasp" else "revision")
        write_coverage(output, report)
        checkpoint_metrics(self.stages, self.dataset, self.units, report["units"], output)
        counts = report["counts"]
        manifest = {
            "schema_version": 1, "identity": self.stages.identity, "created_at": now.isoformat(),
            "status": "completed" if counts["ABC"]["count"] == len(self.registered) else "partial",
            "cohort_manifest_sha256": file_hash(self.inputs.manifest),
            "scan_config_sha256": file_hash(self.inputs.scan_config),
            "checkpoints": self.stages.references(),
            "artifacts": {path.relative_to(output).as_posix(): file_hash(path)
                          for path in sorted(output.rglob("*")) if path.is_file()},
        }
        with (output / "manifest.json").open("x", encoding="utf-8") as stream:
            json.dump(manifest, stream, indent=2)
            stream.write("\n")
        publish(output, archive, {**self.stages.identity, "stage": "report", "report": output.name})
        return {**counts, "report_archive": str(archive)}

    def _require_preflight(self) -> None:
        if not self.ready:
            raise ValueError("successful preflight is required")
