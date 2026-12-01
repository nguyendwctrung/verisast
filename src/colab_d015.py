"""Run the pinned D-015 phases from the portable Colab workspace."""

import csv
import json
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from colab_checkpoint import file_hash, publish, restore
from context import build as build_context
from context import write as write_context
from experiment_execution import _selection
from experiment_report import evaluate_variants
from ollama_client import metadata
from paired_manifest import create as create_paired_manifest
from run_experiment import _contract_issues, _contracts
from sarif import normalize, write as write_findings
from scan import ScanError, run as scan_source
from score_artifacts import write_score_artifacts
from stability import StabilityError, compare_deterministic_repetitions
from triage import run_paired
from triage_stability import aggregate_triage_runs


TECHNICAL = Path("inventory/experiment-v1/d015-technical")
MANIFEST = Path("inventory/experiment-v1/partial.json")
UNITS = Path("inventory/cwe-bench-development-v1/reviewed-units.json")
MAPPING = Path("inventory/variant-contracts/cwe-bench-partial-v4.json")
SCAN = Path("configs/scan.json")
INFERENCE = Path("configs/inference.json")
PROMPT = Path("prompts/triage.txt")


def read(path: Path):
    return json.loads(path.read_bytes())


def write(path: Path, record: object) -> None:
    with path.open("x", encoding="utf-8") as stream:
        json.dump(record, stream, indent=2)
        stream.write("\n")


def capture(command: list[str], **kwargs) -> str:
    return subprocess.check_output(command, text=True, **kwargs).strip()


def capture_codeql(command: list[str]) -> str:
    lines = []
    for line in capture(command).splitlines():
        if re.match(r"^\[\d+(?:\.\d+)?s\]\[warning\]\[os,container\]\s+Cgroup\b", line):
            print(line, file=sys.stderr, flush=True)
        else:
            lines.append(line)
    return "\n".join(lines).strip()


def require_codeql_version(executable: str, expected: str) -> str:
    version = capture_codeql([executable, "version", "--format=terse"])
    if version != expected:
        raise ValueError(f"CodeQL version mismatch: expected {expected}, observed {version!r}")
    return version


def require_digest(model: str, expected: str, observed: dict) -> None:
    if observed.get("model_digest") != expected:
        raise ValueError(f"Model digest mismatch: {model}")


def require_revision(path: Path, revision: str) -> None:
    if capture(["git", "-C", str(path), "rev-parse", "HEAD"]) != revision:
        raise ValueError(f"Unexpected source revision: {path}")


def require_contracts(contracts: dict, slugs: list[str], feasibility: Path) -> None:
    issues = _contract_issues(contracts, {"22", "78", "79", "94"}, (
        "cwe-bench", "partial",
        {"manifest": MANIFEST, "reviewed_units": UNITS, "feasibility": feasibility, "scan_config": SCAN},
        slugs,
    ))
    if issues:
        raise ValueError("; ".join(issues))


def baseline_status(repeats: list[dict]) -> dict:
    try:
        return compare_deterministic_repetitions(repeats)
    except StabilityError as error:
        return {"status": "unstable", "reason": str(error)}


def acquire(entries: list[dict], directory: Path) -> list[dict]:
    sources = []
    for entry in entries:
        slug, role, revision, url = (entry[key] for key in ("slug", "role", "revision", "url"))
        destination = directory / slug / role
        print(f"Checking out {slug}/{role} at {revision}", flush=True)
        if not destination.exists():
            destination.parent.mkdir(parents=True, exist_ok=True)
            with TemporaryDirectory(dir=destination.parent) as temporary:
                checkout = Path(temporary) / "checkout"
                subprocess.run(["git", "init", "-q", str(checkout)], check=True)
                subprocess.run(["git", "-C", str(checkout), "remote", "add", "origin", url], check=True)
                subprocess.run(["git", "-C", str(checkout), "fetch", "--depth=1", "origin", revision], check=True)
                subprocess.run(["git", "-C", str(checkout), "checkout", "--detach", "FETCH_HEAD"], check=True)
                require_revision(checkout, revision)
                checkout.rename(destination)
        require_revision(destination, revision)
        if capture(["git", "-C", str(destination), "status", "--porcelain"]):
            raise ValueError(f"Dirty worktree: {destination}")
        sources.append({**entry, "dataset": "cwe-bench", "path": destination})
    return sources


def preflight(sources: list[dict], *, feasibility_only: bool = False) -> dict:
    scan, inference = read(SCAN), read(INFERENCE)
    registration = TECHNICAL / "colab-manual-registration.json"
    profile = read(registration)
    scope = TECHNICAL / "od002-scope.json"
    if (profile["od002_sha256"] != file_hash(scope)
            or profile["windows_registration_sha256"] != file_hash(TECHNICAL / "od006-registration.json")):
        raise ValueError("Colab registration provenance differs")
    registered = read(scope)
    revisions = {f"{row['slug']}/{row['role']}": row["revision"] for row in sources}
    if len(sources) != 8 or revisions != registered["revisions"]:
        raise ValueError("Source revision set differs from D-015")
    for row in sources:
        require_revision(row["path"], row["revision"])
    build_info = Path("datasets/raw/cwe-bench-java-120/data/build_info.csv")
    if profile["build_mode"] != "manual" or file_hash(build_info) != profile["build_info_sha256"]:
        raise ValueError("Manual registration or build metadata differs")
    for slug in {row["slug"] for row in sources}:
        manual_recipe(slug, profile, build_info)
    original = (scope.parent / registered["inputs"]["feasibility"]["path"]).resolve()
    contracts = _contracts(MAPPING)
    require_contracts(contracts, read(MANIFEST)["cwe_bench"]["selected_slugs"], original)
    version = require_codeql_version(scan["codeql"], scan["codeql_version"])
    evidence = read(Path(read(contracts["22"])["query_suite_evidence"]["path"]))
    resolved = json.loads(capture_codeql([scan["codeql"], "resolve", "queries", scan["suite"], "--format=json"]))
    required = [row for rules in evidence["cwes"].values() for row in rules]
    for rule in required:
        suffix = f"/{scan['query_pack_version']}/{rule['pack_path']}"
        matches = [Path(name) for name in resolved if Path(name).as_posix().endswith(suffix)]
        if len(matches) != 1 or file_hash(matches[0]) != rule["sha256"]:
            raise ValueError(f"Linux query pack differs: {rule['rule_id']}")
    admitted = read(contracts["22"])["admitted_retrieval"]
    models = {inference["model"]: inference["model_digest"],
              admitted["embedding_model_name"]: admitted["embedding_model_digest"]}
    if not feasibility_only:
        for name, digest in models.items():
            require_digest(name, digest, metadata(inference["endpoint"], name, 120))
    return {
        "ready": True, "dataset": "cwe-bench", "mode": "partial",
        "codeql_version": version, "query_pack_version": scan["query_pack_version"],
        "suite": scan["suite"], "build_mode": "manual", "sources": revisions,
        "models": None if feasibility_only else models,
        "ollama": None if feasibility_only else capture(["ollama", "--version"]),
        "gpu": None if feasibility_only else capture(
            ["nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader"]),
        "colab_registration_sha256": file_hash(registration),
    }


def covered_files(database: Path, required: list[str]) -> dict[str, bool]:
    with ZipFile(database / "src.zip") as archive:
        names = [name.replace("\\", "/") for name in archive.namelist()]
    return {path: sum(name == path or name.endswith("/" + path) for name in names) == 1
            for path in required}


class Run:
    def __init__(self, run_id: str, root: Path, storage: Path, bundle_hash: str, export):
        self.root = root
        self.storage = storage
        self.identity = {"run_id": run_id, "bundle_sha256": bundle_hash}
        self.export = export

    def stage(self, name: str, operation) -> Path:
        target = self.root / name
        archive = self.storage / f"{name.replace('/', '__')}.zip"
        identity = {**self.identity, "stage": name}
        started = time.monotonic()
        print(f"Starting {name}", flush=True)
        if archive.is_file():
            if not target.exists():
                restore(archive, target, identity)
        elif target.exists():
            raise FileExistsError(f"Incomplete local attempt: {target}. Resume in a fresh runtime.")
        else:
            operation(target)
            publish(target, archive, identity)
            self.export(archive)
        print(f"{name}: {time.monotonic() - started:.1f}s | {archive}", flush=True)
        return target


def manual_recipe(slug: str, profile: dict, metadata_path: Path) -> str:
    command = profile["commands"].get(slug)
    if not isinstance(command, str) or not command.strip():
        raise ValueError(f"No registered manual build for {slug}")
    with metadata_path.open(encoding="utf-8-sig", newline="") as stream:
        rows = [row for row in csv.DictReader(stream) if row["project_slug"] == slug]
    if len(rows) != 1 or rows[0]["status"] != "success" or any(
        rows[0].get(field) != value for field, value in profile["toolchain"].items()
    ):
        raise ValueError(f"Manual toolchain differs from build metadata for {slug}")
    return command


def run_a(run: Run, sources: list[dict], profile: dict, environment: dict[str, str],
          *, feasibility_only: bool = False) -> None:
    scan, units, manifest = read(SCAN), read(UNITS), read(MANIFEST)
    metadata_path = Path("datasets/raw/cwe-bench-java-120/data/build_info.csv")
    if profile["build_mode"] != "manual" or not environment.get("JAVA_HOME"):
        raise ValueError("Manual build requires the registered toolchain environment")
    for source in sources:
        key = f"{source['slug']}/{source['role']}"
        command = manual_recipe(source["slug"], profile, metadata_path)
        unit = next(unit for unit in units if unit["target_id"] == key)
        for repeat in ((1,) if feasibility_only else (1, 2)):
            def execute(target):
                require_revision(source["path"], source["revision"])
                try:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with TemporaryDirectory(dir=target.parent) as temporary:
                        checkout = Path(temporary) / "checkout"
                        copytree(source["path"], checkout)
                        scan_source(checkout, target, scan["codeql"], scan["suite"],
                                    build_command=command, environment=environment, live=True)
                except ScanError as error:
                    write(target / "baseline.json", {"complete": False, "error": str(error)})
                    return
                paths = sorted({item["path"] for item in unit["symbol_ranges"]})
                coverage = covered_files(target / "database", paths)
                findings = normalize(target / "raw/results.sarif", source["revision"],
                                     scan["query_pack"], scan["suite"])
                findings = _selection(manifest, source, findings, units)
                contexts = build_context(source["path"], findings)
                complete = all(coverage.values()) and not any(
                    item.get("missing_evidence") or item.get("truncated") for item in contexts)
                write_findings(target / "normalized/findings.jsonl", findings)
                write_context(target / "context/contexts.jsonl", contexts)
                write(target / "baseline.json", {"findings": findings, "contexts": contexts, "complete": complete})
                write(target / "linux-feasibility.json", {
                    "revision": source["revision"], "coverage": coverage,
                    "build_mode": "manual", "build_command": command,
                    "source_context_complete": complete,
                })
            run.stage(f"{key}/A-{repeat}", execute)


def compare_a(run: Run, sources: list[dict]) -> dict:
    status = {}
    for source in sources:
        key = f"{source['slug']}/{source['role']}"
        paths = [run.root / key / f"A-{number}/baseline.json" for number in (1, 2)]
        if not all(path.is_file() for path in paths):
            status[key] = {"status": "missing"}
            continue
        repeats = [read(path) for path in paths]
        status[key] = (baseline_status(repeats) if all(row["complete"] for row in repeats)
                       else {"status": "incomplete_a",
                             "reasons": [row.get("error", "Coverage or source context incomplete")
                                         for row in repeats if not row["complete"]]})
    return status


def run_bc(run: Run, sources: list[dict], status: dict) -> None:
    mapping = {int(key): path for key, path in _contracts(MAPPING).items()}
    for source in sources:
        key = f"{source['slug']}/{source['role']}"
        if status[key]["status"] != "passed":
            continue
        root = run.root / key
        findings = root / "A-1/normalized/findings.jsonl"
        contexts = root / "A-1/context/contexts.jsonl"
        paired = root / "paired-manifest.json"
        if not paired.exists():
            create_paired_manifest(findings, contexts, PROMPT, INFERENCE, paired,
                                   source["revision"], ["colab_d015", "run_bc"])
        for variant in ("B", "C"):
            for repeat in (1, 2, 3):
                def execute(target):
                    run_paired(findings, contexts, PROMPT, INFERENCE, target, variant,
                               paired_manifest_path=paired, cohort_source_key=key,
                               retrieval_contract_paths=mapping if variant == "C" else None,
                               show_progress=True)
                run.stage(f"{key}/{variant}-{repeat}", execute)


def report(run: Run, status: dict, provenance: dict) -> Path:
    def finalize(target):
        target.mkdir(parents=True)
        write(target / "manifest.json", {"run": run.identity, "preflight": provenance, "baseline": status})
        if not all(row["status"] == "passed" for row in status.values()):
            print("Some revisions are incomplete. No four-pair metric calculated.", flush=True)
            return
        findings = []
        verdicts = {"B": {}, "C": {}}
        for key in status:
            root = run.root / key
            for row in read(root / "A-1/baseline.json")["findings"]:
                findings.append({**row, "id": f"{key}/{row['id']}", "target_id": key})
            for variant in verdicts:
                destination = target / key / variant
                aggregate_triage_runs([root / f"{variant}-{i}" for i in (1, 2, 3)], destination)
                for line in (destination / "verdicts.jsonl").read_text(encoding="utf-8").splitlines():
                    row = json.loads(line)
                    verdicts[variant][f"{key}/{row['candidate_id']}"] = row
        units = [{**unit, "pair_id": unit["target_id"].rsplit("/", 1)[0]} for unit in read(UNITS)]
        results = evaluate_variants("cwe-bench", units, findings, verdicts["B"], verdicts["C"])
        precision = {name: row["overall"]["precision"] for name, row in results.items()}
        differences = {f"C-{name}": 100 * (precision["C"] - precision[name])
                       if precision["C"] is not None and precision[name] is not None else None
                       for name in ("A", "B")}
        write(target / "metrics.json", {
            "precision_difference_pp": differences, "variants": results,
            "repository_groups": len({key.rsplit("/", 1)[0] for key in status}),
            "interpretation": "Descriptive technical run. Four pairs do not support a population claim.",
        })
        write_score_artifacts(target, "cwe-bench", results, verdicts)
        lost = {
            variant: [base["target_id"] for base, observed in zip(results["A"]["matches"], results[variant]["matches"])
                      if base["outcome"] == "TP" and observed["outcome"] != "TP"]
            for variant in ("B", "C")
        }
        write(target / "baseline-tp-review.json", lost)
        ids_to_cwe = {unit["target_id"]: unit["cwe"] for unit in units}
        cases = []
        for row in findings:
            identifier = row["id"]
            b, c = (verdicts[name][identifier] for name in ("B", "C"))
            if b["effective_verdict"] != c["effective_verdict"] or any(
                item["effective_verdict"] == "UNCERTAIN" for item in (b, c)
            ):
                cases.append({"candidate_id": identifier, "cwe": ids_to_cwe[row["target_id"]], "B": b, "C": c})
        write(target / "triage-review.json", cases)
    return run.stage("report", finalize)

def pilot(run: Run, sources: list[dict], manual_environment: dict | None,
          manual_error: str | None = None) -> Path:
    scan = read(SCAN)
    profile = read(TECHNICAL / "colab-registration.json")["pilot"]
    units = read(UNITS)
    for source in sources:
        if source["slug"] != profile["project"]:
            continue
        target_id = f"{source['slug']}/{source['role']}"
        unit = next(unit for unit in units if unit["target_id"] == target_id)
        paths = sorted({item["path"] for item in unit["symbol_ranges"]})
        for mode in ("none", "manual"):
            def execute(target):
                target.mkdir(parents=True)
                require_revision(source["path"], source["revision"])
                evidence = {"mode": mode, "revision": source["revision"], "target_id": target_id}
                if mode == "manual" and manual_environment is None:
                    write(target / "result.json", {**evidence, "status": "toolchain_unavailable",
                                                   "reason": manual_error})
                    return
                options = ({"build_command": profile["build_command"], "environment": manual_environment}
                           if mode == "manual" else {})
                # Separate source trees keep generated build output out of the main cohort.
                checkout = target.parent / f"{target.name}-checkout"
                copytree(source["path"], checkout)
                try:
                    scan_source(checkout, target / "scan", scan["codeql"], scan["suite"], **options)
                except ScanError as error:
                    evidence.update(status="failed", reason=str(error))
                else:
                    sarif = read(target / "scan/raw/results.sarif")
                    counts = Counter(str(row.get("ruleId", "")) for result_run in sarif["runs"]
                                     for row in result_run["results"])
                    evidence.update(status="complete", counts_by_rule=dict(counts),
                                    coverage=covered_files(target / "scan/database", paths))
                commands = read(target / "scan/raw/commands.json")
                evidence["database_seconds"] = commands[1]["duration_seconds"] if len(commands) > 1 else None
                evidence["analysis_seconds"] = commands[2]["duration_seconds"] if len(commands) > 2 else None
                write(target / "result.json", evidence)
            run.stage(f"{source['role']}/{mode}", execute)

    def summarize(target):
        target.mkdir(parents=True)
        rows = [read(run.root / role / mode / "result.json")
                for role in ("buggy", "fixed") for mode in ("none", "manual")]
        write(target / "comparison.json", rows)
    return run.stage("comparison", summarize)
