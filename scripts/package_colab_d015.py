"""Build a portable, hash-indexed archive for the D-015 Colab notebook."""

import argparse
import csv
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile


ROOT = Path(__file__).resolve().parents[1]
TECHNICAL = Path("inventory/experiment-v1/d015-technical")
MAPPING = Path("inventory/variant-contracts/cwe-bench-partial-v4.json")
METADATA = Path("datasets/raw/cwe-bench-java-120/data")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def collect(root: Path) -> dict[str, bytes]:
    files: dict[str, bytes] = {}

    def add(path: Path, expected: str | None = None) -> bytes:
        source = (root / path).resolve()
        name = source.relative_to(root.resolve()).as_posix()
        data = files.setdefault(name, source.read_bytes())
        if expected is not None and digest(data) != expected:
            raise ValueError(f"Frozen hash mismatch: {name}")
        return data

    def read(path: Path):
        return json.loads(add(path))

    def references(value, parent: Path = Path()) -> None:
        if isinstance(value, list):
            for item in value:
                references(item, parent)
        elif isinstance(value, dict):
            if {"path", "sha256"} <= value.keys():
                add(parent / value["path"], value["sha256"])
            else:
                for item in value.values():
                    references(item, parent)

    approval = read(TECHNICAL / "gate-accepted.json")
    references(approval, TECHNICAL)
    scope = read(TECHNICAL / approval["records"]["OD-002"]["path"])
    registration = read(TECHNICAL / approval["records"]["OD-006"]["path"])
    references(scope, TECHNICAL)
    references(registration, TECHNICAL)
    mapping = read(MAPPING)
    if set(mapping) != {"22", "78", "79", "94"}:
        raise ValueError("Expected exactly four D-015 contracts")
    for name in mapping.values():
        contract = read(Path(name))
        references(contract)
        admitted = contract["admitted_retrieval"]
        for field in ("chunks", "documents", "corpus_manifest", "runtime_evidence"):
            add(Path(admitted[f"{field}_path"]), admitted.get(f"{field}_sha256"))
        evaluation = contract["evaluation"]
        protocol = read(Path(evaluation["protocol"]["path"]))
        registration = read(Path(evaluation["preregistration"]["path"]))
        for name, field in (("queries.jsonl", "queries_path"),
                            ("relevance-judgments.jsonl", "relevance_judgments_path")):
            cwe = str(contract["metadata_filter"]["cwe_id"])
            add(Path(protocol["inputs"][field]), registration["inputs"][f"{cwe}/{name}"])
        for run in evaluation["runs"]:
            directory = Path(run["manifest"]["path"]).parent
            for filename in ("protocol-snapshot.json", "queries-snapshot.jsonl",
                             "relevance-judgments-snapshot.jsonl", "chunk-audit-snapshot.json"):
                add(directory / filename)
    for name in ("project_info.csv", "fix_info.csv", "build_info.csv"):
        add(METADATA / name)
    projects = {row["project_slug"]: row for row in csv.DictReader(
        files[(METADATA / "project_info.csv").as_posix()].decode("utf-8-sig").splitlines()
    )}
    sources = []
    for key, revision in scope["revisions"].items():
        slug, role = key.rsplit("/", 1)
        project = projects[slug]
        sources.append({"slug": slug, "role": role, "revision": revision, "url": project["github_url"]})
    for source in sorted((root / "src").glob("*.py")):
        add(source.relative_to(root))
    for name in ("colab-registration.json", "colab-manual-registration.json"):
        profile = TECHNICAL / name
        if (root / profile).is_file():
            add(profile)
    files["d015-bundle-index.json"] = (json.dumps({
        "schema_version": 1, "cohort": "d015", "sources": sources,
        "sha256": {name: digest(data) for name, data in sorted(files.items())},
    }, indent=2) + "\n").encode("utf-8")
    return files


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/colab/verisast-d015.zip")
    output = parser.parse_args().output
    files = collect(ROOT)
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as directory:
        staged = Path(directory) / output.name
        with ZipFile(staged, "x", compression=ZIP_DEFLATED) as archive:
            for name, data in sorted(files.items()):
                archive.writestr(name, data)
        staged.replace(output)
    print(f"{output.resolve()} ({len(files)} files)")
    print(f"SHA-256: {digest(output.read_bytes())}")


if __name__ == "__main__":
    main()
