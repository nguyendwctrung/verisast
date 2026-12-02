"""Package a prepared registration and dataset tree for manual Colab runs."""

import argparse
import hashlib
import json
from pathlib import Path
from shutil import copyfileobj
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile

from colab_checkpoint import file_hash


def registration_paths(root: Path, dataset: str) -> dict[str, Path | None]:
    defaults = {
        "source_root": "datasets/raw",
        "manifest": "registration/manifest.json",
        "gate_evidence": "registration/gate.json",
        "feasibility_manifest": "registration/feasibility.json",
        "retrieval_contracts": "registration/retrieval-contracts.json",
        "reviewed_units": "registration/reviewed-units.json" if dataset == "cwe-bench" else None,
        "scan_config": "registration/scan.json",
        "inference_config": "registration/inference.json",
        "prompt": "registration/prompt.txt",
    }
    layout = root / "colab-inputs.json"
    if layout.is_file():
        overrides = json.loads(layout.read_text(encoding="utf-8"))
        if not isinstance(overrides, dict) or overrides.keys() - defaults.keys():
            raise ValueError("invalid Colab input layout")
        defaults.update(overrides)
    paths = {}
    for key, value in defaults.items():
        if value is None and key == "reviewed_units" and dataset == "owasp":
            paths[key] = None
            continue
        if not isinstance(value, str) or not value or Path(value).is_absolute() or "\\" in value or ":" in value:
            raise ValueError(f"invalid relative input path: {key}")
        path = root / value
        if not path.resolve().is_relative_to(root.resolve()):
            raise ValueError(f"input escapes its bundle: {key}")
        paths[key] = path
    return paths


def verify_bundle_tree(root: Path, dataset: str) -> None:
    index = json.loads((root / "bundle-index.json").read_text(encoding="utf-8"))
    if index.get("schema_version") != 1 or index.get("dataset") != dataset:
        raise ValueError("bundle schema or dataset differs from notebook")
    for name, expected in index["sha256"].items():
        target = root / name
        if not target.resolve().is_relative_to(root.resolve()):
            raise ValueError(f"bundle member escapes input tree: {name}")
        if not target.is_file() or file_hash(target) != expected:
            raise ValueError(f"bundle member hash mismatch: {name}")


def package(code: Path, inputs: Path, output: Path, dataset: str) -> None:
    if dataset not in {"owasp", "cwe-bench"}:
        raise ValueError("unsupported dataset")
    if output.exists():
        raise FileExistsError(output)
    if output.resolve().is_relative_to(inputs.resolve()):
        raise ValueError("output must be outside the input tree")
    paths = registration_paths(inputs, dataset)
    for key, path in paths.items():
        if path is not None and not (path.is_dir() if key == "source_root" else path.is_file()):
            raise FileNotFoundError(path)
    files = {"requirements.txt": code / "requirements.txt"}
    decision_snapshot = ".agent/planning/OPEN_DECISIONS.md"
    if (code / decision_snapshot).is_file():
        files[decision_snapshot] = code / decision_snapshot
    files.update({f"src/{path.name}": path for path in (code / "src").glob("*.py")})
    if "src/colab_workflow.py" not in files:
        raise FileNotFoundError(code / "src" / "colab_workflow.py")
    for path in sorted(inputs.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"bundle inputs must use regular paths: {path}")
        if path.is_file():
            name = path.relative_to(inputs).as_posix()
            if name in files or name == "bundle-index.json":
                raise ValueError(f"conflicting bundle member: {name}")
            files[name] = path
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as temporary:
        staged = Path(temporary) / "bundle.zip"
        with ZipFile(staged, "x", ZIP_DEFLATED) as archive:
            hashes = {}
            for name, path in sorted(files.items()):
                digest = hashlib.sha256()
                with archive.open(name, "w", force_zip64=True) as target, path.open("rb") as source:
                    while chunk := source.read(1024 * 1024):
                        digest.update(chunk)
                        target.write(chunk)
                hashes[name] = digest.hexdigest()
            archive.writestr("bundle-index.json", json.dumps({
                "schema_version": 1, "dataset": dataset, "sha256": hashes,
            }, indent=2))
        with output.open("xb") as target, staged.open("rb") as source:
            copyfileobj(source, target)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", required=True, choices=("owasp", "cwe-bench"))
    parser.add_argument("--inputs", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    package(Path(__file__).resolve().parents[1], args.inputs, args.output, args.dataset)
    print(f"{args.output.resolve()} SHA-256 {file_hash(args.output)}")
