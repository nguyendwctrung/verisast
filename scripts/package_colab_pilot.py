"""Package the reviewed CWE-22 development inputs for the Colab notebook."""

import argparse
import hashlib
import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile


ROOT = Path(__file__).resolve().parents[1]
COHORT = "owasp-cwe22-paired-dev-20261116-032907"
MANIFEST = f"inventory/paired-development/{COHORT}-citation-v1-colab-12k.json"
CONTRACT = "inventory/variant-contracts/variant-c-retrieval-bundle-v3.json"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--working-tree-source", action="store_true",
                        help="Package tracked Python source from disk and record hashes.")
    args = parser.parse_args()
    output = args.output or ROOT / "artifacts" / "colab" / "verisast-pilot.zip"
    manifest = json.loads((ROOT / MANIFEST).read_bytes())
    paths = {
        "findings": f"artifacts/codeql/{COHORT}/normalized/findings.jsonl",
        "contexts": f"artifacts/codeql/{COHORT}/context/contexts.jsonl",
        "prompt": "prompts/triage-citation-v1.txt",
        "schema": "schemas/verdict.json",
        "config": "configs/llm-colab-12k.json",
        "neutral_contract": "inventory/variant-contracts/neutral-triage-interface.json",
    }
    admitted = json.loads((ROOT / CONTRACT).read_bytes())["admitted_retrieval"]
    expected = {path: manifest["inputs"][name]["sha256"] for name, path in paths.items()}
    for name in ("chunks", "documents"):
        expected[admitted[f"{name}_path"]] = admitted[f"{name}_sha256"]
    bundle = {path: (ROOT / path).read_bytes() for path in expected}
    for path, digest in expected.items():
        if hashlib.sha256(bundle[path]).hexdigest() != digest:
            parser.error(f"Frozen input hash mismatch: {path}")
    for path in (MANIFEST, CONTRACT, admitted["corpus_manifest_path"], admitted["runtime_evidence_path"]):
        bundle[path] = (ROOT / path).read_bytes()
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    sources = subprocess.check_output(["git", "ls-tree", "--name-only", revision, "src/"], cwd=ROOT, text=True)
    source_hashes = {}
    for path in sources.splitlines():
        if path.endswith(".py"):
            if args.working_tree_source:
                bundle[path] = (ROOT / path).read_bytes()
            else:
                bundle[path] = subprocess.check_output(["git", "show", f"{revision}:{path}"], cwd=ROOT)
            source_hashes[path] = hashlib.sha256(bundle[path]).hexdigest()
    bundle["code-revision.txt"] = (revision + "\n").encode("ascii")
    bundle["code-provenance.json"] = (json.dumps({
        "base_commit": revision,
        "source": "working_tree" if args.working_tree_source else "git_commit",
        "source_sha256": source_hashes,
    }, indent=2) + "\n").encode("utf-8")
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as temporary:
        staged = Path(temporary) / output.name
        with ZipFile(staged, "x", compression=ZIP_DEFLATED) as archive:
            for path, data in sorted(bundle.items()):
                archive.writestr(path, data)
        staged.replace(output)
    print(output.resolve())


if __name__ == "__main__":
    main()
