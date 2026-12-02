from pathlib import Path
from zipfile import ZipFile

import pytest

from colab_checkpoint import file_hash, unpack
from colab_package import package, registration_paths, verify_bundle_tree


def test_package_keeps_paths_and_rejects_overwrite(tmp_path):
    code = tmp_path / "code"
    (code / "src").mkdir(parents=True)
    (code / "src" / "colab_workflow.py").write_text("# fixture", encoding="utf-8")
    (code / "requirements.txt").write_text("tqdm", encoding="utf-8")
    inputs = tmp_path / "inputs"
    (inputs / "registration").mkdir(parents=True)
    (inputs / "datasets" / "raw").mkdir(parents=True)
    (inputs / "datasets" / "raw" / "fixture").touch()
    for name in ("manifest.json", "gate.json", "feasibility.json", "retrieval-contracts.json",
                 "scan.json", "inference.json", "prompt.txt"):
        (inputs / "registration" / name).write_text(name, encoding="utf-8")
    (inputs / "registration" / "gate.json").rename(inputs / "original-gate.json")
    (inputs / "colab-inputs.json").write_text('{"gate_evidence":"original-gate.json"}', encoding="utf-8")
    output = tmp_path / "owasp-manual.zip"
    package(code, inputs, output, "owasp")
    digest = file_hash(output)
    assert unpack(output, tmp_path / "unpacked", "bundle-index.json")["dataset"] == "owasp"
    verify_bundle_tree(tmp_path / "unpacked", "owasp")
    assert registration_paths(tmp_path / "unpacked", "owasp")["gate_evidence"].name == "original-gate.json"
    with pytest.raises(ValueError, match="dataset"):
        verify_bundle_tree(tmp_path / "unpacked", "cwe-bench")
    (tmp_path / "unpacked/registration/scan.json").write_text("changed", encoding="utf-8")
    with pytest.raises(ValueError, match="hash"):
        verify_bundle_tree(tmp_path / "unpacked", "owasp")
    with ZipFile(output) as archive:
        assert archive.read("registration/manifest.json") == b"manifest.json"
        assert archive.read("src/colab_workflow.py") == b"# fixture"
    with pytest.raises(FileExistsError):
        package(code, inputs, output, "owasp")
    assert file_hash(output) == digest
