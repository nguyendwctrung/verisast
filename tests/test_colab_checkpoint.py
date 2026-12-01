from pathlib import Path
from zipfile import ZipFile

import pytest

from colab_checkpoint import CheckpointError, publish, restore


def test_checkpoint_resume_checks_identity_and_never_replaces(tmp_path: Path) -> None:
    stage = tmp_path / "work"
    stage.mkdir()
    (stage / "output.json").write_text("{}", encoding="utf-8")
    archive = tmp_path / "checkpoint.zip"
    identity = {"run_id": "d015-example", "stage": "A-1", "bundle_sha256": "fixture"}
    publish(stage, archive, identity)
    with pytest.raises(FileExistsError):
        publish(stage, archive, identity)
    destination = tmp_path / "restored"
    with pytest.raises(CheckpointError, match="identity"):
        restore(archive, destination, {**identity, "run_id": "different"})
    assert not destination.exists()
    restore(archive, destination, identity)
    assert (destination / "output.json").read_bytes() == b"{}"
    with pytest.raises(FileExistsError):
        restore(archive, destination, identity)


def test_checkpoint_rejects_unindexed_content(tmp_path: Path) -> None:
    stage = tmp_path / "work"
    stage.mkdir()
    archive = tmp_path / "checkpoint.zip"
    publish(stage, archive, {"run_id": "one"})
    with ZipFile(archive, "a") as file:
        file.writestr("../escaped", "bad")
    with pytest.raises(CheckpointError, match="members"):
        restore(archive, tmp_path / "restored", {"run_id": "one"})
    assert not (tmp_path / "escaped").exists()
