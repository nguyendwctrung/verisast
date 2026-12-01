"""Immutable, hash-checked transport for completed Colab stages."""

import hashlib
import json
from pathlib import Path, PurePosixPath
from shutil import copyfileobj
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile


class CheckpointError(ValueError):
    pass


def file_hash(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unpack(archive: Path, destination: Path, index_name: str,
           identity: dict[str, str] | None = None) -> dict:
    if destination.exists():
        raise FileExistsError(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=destination.parent) as temp, ZipFile(archive) as source:
        staged = Path(temp) / "contents"
        staged.mkdir()
        index = json.loads(source.read(index_name))
        hashes = index["sha256"]
        names = source.namelist()
        if len(names) != len(set(names)) or set(names) != {*hashes, index_name}:
            raise CheckpointError("Archive members differ from the hash index")
        if identity is not None and index.get("identity") != identity:
            raise CheckpointError("Checkpoint identity differs from this run")
        for name, expected in hashes.items():
            relative = PurePosixPath(name)
            if (relative.is_absolute() or ".." in relative.parts or not relative.parts
                    or "\\" in name or ":" in name or relative.as_posix() != name):
                raise CheckpointError(f"Unsafe archive path: {name}")
            target = staged.joinpath(*relative.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with source.open(name) as original, target.open("xb") as output:
                copyfileobj(original, output)
            if file_hash(target) != expected:
                raise CheckpointError(f"Archive hash mismatch: {name}")
        if identity is None:
            (staged / index_name).write_bytes(source.read(index_name))
        staged.rename(destination)
    return index


def publish(stage: Path, archive: Path, identity: dict[str, str]) -> None:
    archive.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory() as temporary:
        staged = Path(temporary) / "checkpoint.zip"
        hashes = {}
        with ZipFile(staged, "x", ZIP_DEFLATED) as output:
            for file in sorted(stage.rglob("*")):
                if file.is_file():
                    name = file.relative_to(stage).as_posix()
                    hashes[name] = file_hash(file)
                    output.write(file, name)
            output.writestr("checkpoint-index.json", json.dumps({"identity": identity, "sha256": hashes}))
        with archive.open("xb") as output, staged.open("rb") as source:
            copyfileobj(source, output)


def restore(archive: Path, destination: Path, identity: dict[str, str]) -> None:
    unpack(archive, destination, "checkpoint-index.json", identity)
