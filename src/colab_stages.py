"""Store immutable, resumable evidence for individual Colab stages."""

import hashlib
import json
import re
from collections.abc import Callable
from pathlib import Path
from tempfile import TemporaryDirectory

from colab_checkpoint import publish, restore


class StageStore:
    def __init__(self, root: Path, storage: Path, identity: dict[str, str]):
        self.root = root
        self.storage = storage
        self.identity = dict(identity)
        self.loaded: dict[tuple[str, str], dict] = {}

    def _locations(self, stage: str, source_id: str) -> tuple[Path, Path, dict[str, str]]:
        parts = [stage, *source_id.split("/")]
        if any(not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", part) for part in parts):
            raise ValueError("invalid stage or source identifier")
        identity = {**self.identity, "stage": stage, "source_id": source_id}
        archive_id = hashlib.sha256(source_id.encode("utf-8")).hexdigest()
        return self.root.joinpath(*parts), self.storage / stage / f"{archive_id}.zip", identity

    def read(self, stage: str, source_id: str) -> dict | None:
        key = (stage, source_id)
        if key in self.loaded:
            return self.loaded[key]
        target, archive, identity = self._locations(stage, source_id)
        if not archive.is_file():
            return None
        restore(archive, target, identity)
        state = json.loads((target / "stage-state.json").read_text(encoding="utf-8"))
        self.loaded[key] = state
        return state

    def references(self) -> list[dict[str, str]]:
        records = []
        for stage, source_id in sorted(self.loaded):
            _, archive, identity = self._locations(stage, source_id)
            records.append({**identity, "archive": archive.relative_to(self.storage).as_posix()})
        return records

    def run(self, stage: str, source_id: str, operation: Callable[[Path], dict]) -> dict:
        existing = self.read(stage, source_id)
        if existing is not None:
            return existing
        target, archive, identity = self._locations(stage, source_id)
        if target.exists():
            raise FileExistsError(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=target.parent) as temp:
            pending = Path(temp) / "evidence"
            pending.mkdir()
            try:
                state = operation(pending)
            except Exception as error:
                state = {"status": "failed", "reason": f"{type(error).__name__}: {error}"}
            with (pending / "stage-state.json").open("x", encoding="utf-8") as stream:
                json.dump(state, stream, indent=2)
                stream.write("\n")
            publish(pending, archive, identity)
            pending.rename(target)
        self.loaded[stage, source_id] = state
        return state
