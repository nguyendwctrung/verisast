"""Resolve registered CodeQL build commands for pinned source revisions."""

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import yaml

from colab_checkpoint import file_hash


def codeql_tree_digest(root: Path) -> str:
    """Hash installed CodeQL files and relative paths, independent of host location."""
    entries = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"CodeQL bundle contains a symbolic link: {path}")
        if path.is_file():
            entries.append((path.relative_to(root).as_posix(), file_hash(path)))
    entries.sort()
    return hashlib.sha256(json.dumps(entries, separators=(",", ":")).encode("utf-8")).hexdigest()


def verify_codeql_bundle(profile: dict) -> dict[str, str]:
    executable = shutil.which(profile.get("codeql", "codeql"))
    if executable is None:
        raise ValueError("registered CodeQL executable is missing")
    executable = Path(executable).resolve()
    root = executable.parent
    expected = profile.get("codeql_tree_sha256")
    if not isinstance(expected, str) or not re.fullmatch("[0-9a-f]{64}", expected):
        raise ValueError("registered CodeQL bundle hash is missing")
    if codeql_tree_digest(root) != expected:
        raise ValueError("installed CodeQL bundle hash differs from registration")
    name = profile.get("query_pack")
    version = profile.get("query_pack_version")
    if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-]+/[A-Za-z0-9_-]+", name)
            or not isinstance(version, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)):
        raise ValueError("registered query pack name and version are required")
    pack = root / "qlpacks" / name / version
    metadata = yaml.safe_load((pack / "qlpack.yml").read_text(encoding="utf-8"))
    if not isinstance(metadata, dict) or (metadata.get("name"), metadata.get("version")) != (name, version):
        raise ValueError("installed query pack identity differs from registration")
    specification = profile.get("suite")
    prefix = f"{name}:"
    if not isinstance(specification, str) or not specification.startswith(prefix):
        raise ValueError("query suite must identify the registered query pack")
    suite = (pack / specification[len(prefix):]).resolve()
    if not suite.is_relative_to(pack.resolve()) or suite.suffix != ".qls" or not suite.is_file():
        raise ValueError("registered query suite is missing from the query pack")
    return {"executable": str(executable), "bundle_sha256": expected,
            "query_pack": name, "query_pack_version": version, "suite_path": str(suite)}


def manual_command(profile: dict, source_id: str, revision: str) -> str:
    if profile.get("build_mode") != "manual":
        raise ValueError("CodeQL manual build configuration is required")
    builds = profile.get("manual_builds")
    registered = builds.get(source_id) if isinstance(builds, dict) else None
    if not isinstance(registered, dict):
        raise ValueError(f"no registered manual build for {source_id}")
    if not re.fullmatch("[0-9a-f]{40}", revision) or registered.get("revision") != revision:
        raise ValueError(f"manual build revision mismatch for {source_id}")
    command = registered.get("command")
    if not isinstance(command, str) or not command.strip():
        raise ValueError(f"missing registered build command for {source_id}")
    return command


def verify_toolchain(profile: dict) -> dict:
    """Verify the executable versions used for the registered Maven build."""
    pins = profile.get("toolchain")
    if not isinstance(pins, dict):
        raise ValueError("registered manual toolchain is required")
    probes = (
        ("codeql", [profile.get("codeql", "codeql"), "version"],
         r"release ([0-9]+\.[0-9]+\.[0-9]+)", profile.get("codeql_version")),
        ("java", ["java", "-version"], r'version "([^"]+)"', pins.get("java_version")),
        ("maven", ["mvn", "--version"], r"Apache Maven (\S+)", pins.get("maven_version")),
    )
    observations = {}
    for name, command, pattern, expected in probes:
        if not isinstance(expected, str) or not expected:
            raise ValueError(f"missing registered {name} version")
        result = subprocess.run(command, text=True, capture_output=True, check=False, timeout=30)
        output = result.stdout + "\n" + result.stderr
        version = re.search(pattern, output)
        observed = version.group(1) if version else None
        if result.returncode or observed != expected:
            raise ValueError(f"{name} version mismatch: expected {expected}, observed {observed}")
        observations[name] = {"version": observed, "output": output.strip()}
    maven_jdk = re.search(r"Java version: ([^,\s]+)", observations["maven"]["output"])
    if not maven_jdk or maven_jdk.group(1) != pins["java_version"]:
        raise ValueError("Maven Java version differs from the registered toolchain")
    return observations
