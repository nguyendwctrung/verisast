import pytest
import subprocess

from manual_build import codeql_tree_digest, manual_command, verify_codeql_bundle, verify_toolchain


def test_manual_commands_are_pinned_to_revision():
    profile = {
        "build_mode": "manual",
        "manual_builds": {
            "project/buggy": {"revision": "a" * 40, "command": "mvn clean compile"},
            "project/fixed": {"revision": "b" * 40, "command": "mvn clean test-compile"},
        },
    }
    assert manual_command(profile, "project/fixed", "b" * 40) == "mvn clean test-compile"
    with pytest.raises(ValueError, match="revision"):
        manual_command(profile, "project/fixed", "a" * 40)
    with pytest.raises(ValueError, match="registered"):
        manual_command(profile, "other/fixed", "b" * 40)


@pytest.mark.parametrize("profile", [{}, {"build_mode": "none"}, {"build_mode": "manual"}])
def test_manual_workflow_rejects_incomplete_configuration(profile):
    with pytest.raises(ValueError):
        manual_command(profile, "project/buggy", "a" * 40)


def test_toolchain_checks_versions_without_running_a_scan(monkeypatch):
    profile = {"codeql": "codeql", "codeql_version": "2.27.0",
               "toolchain": {"java_version": "1.8.0_202", "maven_version": "3.5.0"}}
    observations = {
        ("codeql", "version"): "CodeQL command-line toolchain release 2.27.0.",
        ("java", "-version"): 'openjdk version "1.8.0_202"',
        ("mvn", "--version"): "Apache Maven 3.5.0\nJava version: 1.8.0_202, vendor: Example",
    }
    monkeypatch.setattr("manual_build.subprocess.run", lambda command, **kwargs:
                        subprocess.CompletedProcess(command, 0, observations[tuple(command)], ""))
    assert verify_toolchain(profile)["maven"]["version"] == "3.5.0"
    profile["toolchain"]["maven_version"] = "3.5.1"
    with pytest.raises(ValueError, match="maven version mismatch"):
        verify_toolchain(profile)


def test_bundle_pin_binds_installed_pack_and_suite(tmp_path, monkeypatch):
    root = tmp_path / "codeql"
    pack = root / "qlpacks/codeql/java-queries/1.11.10"
    pack.mkdir(parents=True)
    executable = root / "codeql"
    executable.write_text("fixture", encoding="utf-8")
    (pack / "qlpack.yml").write_text("name: codeql/java-queries\nversion: 1.11.10\n", encoding="utf-8")
    (pack / "test.qls").write_text("- query: fixture.ql\n", encoding="utf-8")
    monkeypatch.setattr("manual_build.shutil.which", lambda _: str(executable))
    profile = {"codeql": "codeql", "codeql_tree_sha256": codeql_tree_digest(root),
               "query_pack": "codeql/java-queries", "query_pack_version": "1.11.10",
               "suite": "codeql/java-queries:test.qls"}
    assert verify_codeql_bundle(profile)["suite_path"] == str(pack / "test.qls")
    (pack / "test.qls").write_text("changed", encoding="utf-8")
    with pytest.raises(ValueError, match="bundle hash"):
        verify_codeql_bundle(profile)
