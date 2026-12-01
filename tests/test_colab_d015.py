from pathlib import Path

import pytest

from colab_d015 import require_digest, require_revision


def test_model_digest_mismatch_is_rejected() -> None:
    with pytest.raises(ValueError, match="digest"):
        require_digest("bge-m3", "pinned", {"model_digest": "different"})


def test_source_commit_mismatch_is_rejected(monkeypatch) -> None:
    monkeypatch.setattr("colab_d015.capture", lambda *_args, **_kwargs: "wrong")
    with pytest.raises(ValueError, match="revision"):
        require_revision(Path("project"), "registered")


def test_missing_v4_evidence_stops_preflight(monkeypatch) -> None:
    from colab_d015 import require_contracts

    monkeypatch.setattr("colab_d015._contract_issues", lambda *_: ["missing v4 audit"])
    with pytest.raises(ValueError, match="missing v4 audit"):
        require_contracts({}, [], Path("feasibility.json"))


def test_a_mismatch_does_not_authorize_triage() -> None:
    from colab_d015 import baseline_status

    result = baseline_status([{"findings": []}, {"findings": [{"id": "new"}]}])
    assert result["status"] == "unstable"


def test_resume_skips_completed_stage_and_checks_bundle_identity(tmp_path: Path) -> None:
    from colab_checkpoint import CheckpointError
    from colab_d015 import Run

    storage = tmp_path / "drive"
    original = Run("d015-test", tmp_path / "first", storage, "bundle-a", lambda _: None)

    def complete(target):
        target.mkdir(parents=True)
        (target / "baseline.json").write_text('{"complete": true}', encoding="utf-8")

    original.stage("some-project/buggy/A-1", complete)
    fresh = Run("d015-test", tmp_path / "fresh", storage, "bundle-a", lambda _: None)
    restored = fresh.stage("some-project/buggy/A-1", lambda _: pytest.fail("completed stage reran"))
    assert (restored / "baseline.json").read_text(encoding="utf-8") == '{"complete": true}'
    wrong = Run("d015-test", tmp_path / "wrong", storage, "bundle-b", lambda _: None)
    with pytest.raises(CheckpointError, match="identity"):
        wrong.stage("some-project/buggy/A-1", complete)


@pytest.mark.parametrize("output, accepted", [("2.27.0", True), ("2.28.0", False), ("[info] 2.27.0", False)])
def test_codeql_version_uses_terse_output(monkeypatch, output, accepted):
    from colab_d015 import require_codeql_version

    def capture(command):
        assert command == ["codeql", "version", "--format=terse"]
        return output

    monkeypatch.setattr("colab_d015.capture", capture)
    if accepted:
        assert require_codeql_version("codeql", "2.27.0") == "2.27.0"
    else:
        with pytest.raises(ValueError, match="CodeQL version mismatch"):
            require_codeql_version("codeql", "2.27.0")


@pytest.mark.parametrize("response", ["2.27.0", '["query.ql"]'])
def test_codeql_output_separates_jvm_container_warning(monkeypatch, capsys, response):
    from colab_d015 import capture_codeql

    warning = "[0.031s][warning][os,container] Cgroup memory controller path moved"
    monkeypatch.setattr("colab_d015.capture", lambda _: f"{warning}\n{response}")
    assert capture_codeql(["codeql"]) == response
    assert warning in capsys.readouterr().err


def test_manual_d015_toolchain_rejects_unregistered_recipe(tmp_path):
    from colab_d015 import manual_recipe

    metadata = tmp_path / "build_info.csv"
    metadata.write_text("project_slug,status,jdk_version,mvn_version,gradle_version,use_gradlew\n"
                        "example,success,8u202,3.5.0,n/a,n/a\n", encoding="utf-8")
    profile = {"toolchain": {"jdk_version": "8u202", "mvn_version": "3.5.0"},
               "commands": {"example": "mvn -B clean compile"}}
    assert manual_recipe("example", profile, metadata) == "mvn -B clean compile"
    with pytest.raises(ValueError, match="No registered manual build"):
        manual_recipe("other", profile, metadata)
    with pytest.raises(ValueError, match="toolchain"):
        manual_recipe("example", {**profile, "toolchain": {"jdk_version": "17"}}, metadata)


def test_live_scan_preserves_both_streams(capsys):
    import sys
    from scan import _run_live

    result = _run_live([sys.executable, "-c",
                        "import sys; print('build-out'); print('build-error', file=sys.stderr)"], None)
    assert result.returncode == 0
    assert result.stdout.strip() == "build-out"
    assert result.stderr.strip() == "build-error"
    console = capsys.readouterr().out
    assert "build-out" in console and "build-error" in console
