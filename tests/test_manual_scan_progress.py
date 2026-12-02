import json
import subprocess

import pytest

import scan


@pytest.mark.parametrize("failure", [False, True])
def test_manual_scan_reports_stages_without_relaying_tool_output(
    tmp_path, monkeypatch, capsys, failure
):
    source = tmp_path / "source"
    source.mkdir()
    output = tmp_path / "scan"
    events = []

    def run(command, **kwargs):
        if "analyze" in command:
            (output / "raw" / "results.sarif").write_text('{"runs": []}')
        return subprocess.CompletedProcess(
            command, int(failure and "create" in command), "tool stdout", "tool stderr"
        )

    monkeypatch.setattr(scan, "_run_with_updates",
                        lambda command, environment, update: run(command))
    kwargs = {"build_command": "mvn clean compile", "progress": events.append}
    if failure:
        with pytest.raises(scan.ScanError, match="database_create"):
            scan.run(source, output, "codeql", "suite", **kwargs)
    else:
        scan.run(source, output, "codeql", "suite", **kwargs)

    manifest = json.loads((output / "manifest.json").read_text())
    commands = json.loads((output / "raw" / "commands.json").read_text())
    assert manifest["build_mode"] == "manual"
    assert manifest["build_command"] == "mvn clean compile"
    assert "--build-mode=manual" in commands[1]["command"]
    assert commands[1]["stdout"] == "tool stdout"
    assert commands[1]["stderr"] == "tool stderr"
    assert events[2]["stage"] == "database_create"
    assert events[2]["status"] == "running"
    assert events[3]["status"] == ("failed" if failure else "complete")
    assert capsys.readouterr().out == ""


def test_long_command_reports_elapsed_before_completion(monkeypatch):
    from unittest.mock import MagicMock

    process = MagicMock()
    process.__enter__.return_value = process
    process.communicate.side_effect = [subprocess.TimeoutExpired(["codeql"], 5), ("out", "err")]
    process.returncode = 0
    monkeypatch.setattr(scan.subprocess, "Popen", lambda *args, **kwargs: process)
    elapsed = []
    result = scan._run_with_updates(["codeql"], None, elapsed.append)
    assert len(elapsed) == 1
    assert elapsed[0] >= 0
    assert (result.stdout, result.stderr) == ("out", "err")
