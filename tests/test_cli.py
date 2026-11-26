"""Offline CLI integration tests with mocked probe/HTTP boundaries."""

from pathlib import Path
import subprocess
import sys
from unittest.mock import Mock

import pytest
import yaml

from nodepilot.cli import main
from nodepilot.models import NodeResult


def test_file_cli_writes_both_outputs(monkeypatch, fixture_dir, tmp_path, capsys):
    def probe(nodes, **kwargs):
        return [NodeResult(node, index != 0, float(100 - index)) for index, node in enumerate(nodes)]

    monkeypatch.setattr("nodepilot.cli.probe_nodes", probe)
    output, report = tmp_path / "out" / "clash.yaml", tmp_path / "out" / "report.md"
    assert main(["--input", str(fixture_dir / "subscription.txt"), "--output", str(output), "--report", str(report)]) == 0
    config = yaml.safe_load(output.read_text())
    assert [proxy["name"] for proxy in config["proxies"]] == [
        "Sample Hysteria2", "Sample Shadowsocks", "Sample Trojan", "Sample VMess",
    ]
    assert "Working: **4**" in report.read_text() and "Dead: **1**" in report.read_text()
    assert "Total: 5 | Working: 4 | Dead: 1" in capsys.readouterr().out


def test_url_cli_default_output_paths(monkeypatch, fixture_dir, tmp_path):
    monkeypatch.chdir(tmp_path)
    response = Mock(content=(fixture_dir / "subscription.txt").read_bytes())
    monkeypatch.setattr("requests.get", Mock(return_value=response))
    monkeypatch.setattr("nodepilot.cli.probe_nodes", lambda nodes, **kwargs: [NodeResult(node, False) for node in nodes])
    assert main(["--url", "https://example.com/sub"]) == 0
    assert yaml.safe_load(Path("clash.yaml").read_text())["proxies"] == []
    assert "Dead: **5**" in Path("report.md").read_text()


def test_missing_input_returns_error(tmp_path, capsys):
    assert main(["--input", str(tmp_path / "missing.txt")]) == 2
    assert "nodepilot:" in capsys.readouterr().err


def test_invalid_subscription_does_not_overwrite_output(tmp_path):
    source, output = tmp_path / "subs.txt", tmp_path / "existing.yaml"
    source.write_text("invalid-subscription")
    output.write_text("unchanged")
    assert main(["--input", str(source), "--output", str(output)]) == 2
    assert output.read_text() == "unchanged"


@pytest.mark.parametrize("extra", [
    ["--timeout", "0"], ["--timeout", "6"], ["--timeout", "nan"], ["--timeout", "inf"],
    ["--workers", "0"], ["--workers", "65"], ["--workers", "bad"],
    ["--output", "same", "--report", "same"],
])
def test_invalid_options(fixture_dir, extra):
    with pytest.raises(SystemExit) as error:
        main(["--input", str(fixture_dir / "subscription.txt"), *extra])
    assert error.value.code == 2


@pytest.mark.parametrize("flag", ["--output", "--report"])
def test_output_cannot_replace_input(fixture_dir, flag):
    path = str(fixture_dir / "subscription.txt")
    with pytest.raises(SystemExit) as error:
        main(["--input", path, flag, path])
    assert error.value.code == 2


def test_source_options_mutually_exclusive(fixture_dir):
    with pytest.raises(SystemExit) as error:
        main(["--input", str(fixture_dir / "subscription.txt"), "--url", "https://example.com/sub"])
    assert error.value.code == 2


def test_module_entry_point():
    result = subprocess.run([sys.executable, "-m", "nodepilot", "--help"], capture_output=True, text=True, check=False)
    assert result.returncode == 0 and "--input" in result.stdout and "--url" in result.stdout
