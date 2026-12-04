"""Tests for ``target-query --plugin-lock``."""

from __future__ import annotations

import hashlib
import json
import sys
import textwrap
from typing import TYPE_CHECKING

import pytest

from dissect.target import plugin as plugin_module
from dissect.target.tools.query import main as target_query
from tests._utils import absolute_path

if TYPE_CHECKING:
    from pathlib import Path

TARGET_ARCHIVE = str(absolute_path("_data/loaders/tar/test-archive.tar.gz"))

CLI_LOCK_PLUGIN = """
from dissect.target.plugin import Plugin, export


class CliLockPlugin(Plugin):
    \"\"\"A CLI plugin approved via --plugin-lock.\"\"\"

    def check_compatible(self) -> None:
        return None

    @export(output="default", cache=False)
    def cli_lock_echo(self) -> str:
        \"\"\"Return the CLI lock marker.\"\"\"
        return "{marker}"
"""

ENV_PLUGIN = """
from dissect.target.plugin import Plugin, export


class EnvOnlyPlugin(Plugin):
    \"\"\"A plugin loaded through DISSECT_PLUGINS.\"\"\"

    def check_compatible(self) -> None:
        return None

    @export(output="default", cache=False)
    def env_only_func(self) -> str:
        \"\"\"Return the environment plugin marker.\"\"\"
        return "ENV_PLUGIN_MARKER"
"""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_lock(tmp_path: Path, filename: str, source: str, marker: str) -> tuple[Path, Path]:
    plugin_path = tmp_path / filename
    plugin_path.write_text(textwrap.dedent(source).format(marker=marker).strip("\n") + "\n", encoding="utf-8")
    lock_path = tmp_path / "plugin-lock.json"
    lock_path.write_text(
        json.dumps({filename: _sha256(plugin_path.read_bytes())}),
        encoding="utf-8",
    )
    return lock_path, plugin_path


def test_query_plugin_lock_list_shows_approved_plugin(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    lock_path, _ = _make_lock(tmp_path, "cli_lock.py", CLI_LOCK_PLUGIN, "LIST_MARKER")

    monkeypatch.setattr(
        "sys.argv",
        ["target-query", "--plugin-lock", str(lock_path), "--list", "cli_lock_echo"],
    )
    with pytest.raises(SystemExit) as exc_info:
        target_query()

    assert exc_info.value.code == 0
    out, _ = capsys.readouterr()
    assert "cli_lock_echo" in out
    assert "Return the CLI lock marker." in out
    assert "output: text" in out
    # The locked module is registered under the scope's private verified module name.
    assert "_dissect_plugin_lock_" in out


def test_query_plugin_lock_list_on_target(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    lock_path, _ = _make_lock(tmp_path, "cli_lock.py", CLI_LOCK_PLUGIN, "LIST_TARGET_MARKER")

    monkeypatch.setattr(
        "sys.argv",
        ["target-query", "--plugin-lock", str(lock_path), "--list", "cli_lock_echo", TARGET_ARCHIVE],
    )
    with pytest.raises(SystemExit) as exc_info:
        target_query()

    assert exc_info.value.code == 0
    out, err = capsys.readouterr()
    assert "cli_lock_echo" in out
    assert "Exception while" not in err


def test_query_plugin_lock_executes_approved_plugin(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    lock_path, _ = _make_lock(tmp_path, "cli_lock.py", CLI_LOCK_PLUGIN, "EXEC_MARKER_123")

    monkeypatch.setattr(
        "sys.argv",
        [
            "target-query",
            "--plugin-lock",
            str(lock_path),
            "-f",
            "cli_lock_echo",
            TARGET_ARCHIVE,
        ],
    )
    target_query()

    out, err = capsys.readouterr()
    assert "EXEC_MARKER_123" in out
    assert "Exception while executing function cli_lock_echo" not in err


def test_query_plugin_lock_rejects_plugin_path(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    lock_path, _ = _make_lock(tmp_path, "cli_lock.py", CLI_LOCK_PLUGIN, "CONFLICT_MARKER")
    plugin_dir = tmp_path / "other-plugins"
    plugin_dir.mkdir()

    monkeypatch.setattr(
        "sys.argv",
        [
            "target-query",
            "--plugin-lock",
            str(lock_path),
            "--plugin-path",
            str(plugin_dir),
            "-f",
            "cli_lock_echo",
            TARGET_ARCHIVE,
        ],
    )
    with pytest.raises(SystemExit) as exc_info:
        target_query()

    assert exc_info.value.code == 2
    _, err = capsys.readouterr()
    assert "--plugin-lock cannot be used together with --plugin-path" in err


def test_query_plugin_lock_failure_exits_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    bad_lock = tmp_path / "bad-lock.json"
    bad_lock.write_text("{not valid json", encoding="utf-8")

    monkeypatch.setattr(
        "sys.argv",
        ["target-query", "--plugin-lock", str(bad_lock), "-f", "cli_lock_echo", TARGET_ARCHIVE],
    )
    with pytest.raises(SystemExit) as exc_info:
        target_query()

    assert exc_info.value.code == 2
    _, err = capsys.readouterr()
    assert "failed to load plugin lock" in err
    assert "Invalid plugin lock file" in err


def test_query_plugin_lock_digest_failure_exits_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    plugin_path = tmp_path / "cli_lock.py"
    plugin_path.write_text(CLI_LOCK_PLUGIN.format(marker="X"), encoding="utf-8")
    bad_lock = tmp_path / "bad-digest.json"
    bad_lock.write_text(json.dumps({"cli_lock.py": "0" * 64}), encoding="utf-8")

    monkeypatch.setattr(
        "sys.argv",
        ["target-query", "--plugin-lock", str(bad_lock), "-f", "cli_lock_echo", TARGET_ARCHIVE],
    )
    with pytest.raises(SystemExit) as exc_info:
        target_query()

    assert exc_info.value.code == 2
    _, err = capsys.readouterr()
    assert "SHA-256 mismatch" in err


def test_query_plugin_lock_ignores_dissect_plugins(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    lock_path, _ = _make_lock(tmp_path, "cli_lock.py", CLI_LOCK_PLUGIN, "ENV_IGNORE_MARKER")

    env_plugin_dir = tmp_path / "env-plugins"
    env_plugin_dir.mkdir()
    (env_plugin_dir / "env_only.py").write_text(ENV_PLUGIN, encoding="utf-8")
    monkeypatch.setenv("DISSECT_PLUGINS", str(env_plugin_dir))

    monkeypatch.setattr(
        "sys.argv",
        ["target-query", "--plugin-lock", str(lock_path), "-f", "env_only_func", TARGET_ARCHIVE],
    )
    with pytest.raises(SystemExit) as exc_info:
        target_query()

    assert exc_info.value.code == 2
    _, err = capsys.readouterr()
    assert "contains invalid plugin(s): env_only_func" in err


def test_query_without_lock_still_loads_dissect_plugins(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    env_plugin_dir = tmp_path / "env-plugins"
    env_plugin_dir.mkdir()
    (env_plugin_dir / "env_only.py").write_text(ENV_PLUGIN, encoding="utf-8")
    monkeypatch.setenv("DISSECT_PLUGINS", str(env_plugin_dir))

    monkeypatch.setattr(
        "sys.argv",
        ["target-query", "-f", "env_only_func", "--dry-run", TARGET_ARCHIVE],
    )
    try:
        target_query()
    finally:
        # Keep the globally reset test registry clean of this ambient plugin.
        registry = plugin_module.PLUGINS
        registry.__functions__.__regular__.pop("env_only_func", None)
        registry.__plugins__.__regular__.pop("env_only.EnvOnlyPlugin", None)
        sys.modules.pop("env_only", None)

    out, _ = capsys.readouterr()
    assert "execute: env_only_func (env_only.env_only_func)" in out
