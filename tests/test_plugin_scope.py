"""Tests for :class:`dissect.target.plugin.PluginScope` and target-bound plugin locks."""

from __future__ import annotations

import hashlib
import json
import textwrap
import threading
from typing import TYPE_CHECKING

import pytest

from dissect.target import plugin as plugin_module
from dissect.target.exceptions import PluginError, PluginNotFoundError
from dissect.target.plugin import PluginScope, find_functions
from dissect.target.target import Target
from tests._utils import absolute_path

if TYPE_CHECKING:
    from pathlib import Path

    from dissect.target.plugin import FunctionDescriptor


LOCK_ECHO_PLUGIN = """
from dissect.target.plugin import Plugin, export


class LockEchoPlugin(Plugin):
    \"\"\"A standalone plugin approved through a plugin lock.\"\"\"

    def check_compatible(self) -> None:
        return None

    @export(output="default", cache=False)
    def lock_echo(self) -> str:
        \"\"\"Return the version of the approved locked plugin.\"\"\"
        return "{marker}"
"""

SAME_NAME_PLUGIN = """
from dissect.target.plugin import Plugin, export


class SameNamePlugin(Plugin):
    \"\"\"A locked plugin with a generic, scope-local export name.\"\"\"

    def check_compatible(self) -> None:
        return None

    @export(output="default", cache=False)
    def same_echo(self) -> str:
        \"\"\"Return the marker of this scope's approved version.\"\"\"
        return "{marker}"
"""


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_lock_directory(
    root: Path,
    entries: dict[str, str],
    *,
    lock_name: str = "plugin-lock.json",
    raw_lock: str | bytes | None = None,
) -> Path:
    """Write plugin files (``filename -> source``) and a lock file with correct digests."""
    root.mkdir(parents=True, exist_ok=True)
    lock_entries: dict[str, str] = {}
    for filename, source in entries.items():
        path = root / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        data = textwrap.dedent(source).strip("\n").encode("utf-8") + b"\n"
        path.write_bytes(data)
        lock_entries[filename] = _digest(data)

    lock_path = root / lock_name
    if raw_lock is not None:
        lock_path.write_bytes(raw_lock if isinstance(raw_lock, bytes) else raw_lock.encode("utf-8"))
    else:
        lock_path.write_text(json.dumps(lock_entries), encoding="utf-8")
    return lock_path


def _lock_for_plugin(plugin_path: Path, *, lock_name: str = "plugin-lock.json") -> Path:
    lock_path = plugin_path.parent / lock_name
    lock_path.write_text(
        json.dumps({plugin_path.name: _digest(plugin_path.read_bytes())}),
        encoding="utf-8",
    )
    return lock_path


def test_from_lock_binds_scope_and_executes_verified_plugin(tmp_path: Path) -> None:
    plugin_dir = tmp_path / "case"
    plugin_dir.mkdir()
    plugin_path = plugin_dir / "lock_echo.py"
    plugin_path.write_text(LOCK_ECHO_PLUGIN.format(marker="v1"), encoding="utf-8")
    lock_path = _lock_for_plugin(plugin_path)

    scope = PluginScope.from_lock(lock_path)

    assert scope.lock_path == lock_path
    assert scope.directory == plugin_dir
    assert scope.files == {"lock_echo.py": _digest(plugin_path.read_bytes())}

    found, invalid = find_functions("lock_echo")
    assert invalid == {"lock_echo"}
    assert found == []

    found, invalid = find_functions("lock_echo", Target(plugin_scope=scope))
    assert invalid == set()
    assert len(found) == 1
    descriptor: FunctionDescriptor = found[0]
    assert descriptor.name == "lock_echo"
    assert descriptor.module in scope._modules
    assert scope.contains_descriptor(descriptor)

    target = Target(plugin_scope=scope)
    plugin, func = target.get_function("lock_echo")
    assert type(plugin).__name__ == "LockEchoPlugin"
    assert func() == "v1"

    # The descriptor returned by scope discovery resolves through the same scope.
    plugin, func = target.get_function(descriptor)
    assert func() == "v1"


def test_empty_lock_still_exposes_builtins(tmp_path: Path) -> None:
    lock_path = tmp_path / "empty.json"
    lock_path.write_text("{}", encoding="utf-8")

    scope = PluginScope.from_lock(lock_path)
    assert scope.files == {}

    target = Target(plugin_scope=scope)
    found, invalid = find_functions("hostname", target)
    assert invalid == set()
    assert any(descriptor.name == "hostname" for descriptor in found)
    assert scope.find_functions("users")[0]


def test_target_open_accepts_plugin_scope(tmp_path: Path) -> None:
    plugin_path = tmp_path / "lock_echo.py"
    plugin_path.write_text(LOCK_ECHO_PLUGIN.format(marker="tar-case"), encoding="utf-8")
    lock_path = _lock_for_plugin(plugin_path)
    scope = PluginScope.from_lock(lock_path)

    target_source = absolute_path("_data/loaders/tar/test-archive.tar.gz")
    target = Target.open(target_source, plugin_scope=scope)

    assert target.plugin_scope is scope
    _, func = target.get_function("lock_echo")
    assert func() == "tar-case"


def test_scope_creation_does_not_change_other_targets(tmp_path: Path) -> None:
    plugin_path = tmp_path / "lock_echo.py"
    plugin_path.write_text(LOCK_ECHO_PLUGIN.format(marker="isolated"), encoding="utf-8")
    lock_path = _lock_for_plugin(plugin_path)
    scope = PluginScope.from_lock(lock_path)

    scoped_target = Target(plugin_scope=scope)
    assert scoped_target.has_function("lock_echo")
    assert scoped_target.get_function("lock_echo")[1]() == "isolated"

    plain_target = Target()
    assert not plain_target.has_function("lock_echo")

    # The global registry never received the locked export.
    assert "lock_echo" not in plugin_module.PLUGINS.__functions__.__regular__


def test_scope_survives_source_and_lock_replacement(tmp_path: Path) -> None:
    plugin_path = tmp_path / "lock_echo.py"
    plugin_path.write_text(LOCK_ECHO_PLUGIN.format(marker="version-1"), encoding="utf-8")
    lock_path = _lock_for_plugin(plugin_path)

    scope_v1 = PluginScope.from_lock(lock_path)
    target_v1 = Target(plugin_scope=scope_v1)
    assert target_v1.get_function("lock_echo")[1]() == "version-1"

    # Replace the source with a new version and approve it with a new lock at the same path.
    plugin_path.write_text(LOCK_ECHO_PLUGIN.format(marker="version-2"), encoding="utf-8")
    lock_path.write_text(
        json.dumps({"lock_echo.py": _digest(plugin_path.read_bytes())}),
        encoding="utf-8",
    )
    scope_v2 = PluginScope.from_lock(lock_path)
    target_v2 = Target(plugin_scope=scope_v2)
    assert target_v2.get_function("lock_echo")[1]() == "version-2"

    # The old scope keeps serving the approved version even though files changed.
    assert target_v1.get_function("lock_echo")[1]() == "version-1"
    assert scope_v1.find_functions("lock_echo")[0][0].cls is not scope_v2.find_functions("lock_echo")[0][0].cls

    # Deleting source and lock files does not affect either existing scope.
    plugin_path.unlink()
    lock_path.unlink()
    assert target_v1.get_function("lock_echo")[1]() == "version-1"
    assert target_v2.get_function("lock_echo")[1]() == "version-2"


def test_two_scopes_same_names_are_isolated_interleaved(tmp_path: Path) -> None:
    dir_a = tmp_path / "case-a"
    dir_b = tmp_path / "case-b"
    lock_a = _write_lock_directory(dir_a, {"same_plugin.py": SAME_NAME_PLUGIN.format(marker="MARKER-A")})
    lock_b = _write_lock_directory(dir_b, {"same_plugin.py": SAME_NAME_PLUGIN.format(marker="MARKER-B")})

    scope_a = PluginScope.from_lock(lock_a)
    scope_b = PluginScope.from_lock(lock_b)
    target_a = Target(plugin_scope=scope_a)
    target_b = Target(plugin_scope=scope_b)

    desc_a = scope_a.find_functions("same_echo")[0][0]
    desc_b = scope_b.find_functions("same_echo")[0][0]

    assert desc_a.module != desc_b.module
    assert desc_a != desc_b

    # Warm the per-target function caches with the same function name.
    assert target_a.get_function("same_echo")[1]() == "MARKER-A"
    assert target_b.get_function("same_echo")[1]() == "MARKER-B"

    # Interleaved lookups/calls always resolve the correct approved version.
    for _ in range(10):
        assert target_a.get_function("same_echo")[1]() == "MARKER-A"
        assert target_b.get_function("same_echo")[1]() == "MARKER-B"
        assert target_a.get_function(desc_a)[1]() == "MARKER-A"
        assert target_b.get_function(desc_b)[1]() == "MARKER-B"

    # A descriptor from another scope is rejected even when the name is cached.
    with pytest.raises(PluginNotFoundError):
        target_a.get_function(desc_b)
    with pytest.raises(PluginNotFoundError):
        target_b.get_function(desc_a)

    # The cached same-name functions still belong to each target's own scope.
    assert target_a.get_function("same_echo")[1]() == "MARKER-A"
    assert target_b.get_function("same_echo")[1]() == "MARKER-B"


def test_two_scopes_same_names_concurrent(tmp_path: Path) -> None:
    dir_a = tmp_path / "concurrent-a"
    dir_b = tmp_path / "concurrent-b"
    lock_a = _write_lock_directory(dir_a, {"same_plugin.py": SAME_NAME_PLUGIN.format(marker="THREAD-A")})
    lock_b = _write_lock_directory(dir_b, {"same_plugin.py": SAME_NAME_PLUGIN.format(marker="THREAD-B")})

    scope_a = PluginScope.from_lock(lock_a)
    scope_b = PluginScope.from_lock(lock_b)

    barrier = threading.Barrier(2)
    errors: list[Exception] = []

    def worker(scope: PluginScope, marker: str) -> None:
        target = Target(plugin_scope=scope)
        barrier.wait()
        try:
            for _ in range(100):
                descriptors, invalid = find_functions("same_echo", target)
                assert not invalid
                assert len(descriptors) == 1
                assert scope.contains_descriptor(descriptors[0])
                _, func = target.get_function("same_echo")
                assert func() == marker
                _, func = target.get_function(descriptors[0])
                assert func() == marker
        except Exception as e:
            errors.append(e)

    thread_a = threading.Thread(target=worker, args=(scope_a, "THREAD-A"))
    thread_b = threading.Thread(target=worker, args=(scope_b, "THREAD-B"))
    thread_a.start()
    thread_b.start()
    thread_a.join(timeout=60)
    thread_b.join(timeout=60)

    assert not thread_a.is_alive()
    assert not thread_b.is_alive()
    assert errors == []


@pytest.mark.parametrize(
    ("lock_content", "match"),
    [
        ("not json at all", "Invalid plugin lock"),
        ("[]", "expected a JSON object"),
        ("null", "expected a JSON object"),
        ('{"a.py": "not-a-digest"}', "Invalid SHA-256 digest"),
        ('{"a.py": "' + "A" * 64 + '"}', "Invalid SHA-256 digest"),
        ('{"a.py": "' + "0" * 63 + '"}', "Invalid SHA-256 digest"),
        ('{"a.py": "' + "g" * 64 + '"}', "Invalid SHA-256 digest"),
        ('{"a.py": 123}', "Invalid SHA-256 digest"),
    ],
)
def test_invalid_lock_format(tmp_path: Path, lock_content: str, match: str) -> None:
    lock_path = tmp_path / "bad-lock.json"
    lock_path.write_text(lock_content, encoding="utf-8")
    with pytest.raises(PluginError, match=match):
        PluginScope.from_lock(lock_path)


def test_duplicate_json_keys_rejected(tmp_path: Path) -> None:
    digest = "a" * 64
    lock_path = tmp_path / "dup.json"
    lock_path.write_text(
        '{"plugin.py": "' + digest + '", "plugin.py": "' + digest + '"}',
        encoding="utf-8",
    )
    with pytest.raises(PluginError, match="Duplicate key"):
        PluginScope.from_lock(lock_path)


@pytest.mark.parametrize(
    "filename",
    ["subdir/plugin.py", "../plugin.py", "..\\plugin.py", "/tmp/plugin.py", "plugin.txt", "plugin"],
)
def test_invalid_lock_entry_names(tmp_path: Path, filename: str) -> None:
    lock_path = tmp_path / "lock.json"
    lock_path.write_text(json.dumps({filename: "0" * 64}), encoding="utf-8")
    with pytest.raises(PluginError, match="Invalid lock entry"):
        PluginScope.from_lock(lock_path)


def test_missing_lock_file_raises_plugin_error(tmp_path: Path) -> None:
    with pytest.raises(PluginError, match="Unable to read plugin lock"):
        PluginScope.from_lock(tmp_path / "does-not-exist.json")


def test_missing_plugin_file_raises_plugin_error(tmp_path: Path) -> None:
    lock_path = tmp_path / "lock.json"
    lock_path.write_text(json.dumps({"missing.py": "0" * 64}), encoding="utf-8")
    with pytest.raises(PluginError, match=r"cannot be stat'd|cannot be opened|cannot be read"):
        PluginScope.from_lock(lock_path)


def test_digest_mismatch_raises_plugin_error(tmp_path: Path) -> None:
    plugin_path = tmp_path / "plugin.py"
    plugin_path.write_text(LOCK_ECHO_PLUGIN.format(marker="actual"), encoding="utf-8")
    lock_path = tmp_path / "lock.json"
    lock_path.write_text(json.dumps({"plugin.py": "0" * 64}), encoding="utf-8")

    with pytest.raises(PluginError, match="SHA-256 mismatch"):
        PluginScope.from_lock(lock_path)


def test_symlink_plugin_file_rejected(tmp_path: Path) -> None:
    real_path = tmp_path / "real_plugin.py"
    real_path.write_text(LOCK_ECHO_PLUGIN.format(marker="link"), encoding="utf-8")
    link_path = tmp_path / "linked_plugin.py"
    link_path.symlink_to(real_path)

    lock_path = tmp_path / "lock.json"
    lock_path.write_text(
        json.dumps({"linked_plugin.py": _digest(link_path.read_bytes())}),
        encoding="utf-8",
    )

    with pytest.raises(PluginError, match="symbolic link"):
        PluginScope.from_lock(lock_path)


def test_all_files_verified_before_any_code_execution(tmp_path: Path) -> None:
    """A module-level side effect of the first file must not run if a later digest fails."""
    marker_file = tmp_path / "executed.marker"
    first_code = textwrap.dedent(
        f"""
        from pathlib import Path
        Path({str(marker_file)!r}).write_text("executed")

        from dissect.target.plugin import Plugin, export


        class FirstPlugin(Plugin):
            def check_compatible(self) -> None:
                return None

            @export(output="default", cache=False)
            def first(self) -> str:
                return "first"
        """
    )
    first_path = tmp_path / "first.py"
    first_path.write_text(first_code, encoding="utf-8")
    second_path = tmp_path / "second.py"
    second_path.write_text(LOCK_ECHO_PLUGIN.format(marker="second"), encoding="utf-8")

    lock_path = tmp_path / "lock.json"
    lock_path.write_text(
        json.dumps(
            {
                "first.py": _digest(first_path.read_bytes()),
                "second.py": "0" * 64,  # wrong digest: verification must fail first
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(PluginError, match="SHA-256 mismatch"):
        PluginScope.from_lock(lock_path)

    assert not marker_file.exists()


def test_import_error_raises_plugin_error(tmp_path: Path) -> None:
    plugin_path = tmp_path / "broken.py"
    plugin_path.write_text(
        textwrap.dedent(
            """
            import definitely_not_an_installed_package_xyz123

            from dissect.target.plugin import Plugin


            class BrokenPlugin(Plugin):
                pass
            """
        ),
        encoding="utf-8",
    )
    lock_path = _lock_for_plugin(plugin_path)

    with pytest.raises(PluginError, match="Failed to import locked plugin"):
        PluginScope.from_lock(lock_path)


def test_syntax_error_raises_plugin_error(tmp_path: Path) -> None:
    plugin_path = tmp_path / "syntax_broken.py"
    plugin_path.write_text("def broken(:\n", encoding="utf-8")
    lock_path = _lock_for_plugin(plugin_path)

    with pytest.raises(PluginError, match="Failed to import locked plugin"):
        PluginScope.from_lock(lock_path)


def test_duplicate_export_within_scope_rejected(tmp_path: Path) -> None:
    code_a = SAME_NAME_PLUGIN.format(marker="A")
    code_b = SAME_NAME_PLUGIN.format(marker="B")
    lock_path = _write_lock_directory(
        tmp_path,
        {
            "one.py": code_a.replace("SameNamePlugin", "DupPluginOne"),
            "two.py": code_b.replace("SameNamePlugin", "DupPluginTwo"),
        },
    )

    with pytest.raises(PluginError, match="Duplicate locked plugin export 'same_echo'"):
        PluginScope.from_lock(lock_path)

    # The failed scope did not register anything globally.
    assert "same_echo" not in plugin_module.PLUGINS.__functions__.__regular__


def test_external_export_colliding_with_builtin_rejected(tmp_path: Path) -> None:
    colliding = textwrap.dedent(
        """
        from dissect.target.plugin import Plugin, export


        class HostnameOverridePlugin(Plugin):
            def check_compatible(self) -> None:
                return None

            @export(output="default", cache=False)
            def hostname(self) -> str:
                return "not-the-real-hostname"
        """
    )
    plugin_path = tmp_path / "hostname_override.py"
    plugin_path.write_text(colliding, encoding="utf-8")
    lock_path = _lock_for_plugin(plugin_path)

    with pytest.raises(PluginError, match="conflicts with a built-in plugin function"):
        PluginScope.from_lock(lock_path)


def test_failed_scope_creation_keeps_existing_scope_working(tmp_path: Path) -> None:
    good_path = tmp_path / "good.py"
    good_path.write_text(LOCK_ECHO_PLUGIN.format(marker="still-good"), encoding="utf-8")
    good_lock = _lock_for_plugin(good_path, lock_name="good-lock.json")
    good_scope = PluginScope.from_lock(good_lock)
    good_target = Target(plugin_scope=good_scope)
    assert good_target.get_function("lock_echo")[1]() == "still-good"

    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    bad_plugin = bad_dir / "hostname_override.py"
    bad_plugin.write_text(
        textwrap.dedent(
            """
            from dissect.target.plugin import Plugin, export


            class BadPlugin(Plugin):
                def check_compatible(self) -> None:
                    return None

                @export(output="default", cache=False)
                def users(self):
                    return []
            """
        ),
        encoding="utf-8",
    )
    bad_lock = _lock_for_plugin(bad_plugin, lock_name="bad-lock.json")

    with pytest.raises(PluginError):
        PluginScope.from_lock(bad_lock)

    assert good_target.get_function("lock_echo")[1]() == "still-good"
    assert good_scope.find_functions("lock_echo")[0][0].name == "lock_echo"


def test_locked_plugin_can_use_standard_library(tmp_path: Path) -> None:
    code = textwrap.dedent(
        """
        import hashlib
        import json

        from dissect.target.plugin import Plugin, export


        class StdlibPlugin(Plugin):
            \"\"\"A locked plugin that references the standard library.\"\"\"

            def check_compatible(self) -> None:
                return None

            @export(output="default", cache=False)
            def stdlib_echo(self) -> str:
                \"\"\"Return a stdlib-derived marker.\"\"\"
                return json.dumps({"sha": hashlib.sha256(b"ok").hexdigest()[:8]})
        """
    )
    plugin_path = tmp_path / "stdlib_plugin.py"
    plugin_path.write_text(code, encoding="utf-8")
    lock_path = _lock_for_plugin(plugin_path)

    scope = PluginScope.from_lock(lock_path)
    target = Target(plugin_scope=scope)
    _, func = target.get_function("stdlib_echo")
    assert func() == json.dumps({"sha": hashlib.sha256(b"ok").hexdigest()[:8]})
