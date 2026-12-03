from __future__ import annotations

import io
import json
import tarfile
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import pytest

from dissect.target.plugin import FunctionDescriptor
from dissect.target.tools.dump import (
    STATE_FILE_NAME,
    Compression,
    DumpConfigurationError,
    DumpState,
    Serialization,
    create_state,
    execute_complete_pairs_pipeline,
    load_complete_pairs_state,
)
from dissect.target.tools.dump import (
    load_state as load_dump_state,
)
from dissect.target.tools.dump import (
    main as target_dump,
)
from tests._utils import absolute_path

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

    from dissect.target.target import Target


def make_tar_target(tmp_path: Path, *, name: str = "evidence.tar.gz") -> Path:
    """Create a local TAR forensic target.

    Mirrors the repository TAR fixture under ``tests/_data/loaders/tar`` but builds the
    archive at runtime so the tests do not depend on binary fixture contents.
    """
    target_path = tmp_path / name
    with tarfile.open(target_path, "w:gz") as tf:
        content = b"test-value\n"
        info = tf.tarinfo()
        info.name = "test-data/test-file.txt"
        info.size = len(content)
        info.type = tarfile.REGTYPE
        tf.addfile(info, io.BytesIO(content))

        empty = tf.tarinfo()
        empty.name = "test-data/empty-dir/"
        empty.type = tarfile.DIRTYPE
        tf.addfile(empty)
    return target_path


def run_target_dump(argv: list[str]) -> None:
    with patch("sys.argv", ["target-dump", *argv]):
        target_dump()


def load_state(output_dir: Path) -> dict[str, Any]:
    return json.loads((output_dir / STATE_FILE_NAME).read_text())


def test_complete_pairs_basic_export(tmp_path: Path) -> None:
    target = make_tar_target(tmp_path)
    output = tmp_path / "out"

    run_target_dump(["--complete-pairs", "-f", "walkfs", "-o", str(output), str(target)])

    state = load_state(output)
    assert state["complete_pairs"] is True
    assert state["completed_pairs"] == [[str(target.resolve()), "walkfs"]]
    assert "is_dirty" not in state["sinks"][0]

    sink = state["sinks"][0]
    sink_path = output / sink["path"]
    assert sink_path.exists()
    # size_bytes reflects the size of the closed file and record_count only counts records
    assert sink["size_bytes"] == sink_path.stat().st_size
    assert sink["record_count"] == 4
    assert "test-file.txt" in sink_path.read_text()


@pytest.mark.parametrize(
    ("serialization", "compression", "suffix"),
    [
        ("jsonlines", None, ".jsonl"),
        ("jsonlines", "gzip", ".jsonl.gz"),
        ("jsonlines", "bzip2", ".jsonl.bz2"),
        ("msgpack", None, ".rec"),
        ("msgpack", "gzip", ".rec.gz"),
    ],
)
def test_complete_pairs_serialization_and_compression(
    tmp_path: Path, serialization: str, compression: str | None, suffix: str
) -> None:
    target = make_tar_target(tmp_path)
    output = tmp_path / "out"

    argv = ["--complete-pairs", "-f", "walkfs", "-s", serialization, "-o", str(output), str(target)]
    if compression:
        argv = [*argv[:5], "-c", compression, *argv[5:]]
    run_target_dump(argv)

    state = load_state(output)
    assert state["serialization"] == serialization
    assert state["compression"] == str(compression)
    sink_path = output / state["sinks"][0]["path"]
    assert sink_path.name.endswith(suffix)
    assert state["sinks"][0]["size_bytes"] == sink_path.stat().st_size


def test_complete_pairs_resume_skips_completed_pair(tmp_path: Path) -> None:
    target = make_tar_target(tmp_path)
    output = tmp_path / "out"

    run_target_dump(["--complete-pairs", "-f", "walkfs", "-o", str(output), str(target)])
    sink_path = output / load_state(output)["sinks"][0]["path"]
    mtime_before = sink_path.stat().st_mtime_ns

    run_target_dump(["--complete-pairs", "-f", "walkfs", "-o", str(output), str(target)])

    # The completed pair is skipped, its sink file is preserved untouched.
    assert sink_path.stat().st_mtime_ns == mtime_before
    assert load_state(output)["completed_pairs"] == [[str(target.resolve()), "walkfs"]]


def test_complete_pairs_limit_does_not_complete_pair(tmp_path: Path) -> None:
    target = make_tar_target(tmp_path)
    output = tmp_path / "out"

    run_target_dump(["--complete-pairs", "--limit", "2", "-f", "walkfs", "-o", str(output), str(target)])

    state = load_state(output)
    assert state["completed_pairs"] == []
    assert state["sinks"] == []
    # No half-written sink files are left behind.
    assert list(output.rglob("*.jsonl")) == []

    # Resuming without a limit exports the whole pair from scratch.
    run_target_dump(["--complete-pairs", "-f", "walkfs", "-o", str(output), str(target)])
    state = load_state(output)
    assert state["completed_pairs"] == [[str(target.resolve()), "walkfs"]]
    assert state["sinks"][0]["record_count"] == 4


def test_complete_pairs_rejects_legacy_state(tmp_path: Path) -> None:
    target = make_tar_target(tmp_path)
    output = tmp_path / "out"

    # An old-style run writes a state without complete-pairs metadata.
    run_target_dump(["-f", "walkfs", "-o", str(output), str(target)])
    state_path = output / STATE_FILE_NAME
    legacy_state = json.loads(state_path.read_text())
    # Simulate a state written by a target-dump version that did not know complete pairs.
    legacy_state.pop("complete_pairs", None)
    legacy_state.pop("completed_pairs", None)
    state_path.write_text(json.dumps(legacy_state))

    # Enabling the new flag against an old version state must fail.
    with pytest.raises(SystemExit) as exc_info:
        run_target_dump(["--complete-pairs", "-f", "walkfs", "-o", str(output), str(target)])
    assert exc_info.value.code == 1

    # Without the flag the legacy state format is still accepted by the loader.
    loaded = DumpState.from_path(output)
    assert loaded.complete_pairs is False
    assert loaded.completed_pairs == []
    assert [sink.func for sink in loaded.finished_sinks] == ["walkfs"]

    # Resuming a legacy state from another working directory keeps validating against real
    # file sizes (regression for a relative-path bug in sink validation).
    resumed = load_dump_state(output)
    assert resumed is not None
    assert [sink.func for sink in resumed.finished_sinks] == ["walkfs"]


def test_complete_pairs_stale_output_is_pruned(tmp_path: Path) -> None:
    target = make_tar_target(tmp_path)
    output = tmp_path / "out"
    stale_dir = output / target.name / "walkfs"
    stale_dir.mkdir(parents=True)
    stale_file = stale_dir / "filesystem_entry.jsonl"
    stale_file.write_text("half-written partial record\n")

    run_target_dump(["--complete-pairs", "-f", "walkfs", "-o", str(output), str(target)])

    assert "half-written" not in stale_file.read_text()
    state = load_state(output)
    assert state["completed_pairs"] == [[str(target.resolve()), "walkfs"]]


def test_complete_pairs_cache_reuse_across_outputs(tmp_path: Path) -> None:
    target = make_tar_target(tmp_path)
    cache_dir = tmp_path / "cache"
    output_a = tmp_path / "out_a"
    output_b = tmp_path / "out_b"

    run_target_dump(
        [
            "--complete-pairs",
            "--cache-dir",
            str(cache_dir),
            "-f",
            "walkfs",
            "-o",
            str(output_a),
            str(target),
        ]
    )

    cache_files = list(cache_dir.rglob("*.rec"))
    markers = list(cache_dir.rglob("*.committed"))
    assert len(cache_files) == 1
    assert len(markers) == 1

    with patch("dissect.target.tools.dump.log") as log_mock:
        run_target_dump(
            [
                "--complete-pairs",
                "--cache-dir",
                str(cache_dir),
                "-f",
                "walkfs",
                "-o",
                str(output_b),
                str(target),
            ]
        )
        assert any("Reusing committed plugin cache" in str(call) for call in log_mock.info.call_args_list)

    state_a = load_state(output_a)
    state_b = load_state(output_b)
    assert state_a["sinks"][0]["size_bytes"] == state_b["sinks"][0]["size_bytes"]
    assert state_b["completed_pairs"] == [[str(target.resolve()), "walkfs"]]
    # Reusing a cache does not create a second cache file.
    assert len(list(cache_dir.rglob("*.rec"))) == 1


def test_complete_pairs_legacy_cache_without_marker_is_not_reused(tmp_path: Path) -> None:
    target = make_tar_target(tmp_path)
    cache_dir = tmp_path / "cache"
    seed_output = tmp_path / "seed"

    # Produce a valid committed cache first.
    run_target_dump(
        [
            "--complete-pairs",
            "--cache-dir",
            str(cache_dir),
            "-f",
            "walkfs",
            "-o",
            str(seed_output),
            str(target),
        ]
    )
    marker = next(cache_dir.rglob("*.committed"))
    marker.unlink()

    output = tmp_path / "out"
    with patch("dissect.target.tools.dump.log") as log_mock:
        run_target_dump(
            [
                "--complete-pairs",
                "--cache-dir",
                str(cache_dir),
                "-f",
                "walkfs",
                "-o",
                str(output),
                str(target),
            ]
        )
        assert not any("Reusing committed plugin cache" in str(call) for call in log_mock.info.call_args_list)

    # The legacy cache file is preserved and a marker is created for the new export.
    assert marker.exists()


def test_complete_pairs_parallel_exports_share_cache(tmp_path: Path) -> None:
    import subprocess
    import sys

    target = make_tar_target(tmp_path)
    cache_dir = tmp_path / "cache"
    output_a = tmp_path / "out_a"
    output_b = tmp_path / "out_b"

    base_cmd = [
        sys.executable,
        "-m",
        "dissect.target.tools.dump",
        "--complete-pairs",
        "--cache-dir",
        str(cache_dir),
        "-f",
        "walkfs",
    ]
    proc_a = subprocess.Popen([*base_cmd, "-o", str(output_a), str(target)])
    proc_b = subprocess.Popen([*base_cmd, "-o", str(output_b), str(target)])
    assert proc_a.wait() == 0
    assert proc_b.wait() == 0

    assert len(list(cache_dir.rglob("*.rec"))) == 1
    assert len(list(cache_dir.rglob("*.committed"))) == 1
    for output in (output_a, output_b):
        state = load_state(output)
        assert state["completed_pairs"] == [[str(target.resolve()), "walkfs"]]


def test_complete_pairs_uncommitted_cache_survives_restart_unusable(tmp_path: Path) -> None:
    target = make_tar_target(tmp_path)
    cache_dir = tmp_path / "cache"
    seed_output = tmp_path / "seed"

    run_target_dump(
        [
            "--complete-pairs",
            "--cache-dir",
            str(cache_dir),
            "-f",
            "walkfs",
            "-o",
            str(seed_output),
            str(target),
        ]
    )
    cache_file = next(cache_dir.rglob("*.rec"))
    next(cache_dir.rglob("*.committed")).unlink()

    # Simulate a restart: the cache file is fully on disk but its export never completed.
    output = tmp_path / "out"
    with patch("dissect.target.tools.dump.log") as log_mock:
        run_target_dump(
            [
                "--complete-pairs",
                "--cache-dir",
                str(cache_dir),
                "-f",
                "walkfs",
                "-o",
                str(output),
                str(target),
            ]
        )
        assert not any("Reusing committed plugin cache" in str(call) for call in log_mock.info.call_args_list)

    assert cache_file.exists()
    assert next(cache_dir.rglob("*.committed")).exists()


# ---------------------------------------------------------------------------
# Pipeline-level unit tests with mocked plugin functions
# ---------------------------------------------------------------------------


class _FakeConfig:
    CACHE_DIR = None


class _FakeTarget:
    def __init__(self, tmp_path: Path):
        self.path = (tmp_path / "target.tar").resolve()
        self.path.touch()
        self._config = _FakeConfig()
        self.filesystems = [object()]
        self.name = "target.tar"


def _fake_function(name: str = "fake.plugin") -> FunctionDescriptor:
    short_name = name.rsplit(".", 1)[-1]
    return FunctionDescriptor(
        name=name,
        namespace=name.split(".")[0],
        path=name,
        exported=True,
        internal=False,
        findable=True,
        alias=False,
        output="record",
        method_name=short_name,
        module="fake_module",
        qualname=f"FakePlugin.{short_name}",
    )


def _complete_pairs_state(tmp_path: Path, target: _FakeTarget, function_name: str = "fake.plugin") -> DumpState:
    return create_state(
        output_dir=tmp_path / "out",
        target_paths=[str(target.path)],
        functions=function_name,
        excluded_functions=[],
        serialization=Serialization.JSONLINES,
        compression=Compression.NONE,
        complete_pairs=True,
    )


def test_pipeline_plugin_error_marks_nothing_and_keeps_state_readable(tmp_path: Path) -> None:
    from flow.record.base import RecordDescriptor

    target = _FakeTarget(tmp_path)
    function = _fake_function()
    descriptor = RecordDescriptor("fake/rec", [("string", "name")])

    class PluginBoomError(Exception):
        pass

    def failing_attrs() -> Iterator[Any]:
        yield descriptor(name="one")
        yield descriptor(name="two")
        raise PluginBoomError("plugin exploded")

    state = _complete_pairs_state(tmp_path, target)
    with (
        patch("dissect.target.tools.dump.resolve_record_function", return_value=(failing_attrs, {}, object)),
        patch("dissect.target.tools.dump.find_and_filter_plugins", return_value=iter([function])),
        pytest.raises(PluginBoomError),
    ):
        execute_complete_pairs_pipeline(state, iter([target]), False, [], None)

    reloaded = state.from_path(state.output_dir)
    assert reloaded.completed_pairs == []
    assert reloaded.sinks == []
    assert list(state.output_dir.rglob("*.jsonl")) == []
    assert (state.output_dir / STATE_FILE_NAME).exists()


def test_pipeline_zero_record_plugin_is_completed(tmp_path: Path) -> None:
    target = _FakeTarget(tmp_path)
    function = _fake_function()
    state = _complete_pairs_state(tmp_path, target)

    def empty_attrs() -> Iterator[Any]:
        return iter(())

    plugin_calls: list[str] = []

    def resolving(t: Target, f: FunctionDescriptor, args: list[str]) -> tuple[Any, dict[str, Any], Any]:
        plugin_calls.append(f.name)
        return empty_attrs, {}, object

    with (
        patch("dissect.target.tools.dump.resolve_record_function", side_effect=resolving),
        patch("dissect.target.tools.dump.find_and_filter_plugins", return_value=iter([function])),
    ):
        execute_complete_pairs_pipeline(state, iter([target]), False, [], None)
        assert load_state(state.output_dir)["completed_pairs"] == [[str(target.path), "fake.plugin"]]

        # A second run skips the completed zero-record pair without calling the plugin.
        reloaded = state.from_path(state.output_dir)
        execute_complete_pairs_pipeline(reloaded, iter([target]), False, [], None)

    assert plugin_calls == ["fake.plugin"]


def test_pipeline_writer_error_aborts_pair(tmp_path: Path) -> None:
    from flow.record.base import RecordDescriptor

    target = _FakeTarget(tmp_path)
    function = _fake_function()
    descriptor = RecordDescriptor("fail/rec", [("string", "name")])
    state = _complete_pairs_state(tmp_path, target, function_name="fail.plugin")

    def attrs() -> Iterator[Any]:
        yield descriptor(name="one")

    class BrokenWriter:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.fp = None

        def write(self, record: Any) -> None:
            raise OSError("disk full")

        def close(self) -> None:
            pass

    with (
        patch("dissect.target.tools.dump.resolve_record_function", return_value=(attrs, {}, object)),
        patch("dissect.target.tools.dump.find_and_filter_plugins", return_value=iter([function])),
        patch("dissect.target.tools.dump.get_sink_writer", return_value=BrokenWriter()),
        pytest.raises(OSError, match="disk full"),
    ):
        execute_complete_pairs_pipeline(state, iter([target]), False, [], None)

    reloaded = state.from_path(state.output_dir)
    assert reloaded.completed_pairs == []
    assert reloaded.sinks == []


def test_pipeline_close_error_aborts_pair_and_cleans_up(tmp_path: Path) -> None:
    from flow.record.base import RecordDescriptor

    target = _FakeTarget(tmp_path)
    function = _fake_function(name="closefail.plugin")
    descriptor = RecordDescriptor("closefail/rec", [("string", "name")])
    state = _complete_pairs_state(tmp_path, target, function_name="closefail.plugin")

    def attrs() -> Iterator[Any]:
        yield descriptor(name="one")
        yield descriptor(name="two")

    class BrokenOnCloseWriter:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.fp = None

        def write(self, record: Any) -> None:
            return None

        def close(self) -> None:
            raise OSError("close failed")

    with (
        patch("dissect.target.tools.dump.resolve_record_function", return_value=(attrs, {}, object)),
        patch("dissect.target.tools.dump.find_and_filter_plugins", return_value=iter([function])),
        patch("dissect.target.tools.dump.get_sink_writer", return_value=BrokenOnCloseWriter()),
        pytest.raises(OSError, match="close failed"),
    ):
        execute_complete_pairs_pipeline(state, iter([target]), False, [], None)

    reloaded = state.from_path(state.output_dir)
    assert reloaded.completed_pairs == []
    assert reloaded.sinks == []
    assert list(state.output_dir.rglob("*.jsonl")) == []
    assert (state.output_dir / STATE_FILE_NAME).exists()


def test_pipeline_cache_is_not_reused_after_failed_export(tmp_path: Path) -> None:
    from flow.record.base import RecordDescriptor

    target = _FakeTarget(tmp_path)
    target._config.CACHE_DIR = str(tmp_path / "cache")
    function = _fake_function(name="cachefail.plugin")
    descriptor = RecordDescriptor("cachefail/rec", [("string", "name")])
    state = _complete_pairs_state(tmp_path, target, function_name="cachefail.plugin")

    class PluginBoomError(Exception):
        pass

    def attrs() -> Iterator[Any]:
        yield descriptor(name="one")
        raise PluginBoomError("boom")

    class DummyPlugin:
        @staticmethod
        def plugin() -> None:
            return None

    with (
        patch(
            "dissect.target.tools.dump.resolve_record_function",
            return_value=(attrs, {"walkfs_path": "/"}, DummyPlugin),
        ),
        patch("dissect.target.tools.dump.find_and_filter_plugins", return_value=iter([function])),
        pytest.raises(PluginBoomError),
    ):
        execute_complete_pairs_pipeline(state, iter([target]), False, [], None)

    # A temp cache may exist but no committed marker may.
    cache_dir = tmp_path / "cache"
    assert list(cache_dir.rglob("*.committed")) == []


def test_load_complete_pairs_state_rejects_legacy_format(tmp_path: Path) -> None:
    output = tmp_path / "out"
    output.mkdir()
    legacy_state = {
        "compression": "None",
        "excluded_functions": [],
        "functions": "walkfs",
        "last_update_time": "2024-01-01T00:00:00+00:00",
        "serialization": "jsonlines",
        "sinks": [],
        "start_time": "2024-01-01T00:00:00+00:00",
        "target_paths": [],
    }
    (output / STATE_FILE_NAME).write_text(json.dumps(legacy_state))

    with pytest.raises(DumpConfigurationError):
        load_complete_pairs_state(output)


def test_complete_pairs_repo_tar_fixture_usage(tmp_path: Path) -> None:
    """Exercise the canonical command against the repository's TAR forensic fixture.

    Equivalent to::

        target-dump --complete-pairs -f walkfs -o OUT tests/_data/loaders/tar/test-archive.tar.gz

    A runtime-built TAR with the same layout is used when the git-lfs fixture has not been
    fetched in the checkout.
    """
    fixture = absolute_path("_data/loaders/tar/test-archive.tar.gz")
    if not fixture.exists() or fixture.read_text(errors="ignore").startswith("version https://git-lfs"):
        fixture = make_tar_target(tmp_path, name="test-archive.tar.gz")

    output = tmp_path / "out"
    run_target_dump(["--complete-pairs", "-f", "walkfs", "-o", str(output), str(fixture)])

    state = load_state(output)
    assert state["completed_pairs"] == [[str(fixture.resolve()), "walkfs"]]
    sink_path = output / state["sinks"][0]["path"]
    assert sink_path.exists()
    assert "test-file.txt" in sink_path.read_text()
