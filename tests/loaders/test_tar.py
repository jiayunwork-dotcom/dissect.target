from __future__ import annotations

import io
import json
import logging
import platform
import tarfile
from typing import TYPE_CHECKING

import pytest

from dissect.target.exceptions import TargetError
from dissect.target.helpers.coverage import COVERAGE_FILENAME
from dissect.target.loader import open as loader_open
from dissect.target.loaders.tar import GenericTarSubLoader, TarLoader
from dissect.target.plugins.os.windows._os import WindowsPlugin
from dissect.target.target import Target
from tests._utils import absolute_path
from tests.filesystems.test_tar import _mkdir

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


def _mkfile(tf: tarfile.TarFile, name: str, content: bytes) -> None:
    info = tf.tarinfo()
    info.name = name
    info.size = len(content)
    info.type = tarfile.REGTYPE
    tf.addfile(info, io.BytesIO(content))


@pytest.mark.parametrize(
    ("opener"),
    [
        pytest.param(Target.open, id="target-open"),
        pytest.param(lambda x: next(Target.open_all([x])), id="target-open-all"),
    ],
)
def test_target_open(opener: Callable[[str | Path], Target]) -> None:
    """Test that we correctly use ``TarLoader`` when opening a ``Target``."""
    path = absolute_path("_data/loaders/tar/test-archive.tar")

    target = opener(path)
    assert isinstance(target._loader, TarLoader)
    assert target.path == path


def test_compressed_tar_file(caplog: pytest.LogCaptureFixture) -> None:
    """Test if we can handle a compressed tar file."""
    path = absolute_path("_data/loaders/tar/test-archive.tar.gz")

    with caplog.at_level(logging.WARNING):
        loader = loader_open(path)
        assert isinstance(loader, TarLoader)
        assert "is compressed" in caplog.text

    t = Target()
    loader.map(t)
    assert isinstance(loader.subloader, GenericTarSubLoader)

    assert len(t.filesystems) == 1

    test_file = t.fs.path("test-data/test-file.txt")

    assert test_file.exists()
    assert test_file.open().read() == b"test-value\n"


def test_compressed_tar_file_with_empty_dir() -> None:
    """Test if we can handle a tar file with an empty directory."""
    path = absolute_path("_data/loaders/tar/test-archive-empty-folder.tgz")

    loader = loader_open(path)
    assert isinstance(loader, TarLoader)

    t = Target()
    loader.map(t)
    assert isinstance(loader.subloader, GenericTarSubLoader)

    assert len(t.filesystems) == 1

    test_file = t.fs.path("test/test_file_with_content")
    assert test_file.exists()
    assert test_file.is_file()
    assert test_file.open().read() == b"This is a test!\n"

    empty_folder = t.fs.path("test/empty_dir")
    assert empty_folder.exists()
    assert empty_folder.is_dir()


def test_case_sensitivity_windows(tmp_path: Path) -> None:
    """Test if we correctly map a tar with Windows folder structure as a case-insensitive filesystem."""
    path = tmp_path.joinpath("target.tar.gz")
    with tarfile.open(path, "w:gz") as tf:
        _mkdir(tf, "Windows")
        _mkdir(tf, "Windows/System32")

    loader = loader_open(path)
    assert isinstance(loader, TarLoader)

    t = Target()
    loader.map(t)
    assert isinstance(loader.subloader, GenericTarSubLoader)

    # Make sure the case sensitiveness is changed to False and make sure we detect the target as Windows.
    assert not t.filesystems[0].case_sensitive
    assert WindowsPlugin.detect(t)


def test_case_sensitivity_linux(tmp_path: Path) -> None:
    """Test if we correctly map a tar with Linux folder structure as a case-sensitive filesystem."""
    path = tmp_path.joinpath("target.tar.gz")
    with tarfile.open(path, "w:gz") as tf:
        _mkdir(tf, "etc")
        _mkdir(tf, "var")
        _mkdir(tf, "opt")

    loader = loader_open(path)
    assert isinstance(loader, TarLoader)

    t = Target()
    loader.map(t)
    assert isinstance(loader.subloader, GenericTarSubLoader)

    assert t.filesystems[0].case_sensitive


@pytest.mark.parametrize(
    ("should_detect", "filename", "buffer"),
    [
        # regular tar file
        (True, "file.tar", ""),
        # gzip tar file
        (True, "file.tar.gz", ""),
        (True, "file.tgz", ""),
        # bzip2 tar file
        (True, "file.tar.bz2", ""),
        (True, "file.tar.bz", ""),
        (True, "file.tbz", ""),
        (True, "file.tbz2", ""),
        # xz tar file
        (True, "file.tar.xz", ""),
        (True, "file.txz", ""),
        # some things it should not detect
        (False, "file", "00010203"),
        (False, "file.zip", "504b0304"),
    ],
)
def test_detect_extension(should_detect: bool, filename: str, buffer: str, tmp_path: Path) -> None:
    """Test if we detect the given buffer as a (compressed) tar file or not."""
    tmp_tar = tmp_path.joinpath(filename)
    tmp_tar.touch()
    with tmp_tar.open("wb") as fh:
        fh.write(bytes.fromhex(buffer))
    assert TarLoader.detect(tmp_tar) == should_detect


@pytest.mark.parametrize(
    "file",
    [
        "small.tar",
        "small.tar.bz2",
        "small.tar.gz",
        "small.tar.lz",
        "small.tar.xz",
    ],
)
def test_detect_buffer(file: str, tmp_path: Path) -> None:
    """Test if we detect the given files as a (compressed) tar file or not."""

    if file == "small.tar.lz" and (platform.python_implementation() == "PyPy" or platform.system() == "Windows"):
        pytest.skip(reason="LZMA is flaky on PyPy and/or Windows")

    small_file = absolute_path(f"_data/loaders/tar/detect/{file}")

    # We rename the file to prevent detection based on file suffix.
    tmp_tar = tmp_path.joinpath(file.replace(".", "-"))
    tmp_tar.write_bytes(small_file.read_bytes())

    assert TarLoader.detect(tmp_tar)


def _write_coverage_tar(path: Path, coverage: dict | bytes | None, *, windows: bool = False) -> None:
    with tarfile.open(path, "w") as tf:
        if windows:
            _mkdir(tf, "Windows/")
            _mkdir(tf, "Windows/System32/")
        _mkdir(tf, "etc/")
        _mkfile(tf, "etc/hostname", b"hostname\n")
        if coverage is not None:
            raw = coverage if isinstance(coverage, bytes) else json.dumps(coverage).encode("utf-8")
            _mkfile(tf, COVERAGE_FILENAME, raw)


def test_tar_coverage_loaded_and_hidden(tmp_path: Path) -> None:
    """A case-sensitive tar target with a coverage declaration loads it and hides the declaration file."""
    path = tmp_path.joinpath("coverage.tar")
    _write_coverage_tar(path, {"/": False, "/etc": True})

    target = Target.open(path)
    assert isinstance(target._loader, TarLoader)
    assert target.coverage is not None
    assert not target.coverage.fully_observed("/var")
    assert target.coverage.fully_observed("/etc/hostname")

    # The declaration file is fixed on the target and hidden from its filesystem.
    assert not target.fs.exists(f"/{COVERAGE_FILENAME}")
    assert target.fs.exists("/etc/hostname")


def test_tar_without_coverage(tmp_path: Path) -> None:
    """Targets without a coverage declaration keep working as before."""
    path = tmp_path.joinpath("no_coverage.tar")
    _write_coverage_tar(path, None)

    target = Target.open(path)
    assert target.coverage is None
    assert target.fs.exists("/etc/hostname")


def test_tar_coverage_case_insensitive_ignored(tmp_path: Path) -> None:
    """A case-insensitive (Windows) tar target does not interpret the coverage declaration."""
    path = tmp_path.joinpath("windows.tar")
    _write_coverage_tar(path, {"/": True}, windows=True)

    target = Target.open(path)
    assert not target.filesystems[0].case_sensitive
    assert target.coverage is None
    # The file remains a regular, visible file of the target.
    assert target.fs.lexists(f"/{COVERAGE_FILENAME}")


def test_tar_coverage_case_variant_ignored(tmp_path: Path) -> None:
    """Only an exactly-cased .dissect-coverage.json is recognized on a case-sensitive root."""
    path = tmp_path.joinpath("case_variant.tar")
    with tarfile.open(path, "w") as tf:
        _mkdir(tf, "etc/")
        _mkfile(tf, ".Dissect-Coverage.json", b"{not json")

    target = Target.open(path)
    assert target.coverage is None
    assert target.fs.lexists("/.Dissect-Coverage.json")


def test_tar_coverage_malformed_raises(tmp_path: Path) -> None:
    path = tmp_path.joinpath("malformed.tar")
    _write_coverage_tar(path, b"{not valid json")

    with pytest.raises(TargetError):
        Target.open(path)


def test_tar_coverage_invalid_path_raises(tmp_path: Path) -> None:
    path = tmp_path.joinpath("invalid_path.tar")
    _write_coverage_tar(path, {"/etc/../evil": True})

    with pytest.raises(TargetError):
        Target.open(path)


def test_tar_coverage_duplicate_key_raises(tmp_path: Path) -> None:
    path = tmp_path.joinpath("duplicate_key.tar")
    _write_coverage_tar(path, b'{"/etc": true, "/etc": false}')

    with pytest.raises(TargetError):
        Target.open(path)


def test_tar_coverage_duplicate_file_raises(tmp_path: Path) -> None:
    """Two coverage declarations in a single archive are rejected."""
    path = tmp_path.joinpath("duplicate_file.tar")
    with tarfile.open(path, "w") as tf:
        _mkdir(tf, "etc/")
        for _ in range(2):
            _mkfile(tf, COVERAGE_FILENAME, b"{}")

    with pytest.raises(TargetError):
        Target.open(path)


def test_tar_coverage_not_a_regular_file_raises(tmp_path: Path) -> None:
    path = tmp_path.joinpath("coverage_dir.tar")
    with tarfile.open(path, "w") as tf:
        _mkdir(tf, COVERAGE_FILENAME)

    with pytest.raises(TargetError):
        Target.open(path)
