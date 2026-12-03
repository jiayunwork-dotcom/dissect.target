from __future__ import annotations

from io import BytesIO

import pytest

from dissect.target.exceptions import TargetError
from dissect.target.helpers.coverage import COVERAGE_FILENAME, Coverage


def test_coverage_fully_observed_deepest_match_wins() -> None:
    coverage = Coverage({"/": True, "/changes": False, "/changes/partial": True})

    assert coverage.fully_observed("/")
    assert not coverage.fully_observed("/changes")
    assert not coverage.fully_observed("/changes/other")
    assert coverage.fully_observed("/changes/partial")
    assert coverage.fully_observed("/changes/partial/deep/file")
    # No matching declaration means the absence cannot be confirmed.
    assert not Coverage({"/changes": True}).fully_observed("/etc")


def test_coverage_false_root() -> None:
    coverage = Coverage({"/": False, "/etc": True})

    assert not coverage.fully_observed("/var/log")
    assert coverage.fully_observed("/etc/passwd")
    assert not coverage.fully_observed("/etc2")


def test_coverage_from_fh() -> None:
    coverage = Coverage.from_fh(BytesIO(b'{"/": false, "/etc": true}'))
    assert not coverage.fully_observed("/var")
    assert coverage.fully_observed("/etc/hostname")


@pytest.mark.parametrize(
    "raw",
    [
        pytest.param(b"{not json", id="invalid-json"),
        pytest.param(b"[]", id="top-level-list"),
        pytest.param(b'"string"', id="top-level-string"),
        pytest.param(b'{"/a": true, "relative": false}', id="relative-path"),
        pytest.param(b'{"/a//b": true}', id="empty-component"),
        pytest.param(b'{"/a/": true}', id="trailing-slash"),
        pytest.param(b'{"/a/../b": true}', id="dotdot-component"),
        pytest.param(b'{"/a/./b": true}', id="dot-component"),
        pytest.param(b'{"/a": 1}', id="non-boolean-value"),
        pytest.param(b'{"/a": "true"}', id="string-value"),
        pytest.param(b'{"/a": true, "/a": false}', id="duplicate-json-key"),
        pytest.param(b'{"/a": true, "/a/": false}', id="duplicate-declaration"),
    ],
)
def test_coverage_invalid_declarations(raw: bytes) -> None:
    with pytest.raises(TargetError):
        Coverage.from_fh(BytesIO(raw))


def test_coverage_duplicate_normalized_declaration() -> None:
    with pytest.raises(TargetError):
        Coverage({"/a/": True, "/a": True})


def test_coverage_root_path_is_valid() -> None:
    coverage = Coverage({"/": True})
    assert coverage.fully_observed("/anything")
    assert COVERAGE_FILENAME == ".dissect-coverage.json"


def test_coverage_utf8() -> None:
    coverage = Coverage.from_fh(BytesIO('{"/été": true}'.encode()))
    assert coverage.fully_observed("/été/fïle")
