from __future__ import annotations

import json
from typing import Any, BinaryIO

from dissect.target.exceptions import TargetError
from dissect.target.helpers import fsutil

COVERAGE_FILENAME = ".dissect-coverage.json"


def _validate_coverage_path(path: str) -> None:
    """Validate that a coverage declaration path is an absolute POSIX path without empty components,
    a trailing slash or ``.`` / ``..`` components."""
    if not isinstance(path, str) or not path.startswith("/"):
        raise TargetError(f"Invalid coverage path {path!r}: expected an absolute POSIX path")

    # The root path itself is allowed.
    if path == "/":
        return

    if path.endswith("/"):
        raise TargetError(f"Invalid coverage path {path!r}: trailing slashes are not allowed")

    components = path.split("/")[1:]
    if not components or any(not component for component in components):
        raise TargetError(f"Invalid coverage path {path!r}: empty path components are not allowed")

    if any(component in (".", "..") for component in components):
        raise TargetError(f"Invalid coverage path {path!r}: '.' and '..' components are not allowed")


def _iter_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """``json.load`` object hook that rejects objects containing duplicate keys."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise TargetError(f"Duplicate key {key!r} in {COVERAGE_FILENAME}")
        result[key] = value
    return result


class Coverage:
    """A fixed coverage declaration of a target.

    The declaration is a JSON object mapping absolute POSIX paths to booleans. A ``True`` value means the
    subtree rooted at the given path was collected in full, while a ``False`` value means it was not.

    Args:
        declarations: A mapping of absolute POSIX paths to booleans.

    Raises:
        TargetError: If the declaration contains invalid paths or values.
    """

    def __init__(self, declarations: dict[str, bool]):
        self._declarations: dict[str, bool] = {}
        for path, fully_collected in declarations.items():
            _validate_coverage_path(path)
            if not isinstance(fully_collected, bool):
                raise TargetError(f"Invalid coverage value for {path!r}: expected a boolean, got {fully_collected!r}")
            normalized = fsutil.normpath(path)
            if normalized in self._declarations:
                raise TargetError(f"Duplicate coverage declaration for path {path!r}")
            self._declarations[normalized] = fully_collected

    @classmethod
    def from_fh(cls, fh: BinaryIO) -> Coverage:
        """Parse a coverage declaration from a binary file-like object containing UTF-8 JSON.

        Raises:
            TargetError: If the file does not contain a valid coverage declaration.
        """
        try:
            raw = fh.read()
            declarations = json.loads(raw.decode("utf-8"), object_pairs_hook=_iter_object_pairs)
        except TargetError:
            raise
        except Exception as e:
            raise TargetError(f"Failed to parse {COVERAGE_FILENAME}: {e}") from e

        if not isinstance(declarations, dict):
            raise TargetError(f"Invalid {COVERAGE_FILENAME}: expected a JSON object at the top level")

        return cls(declarations)

    def fully_observed(self, path: str) -> bool:
        """Return whether the given path can be confirmed as fully collected.

        The declaration with the deepest matching component prefix wins (the path itself counts). A matching
        ``True`` declaration means the path is fully observed, a matching ``False`` declaration or the absence of
        any matching declaration means a missing entry cannot be confirmed as actually missing.
        """
        path = fsutil.normpath(path)
        best_match: tuple[int, bool] | None = None

        for declared_path, fully_collected in self._declarations.items():
            if declared_path == "/":
                # The root is a component prefix of every absolute path.
                depth = 0
            elif declared_path == path:
                depth = path.count("/")
            elif path.startswith(declared_path + "/"):
                depth = declared_path.count("/")
            else:
                continue

            # The declaration with the deepest matching component prefix wins.
            if best_match is None or depth > best_match[0]:
                best_match = (depth, fully_collected)

        return best_match[1] if best_match is not None else False
