#!/usr/bin/env python
from __future__ import annotations

import argparse
import bz2
import dataclasses
import datetime
import enum
import functools
import gzip
import itertools
import json
import os
import sys
import uuid
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO, TextIO

import structlog
from flow.record import Record, RecordDescriptor, RecordReader, RecordStreamWriter, RecordWriter
from flow.record.adapter.jsonfile import JsonfileWriter
from flow.record.jsonpacker import JsonRecordPacker

from dissect.target.exceptions import FatalError, PluginNotFoundError, UnsupportedPluginError
from dissect.target.helpers import cache as cache_helper
from dissect.target.helpers.cache import Cache
from dissect.target.target import Target
from dissect.target.tools.utils.cli import (
    configure_generic_arguments,
    configure_plugin_arguments,
    execute_function_on_target,
    find_and_filter_plugins,
    open_targets,
    plugin_function_with_argparser,
    process_generic_arguments,
    process_plugin_arguments,
)

try:
    import lz4.frame

    HAS_LZ4 = True
except ImportError:
    HAS_LZ4 = False


try:
    if sys.version_info >= (3, 14):
        from compression import zstd  # novermin
    else:
        from backports import zstd

    HAS_ZSTD = True
except ImportError:
    HAS_ZSTD = False

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator

    from flow.record import Record
    from typing_extensions import Self

    from dissect.target.helpers.record import TargetRecordDescriptor
    from dissect.target.plugin import FunctionDescriptor

log = structlog.get_logger(__name__)


@dataclass
class RecordStreamElement:
    target: Target
    func: FunctionDescriptor
    record: Record
    end_pos: int | None = None
    sink_path: Path | None = None


def get_targets(targets: list[str]) -> Iterator[Target]:
    """Return a generator with :class:`Target` objects for provided paths."""
    yield from Target.open_all(targets)


def execute_function(
    target: Target, function: FunctionDescriptor, dry_run: bool, arguments: list[str]
) -> Iterator[TargetRecordDescriptor]:
    """Execute function ``function`` on provided target ``target`` and return a generator
    with the records produced.

    Only output type ``record`` is supported for plugin functions.
    """

    local_log = log.bind(func=function, target=target)
    local_log.debug("Function execution")

    if dry_run:
        print(f"  execute: {function.name} ({function.path})")
        return

    if function.output != "record":
        local_log.info(
            "Skipping target/func pair since its output type is not a record",
            target=target.path,
            func=function.name,
        )
        return
    try:
        _, target_attr = execute_function_on_target(target, function)
    except UnsupportedPluginError as e:
        local_log.error("Unsupported plugin for %s: %s", function.name, e.root_cause_str())
        local_log.debug("%s", function, exc_info=e)
        return
    except PluginNotFoundError:
        local_log.error("Cannot find plugin `%s`", function)
        return
    except FatalError as e:
        e.emit_last_message(local_log.error)
        sys.exit(1)
    except Exception as e:
        local_log.error("Exception while executing function %s (%s): %s", function.name, function.path, e)
        local_log.debug("", exc_info=e)
        local_log.debug("Function info: %s", function)
        return

    # no support for function-specific arguments
    result = target_attr() if callable(target_attr) else target_attr

    try:
        yield from result
    except Exception as e:
        local_log.error("Error occurred while processing output of %s.%s: %s", function.qualname, function.name, e)
        local_log.debug("", exc_info=e)
        return


def resolve_record_function(
    target: Target, function: FunctionDescriptor, arguments: list[str]
) -> tuple[Any, dict[str, Any], Any]:
    """Resolve a record-returning plugin function on ``target``.

    Returns a tuple of (bound plugin callable, parsed plugin keyword arguments, plugin class).
    Raises if the plugin is unsupported, missing or does not return records.
    """
    try:
        _, target_attr = execute_function_on_target(target, function)
    except UnsupportedPluginError as e:
        log.exception("Unsupported plugin for %s: %s", function.name, e.root_cause_str())
        log.debug("%s", function, exc_info=e)
        raise

    if function.output != "record":
        raise UnsupportedPluginError(f"Plugin `{function.name}` does not return records and can not be dumped")

    plugin_cls, plugin_method = target.get_function(function.name)
    _, parser = plugin_function_with_argparser(plugin_method)
    kwargs = {}
    if parser:
        known_args, _ = parser.parse_known_args(arguments)
        kwargs = dict(vars(known_args))

    return target_attr, kwargs, plugin_cls


def get_cache_dir(target: Target) -> Path | None:
    """Return the configured plugin cache directory for a target, if any."""
    if not target._config:
        return None
    cache_dir = getattr(target._config, "CACHE_DIR", None)
    return Path(cache_dir) if cache_dir else None


def get_plugin_cache_paths(
    target: Target, function: FunctionDescriptor, kwargs: dict[str, Any], plugin_cls: Any, cache_dir: Path
) -> tuple[Path, Path]:
    """Return the (cache file, marker file) paths for a plugin invocation.

    The naming mirrors :class:`dissect.target.helpers.cache.Cache` so caches are keyed by the
    same (target, plugin, arguments) tuple as the standard plugin cache.
    """
    # ``target.get_function`` returns a plugin instance; the cache naming convention needs the class.
    plugin_class = plugin_cls if isinstance(plugin_cls, type) else type(plugin_cls)
    bound = getattr(plugin_class, function.method_name)
    cache_func = getattr(bound, "__wrapped__", bound)
    cache = Cache(cache_func, cls=plugin_class)
    key = ((), sorted(kwargs.items()))
    # The target's config already carries CACHE_DIR here (set from --cache-dir or a config file).
    cache_file = cache.cache_path(target, key)
    if cache_file is None:
        raise ValueError("Unable to determine cache path for the plugin")
    marker_file = cache_file.with_name(cache_file.name + CACHE_MARKER_SUFFIX)
    return cache_file, marker_file


def read_cache_marker(marker_file: Path, target: Target, function: FunctionDescriptor) -> dict | None:
    """Read and validate a cache marker. Return its contents or ``None`` if it is unusable."""
    if not marker_file.exists():
        return None
    try:
        marker = json.loads(marker_file.read_text(encoding="utf-8"))
    except (ValueError, OSError) as e:
        log.warning("Ignoring unreadable cache marker", marker=marker_file, exc=e)
        return None

    expected_target, expected_func = marker.get("target_path"), marker.get("func")
    if expected_target != str(target.path.absolute() if target.path is not None else target.path):
        log.warning("Ignoring cache marker for a different target", marker=marker_file, target=target.path)
        return None
    if expected_func != function.name:
        log.warning("Ignoring cache marker for a different plugin", marker=marker_file, func=function.name)
        return None
    return marker


def commit_plugin_cache(
    temp_cache_file: Path, cache_file: Path, marker_file: Path, target: Target, function: FunctionDescriptor
) -> None:
    """Publish a fully written temp cache and create its marker.

    The marker is created with an exclusive create, so the first writer to finish a pair
    for a given (target, plugin, arguments) wins and no other export overwrites its cache.
    Legacy cache files (no marker) and files from aborted exports are left untouched.
    """
    if not cache_file.exists():
        try:
            os.link(temp_cache_file, cache_file)
        except FileExistsError:
            # Another process published the same cache first; keep its copy.
            pass
        except OSError as e:
            log.warning("Unable to publish plugin cache", cache=cache_file, exc=e)

    marker_content = json.dumps(
        {
            "target_path": str(target.path.absolute() if target.path is not None else target.path),
            "func": function.name,
        },
        sort_keys=True,
    )
    try:
        fd = os.open(marker_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
        try:
            os.write(fd, marker_content.encode("utf-8"))
        finally:
            os.close(fd)
    except FileExistsError:
        log.info("Cache marker already present, keeping the existing cache", marker=marker_file)
    except OSError as e:
        log.warning("Unable to write cache marker", marker=marker_file, exc=e)


def produce_target_func_pairs(
    targets: Iterable[Target],
    state: DumpState,
) -> Iterator[tuple[Target, FunctionDescriptor]]:
    """Return a generator with target and function pairs for execution.

    Target and function pairs that correspond to finished sinks in provided state ``state`` are skipped.
    """
    pairs_to_skip = set()
    if state:
        pairs_to_skip.update((str(sink.target_path), sink.func) for sink in state.finished_sinks)

    for target in targets:
        for func_def in find_and_filter_plugins(state.functions, target, state.excluded_functions):
            if state and (str(target.path), func_def.name) in pairs_to_skip:
                log.info(
                    "Skipping target/func pair since its marked as done in provided state",
                    target=target.path,
                    func=func_def.name,
                    state=state.path,
                )
                continue

            yield (target, func_def)
            state.mark_as_finished(target, func_def.name)


def execute_functions(
    target_func_stream: Iterable[tuple[Target, FunctionDescriptor]], dry_run: bool, arguments: list[str]
) -> Iterator[RecordStreamElement]:
    """Execute a function on a target for target / function pairs in the stream.

    Returns a generator of ``RecordStreamElement`` objects.
    """
    for target, func in target_func_stream:
        for record in execute_function(target, func, dry_run, arguments):
            yield RecordStreamElement(target=target, func=func, record=record)


def log_progress(stream: Iterable[Any], step_size: int = 1000) -> Iterator[Any]:
    """Log a number of items that went though the generator stream after
    every N element (N is configured in ``step_size``).
    """
    i = 0
    targets = set()
    sinks = set()
    for i, element in enumerate(stream, start=1):
        yield element

        if i % step_size == 0:
            log.info("Processing status", processed=i, last=element)

        targets.add(element.target)
        if element.sink_path:
            sinks.add(element.sink_path)

    log.info("Pipeline stats", elements=i, targets=len(targets), sinks=len(sinks))


def sink_records(
    record_stream: Iterable[RecordStreamElement],
    state: DumpState,
) -> Iterator[RecordStreamElement]:
    """Persist records from the stream into appropriate sinks, per serialization, compression and record type."""
    with cached_sink_writers(state) as write_element:
        for element in record_stream:
            write_element(element)
            yield element


def persist_processing_state(
    record_stream: Iterable[RecordStreamElement],
    state: DumpState,
) -> Iterator[RecordStreamElement]:
    """Keep track of the pipeline state in a persistent state object."""
    with persisted_state(state) as save_state_periodically:
        for element in record_stream:
            save_state_periodically()
            yield element


STATE_FILE_NAME = "target-dump.state.json"

# Marker version stored inside cache marker files, so future format changes can be detected.
CACHE_MARKER_SUFFIX = ".committed"

PENDING_UPDATES_LIMIT = 10


class DumpConfigurationError(Exception):
    """Raised when the persisted state can not be used with the current (``--complete-pairs``) configuration."""


@dataclass
class Sink:
    target_path: str
    func: str
    path: Path
    is_dirty: bool = True
    record_count: int = 0
    size_bytes: int = 0

    def __post_init__(self):
        self.func = getattr(self.func, "name", self.func)


@dataclass
class DumpState:
    target_paths: list[str]
    functions: str
    excluded_functions: list[str]
    serialization: str
    compression: str
    start_time: datetime.datetime
    last_update_time: datetime.datetime

    sinks: list[Sink] = dataclasses.field(default_factory=list)

    # ``complete_pairs`` enables the all-or-nothing per (target, plugin) pair mode.
    # When enabled, only fully finished pairs are recorded in ``completed_pairs`` and
    # every sink listed in ``sinks`` belongs to a completed pair.
    complete_pairs: bool = False
    # Each entry is a [absolute target path, fully qualified plugin function name] pair.
    completed_pairs: list[list[str]] = dataclasses.field(default_factory=list)

    # Volatile properties
    output_dir: Path | None = None
    pending_updates_count: int | None = 0

    @property
    def record_count(self) -> int:
        return sum(s.record_count for s in self.sinks)

    @property
    def finished_sinks(self) -> list[Sink]:
        if self.complete_pairs:
            # In complete-pairs mode every persisted sink belongs to a finished pair.
            return list(self.sinks)
        return [sink for sink in self.sinks if not sink.is_dirty]

    @property
    def path(self) -> Path:
        return DumpState.get_state_path(self.output_dir)

    @classmethod
    def get_state_path(cls, output_dir: Path) -> Path:
        return output_dir / STATE_FILE_NAME

    def get_full_sink_path(self, sink: Sink) -> Path:
        if not self.output_dir:
            raise ValueError("Output directory is unknown for the state")
        return self.output_dir / sink.path

    def get_sink(self, path: Path) -> Sink | None:
        for sink in self.sinks:
            if sink.path == path:
                return sink
        return None

    def pair_identifier(self, target: Target, func: FunctionDescriptor) -> list[str]:
        """Return the ``[target absolute path, plugin full name]`` identifier of a pair."""
        target_path = target.path.absolute() if target.path is not None else target.path
        return [str(target_path), func.name]

    def is_pair_completed(self, target: Target, func: FunctionDescriptor) -> bool:
        """Return whether the (target, plugin) pair is already marked as completed."""
        return self.pair_identifier(target, func) in self.completed_pairs

    def mark_pair_completed(self, target: Target, func: FunctionDescriptor) -> None:
        """Record a (target, plugin) pair as fully completed in the state."""
        pair = self.pair_identifier(target, func)
        if pair not in self.completed_pairs:
            self.completed_pairs.append(pair)
        self.last_update_time = get_current_utc_time()

    def serialize(self) -> str:
        """Serialize state instance into a JSON formatted string."""
        state_dict = dataclasses.asdict(self)
        state_dict.pop("output_dir")
        state_dict.pop("pending_updates_count")
        if self.complete_pairs:
            # ``is_dirty`` has no meaning in complete-pairs mode: a sink is either part
            # of a completed pair or absent from the state.
            for sink in state_dict["sinks"]:
                sink.pop("is_dirty", None)
        return json.dumps(
            state_dict,
            default=serialize_obj,
            indent=4,
            sort_keys=True,
        )

    def persist(self, fh: TextIO) -> None:
        """Write serialized state instance into profided ``fh`` byte stream, overwriting it from the beginning."""
        fh.seek(0)
        fh.write(self.serialize())
        fh.flush()
        self.pending_updates_count = 0
        log.debug("State flushed")

    def persist_atomic(self) -> None:
        """Atomically persist the state so an aborted process never leaves a truncated state file."""
        if not self.output_dir:
            raise ValueError("Output directory is unknown for the state")
        self.output_dir.mkdir(parents=True, exist_ok=True)
        state_path = self.path
        temp_path = state_path.with_name(f".{state_path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
        temp_path.write_text(self.serialize(), encoding="utf-8")
        temp_path.replace(state_path)
        self.pending_updates_count = 0
        log.debug("State flushed", path=state_path)

    def mark_as_finished(self, target: Target, func: str) -> None:
        """Mark sinks that match provided ``target`` and ``func`` pair as not dirty."""
        matching_sinks = [
            sink for sink in self.sinks if str(sink.target_path) == str(target.path) and sink.func == func
        ]
        for sink in matching_sinks:
            sink.is_dirty = False

    def create_sink(self, sink_path: Path, stream_element: RecordStreamElement) -> Sink:
        """Create a sink instance for provided ``sink_path`` and ``stream_element``
        (from which ``target`` and ``func`` properties are used).
        """
        sink = Sink(
            path=sink_path,
            target_path=str(stream_element.target.path),
            func=stream_element.func,
            is_dirty=not self.complete_pairs,
        )
        self.sinks.append(sink)
        return sink

    def update(self, stream_element: RecordStreamElement, fp_position: int) -> None:
        """Update a sink instance for provided ``stream_element``."""
        sink = self.get_sink(stream_element.sink_path)

        sink.record_count += 1
        sink.size_bytes = fp_position
        self.last_update_time = get_current_utc_time()

        self.pending_updates_count += 1
        log.debug("State updated", records=self.record_count, sinks=len(self.sinks), path=self.path)

    @classmethod
    def from_dict(cls, state_dict: dict) -> Self:
        """Deserialize state instance from provided dictionary."""
        complete_pairs = state_dict.get("complete_pairs", False)
        completed_pairs = state_dict.get("completed_pairs", [])
        sinks = [
            Sink(
                target_path=sink["target_path"],
                path=Path(sink["path"]),
                func=sink["func"],
                record_count=sink["record_count"],
                size_bytes=sink["size_bytes"],
                # States written by older versions always carry ``is_dirty``.
                # New complete-pairs states do not persist it; such sinks are finished.
                is_dirty=sink.get("is_dirty", False),
            )
            for sink in state_dict["sinks"]
        ]
        return cls(
            target_paths=state_dict["target_paths"],
            functions=state_dict["functions"],
            excluded_functions=state_dict["excluded_functions"],
            serialization=Serialization(state_dict["serialization"]),
            compression=Compression(state_dict["compression"]),
            start_time=parse_datetime_iso(state_dict["start_time"]),
            last_update_time=parse_datetime_iso(state_dict["last_update_time"]),
            sinks=sinks,
            complete_pairs=complete_pairs,
            completed_pairs=[list(pair) for pair in completed_pairs],
        )

    @classmethod
    def from_path(cls, output_dir: Path) -> Self | None:
        """Deserialize state instance from a file in the provided output directory path."""
        state_path = cls.get_state_path(output_dir)
        if not state_path.exists():
            return None

        with state_path.open(mode="r") as fh:
            try:
                state_dict = json.load(fh)
            except ValueError as e:
                log.warning("Can not load state from path", path=state_path, exc=e)
                return None

        state = cls.from_dict(state_dict)
        state.output_dir = output_dir
        return state

    def get_invalid_sinks(self) -> list[Sink]:
        """Return sinks that have a mismatch between recorded size and a real file size."""
        invalid_sinks = []
        for sink in self.sinks:
            # sink file does not exist
            if not self.get_full_sink_path(sink).exists():
                invalid_sinks.append(sink)
                continue

            # recorded file size for a clean sink is incorrect
            if not sink.is_dirty and sink.size_bytes != self.get_full_sink_path(sink).stat().st_size:
                invalid_sinks.append(sink)
                continue

        return invalid_sinks

    def drop_invalid_sinks(self) -> None:
        """Remove sinks that have a mismatch between recorded size and a real file size from the list of sinks."""
        for invalid_sink in self.get_invalid_sinks():
            self.sinks.remove(invalid_sink)
            log.debug("Ignoring invalid sink", sink=invalid_sink.path)

    def drop_dirty_sinks(self) -> None:
        """Drop sinks that are marked as "dirty" in the current state from the list of sinks."""
        dirty_sinks = [s for s in self.sinks if s.is_dirty]
        for dirty_sink in dirty_sinks:
            self.sinks.remove(dirty_sink)
            log.debug("Ignoring dirty sink", sink=dirty_sink.path)


def create_state(
    *,
    output_dir: Path,
    target_paths: list[str],
    functions: str,
    excluded_functions: list[str],
    serialization: Serialization,
    compression: Compression = None,
    complete_pairs: bool = False,
) -> DumpState:
    """Create a ``DumpState`` instance with provided properties."""
    current_time = get_current_utc_time()
    return DumpState(
        target_paths=target_paths,
        functions=functions,
        excluded_functions=excluded_functions,
        serialization=serialization,
        compression=compression,
        start_time=current_time,
        last_update_time=current_time,
        complete_pairs=complete_pairs,
        output_dir=output_dir,
    )


@contextmanager
def persisted_state(state: DumpState) -> Iterator[Callable]:
    """Return a context manager for persisting ``DumpState`` instance."""

    def save_state(fh: TextIO) -> None:
        state.persist(fh)
        state.pending_updates_count = 0

    def save_state_when_over_limit(fh: TextIO) -> None:
        if state.pending_updates_count >= PENDING_UPDATES_LIMIT:
            save_state(fh)

    state.path.parent.mkdir(parents=True, exist_ok=True)

    with state.path.open(mode="w") as fh:
        try:
            yield functools.partial(save_state_when_over_limit, fh)
        finally:
            save_state(fh)


def load_state(output_dir: Path) -> DumpState | None:
    """Load persisted ``DumpState`` instance from provided ``output_dir`` path and perform sink validation."""
    state = DumpState.from_path(output_dir)

    if not state:
        return None

    # Dropping sinks that are marked as finished (clean) but the file
    # size on the disk is different from the one stored in the state object.
    state.drop_invalid_sinks()

    # Since there are no guarantees about the order of produced records
    # and the records themselves do not have unique IDs, we can not easily verify
    # what records are already stored in the dirty sink.
    # It is easier to just restart all dirty sinks.
    state.drop_dirty_sinks()

    return state


def load_complete_pairs_state(output_dir: Path) -> DumpState | None:
    """Load a complete-pairs state and validate it against the files on disk.

    Sinks belonging to completed pairs must still exist with the recorded size. Anything
    that fails validation is treated as an unfinished pair: its sink entries are dropped so
    the pair gets re-exported from scratch, while the state file stays readable.
    """
    state = DumpState.from_path(output_dir)
    if not state:
        return None

    if not state.complete_pairs:
        raise DumpConfigurationError(
            f"State file {state.path} was written without --complete-pairs; "
            "refusing to use it in complete-pairs mode. Choose another output directory or remove the state."
        )

    valid_sinks = []
    pairs_with_lost_sinks = set()
    for sink in state.sinks:
        pair_key = (sink.target_path, sink.func)
        full_path = state.get_full_sink_path(sink)
        if not full_path.exists():
            log.warning("Dropping completed pair sink, file is missing", sink=full_path)
            pairs_with_lost_sinks.add(pair_key)
            continue
        actual_size = full_path.stat().st_size
        if sink.size_bytes != actual_size:
            log.warning(
                "Dropping completed pair sink, size mismatch",
                sink=full_path,
                recorded=sink.size_bytes,
                actual=actual_size,
            )
            pairs_with_lost_sinks.add(pair_key)
            continue
        valid_sinks.append(sink)

    state.sinks = valid_sinks

    # Pairs with at least one surviving, validated sink stay completed. Pairs without any
    # sink entries are zero-record pairs (a plugin that ended normally without producing
    # records), which are also valid. Pairs whose sinks failed validation are removed so
    # they get re-exported from scratch.
    state.completed_pairs = [pair for pair in state.completed_pairs if (pair[0], pair[1]) not in pairs_with_lost_sinks]

    return state


def prune_output_directory(state: DumpState) -> None:
    """Remove files in the output directory that are not part of a completed pair.

    This guarantees no half-written records from an aborted run can ever be mixed into a
    re-export. The state file itself and every sink referenced by the state are preserved.
    """
    if not state.output_dir:
        raise ValueError("Output directory is unknown for the state")

    protected_files = {state.path.resolve()}
    for sink in state.sinks:
        protected_files.add(state.get_full_sink_path(sink).resolve())

    for path in state.output_dir.rglob("*"):
        if not path.is_file():
            continue
        if path.resolve() in protected_files:
            continue
        path.unlink()
        log.info("Removed stale output file", path=path)


def configure_state(args: argparse.Namespace) -> DumpState | None:
    if getattr(args, "complete_pairs", False):
        return configure_complete_pairs_state(args)

    state = None if args.restart else load_state(output_dir=args.output)

    if state:
        log.info("Resuming state", output=args.output, state=state.path)

        if (
            state.serialization != args.serialization
            or state.compression != args.compression
            or state.functions != args.function
            or state.excluded_functions != args.excluded_functions
            or state.target_paths != args.targets
        ):
            log.error(
                "Configuration of the existing state conflicts with parameters provided",
                state_serialization=state.serialization,
                state_compression=state.compression,
                state_targets=state.target_paths,
                state_functions=state.functions,
                state_excluded_fucntions=state.excluded_functions,
                targets=args.targets,
                functions=args.function,
                serialization=args.serialization,
                compression=args.compression,
                state_path=state.path,
            )
            return None
    else:
        state = create_state(
            output_dir=args.output,
            target_paths=args.targets,
            functions=args.function,
            excluded_functions=args.excluded_functions,
            serialization=args.serialization,
            compression=args.compression,
        )
        log.info("New state created", restart=args.restart, state=state.path)

    return state


def configure_complete_pairs_state(args: argparse.Namespace) -> DumpState:
    """Load or create a state for all-or-nothing (target, plugin) pair exports."""
    state: DumpState | None = None
    if not args.restart:
        state = load_complete_pairs_state(output_dir=args.output)

    if state:
        log.info("Resuming complete-pairs state", output=args.output, state=state.path)

        if (
            state.serialization != args.serialization
            or state.compression != args.compression
            or state.functions != args.function
            or state.excluded_functions != args.excluded_functions
            or state.target_paths != args.targets
        ):
            raise DumpConfigurationError(
                "Configuration of the existing complete-pairs state conflicts with the parameters provided"
            )
    else:
        state = create_state(
            output_dir=args.output,
            target_paths=args.targets,
            functions=args.function,
            excluded_functions=args.excluded_functions,
            serialization=args.serialization,
            compression=args.compression,
            complete_pairs=True,
        )
        log.info("New complete-pairs state created", restart=args.restart, state=state.path)

    # Drop every file that does not belong to a durably completed pair.
    prune_output_directory(state)
    return state


def serialize_obj(obj: Any) -> str:
    """JSON serializer for object types not serializable by ``json`` library."""
    if isinstance(obj, datetime.datetime):
        return obj.isoformat()
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, enum.Enum):
        return obj.value
    raise TypeError(f"Type {type(obj)} not serializable")


class Compression(str, enum.Enum):
    """Supported compression types."""

    BZIP2 = "bzip2"
    GZIP = "gzip"
    LZ4 = "lz4"
    ZSTD = "zstandard"
    NONE = None


class Serialization(str, enum.Enum):
    """Supported serialization methods."""

    JSONLINES = "jsonlines"
    MSGPACK = "msgpack"


COMPRESSION_TO_EXT = {
    Compression.BZIP2: "bz2",
    Compression.GZIP: "gz",
    Compression.LZ4: "lz4",
    Compression.ZSTD: "zstd",
    Compression.NONE: "",
}


DEST_DIR_CACHE_SIZE = 10
DEST_FILENAME_CACHE_SIZE = 10
OPEN_WRITERS_LIMIT = 10


def get_nested_attr(obj: Any, nested_attr: str) -> Any:
    parts = nested_attr.split(".")
    return functools.reduce(getattr, [obj, *parts])


@functools.lru_cache(maxsize=DEST_DIR_CACHE_SIZE)
def get_sink_dir_by_target(target: Target, function: FunctionDescriptor) -> Path:
    func_first_name, _, _ = function.name.partition(".")
    return Path(target.name) / func_first_name


@functools.lru_cache(maxsize=DEST_DIR_CACHE_SIZE)
def get_sink_dir_by_func(target: Target, function: FunctionDescriptor) -> Path:
    func_first_name, _, _ = function.name.partition(".")
    return Path(func_first_name) / target.name


def slugify_descriptor_name(descriptor_name: str) -> str:
    return descriptor_name.replace("/", "_")


@functools.lru_cache(maxsize=DEST_FILENAME_CACHE_SIZE)
def get_sink_filename(
    record_descriptor: RecordDescriptor,
    serialization: Serialization,
    compression: Compression | None = None,
) -> str:
    """Return a sink filename for provided record descriptor, serialization and compression."""
    record_type = slugify_descriptor_name(record_descriptor.name)

    serialization_details = SERIALIZERS[serialization]
    serialization_ext = serialization_details["ext"]

    parts = [record_type, serialization_ext]

    compression_ext = COMPRESSION_TO_EXT[compression]
    if compression_ext:
        parts.append(compression_ext)

    return ".".join(parts)


def get_relative_sink_path(
    element: RecordStreamElement, serialization: str, compression: Compression | None = None
) -> Path:
    """Return a sink path relative to an output directory."""
    sink_dir = get_sink_dir_by_target(element.target, element.func)
    sink_filename = get_sink_filename(element.record._desc, serialization, compression)
    return sink_dir / sink_filename


def open_path(path: Path, mode: str, compression: Compression | None = None) -> BinaryIO:
    """Open ``path`` using ``mode``, with specified ``compression`` and return a file object."""
    if compression == Compression.GZIP:
        fh = gzip.open(path, mode)  # noqa: SIM115
    elif compression == Compression.BZIP2:
        fh = bz2.open(path, mode)  # noqa: SIM115
    elif compression == Compression.LZ4:
        if not HAS_LZ4:
            raise ValueError("Python module lz4 is not available")
        fh = lz4.frame.open(path, mode)
    elif compression == Compression.ZSTD:
        if not HAS_ZSTD:
            raise ValueError("Python module backport.zstd is not available")
        fh = zstd.open(path, mode)
    elif compression == Compression.NONE:
        fh = path.open(mode)
    else:
        raise ValueError(f"Unrecognised compression method: {compression}")
    return fh


class JsonLinesWriter(JsonfileWriter):
    def __init__(self, fp: TextIO, **kwargs):
        self.fp = fp
        self.packer = SortedKeysJsonRecordPacker(indent=None)
        self.packer.on_descriptor.add_handler(self.packer_on_new_descriptor)

    def _write(self, obj: Record | RecordDescriptor) -> None:
        record_json = self.packer.pack(obj)
        line = record_json + "\n"
        line = line.encode("utf-8")
        self.fp.write(line)

    def flush(self) -> None:
        if not self.fp.closed:
            self.fp.flush()

    def close(self) -> None:
        self.fp.close()


class SortedKeysJsonRecordPacker(JsonRecordPacker):
    def pack(self, obj: Record | RecordDescriptor) -> str:
        return json.dumps(
            obj,
            default=self.pack_obj,
            indent=self.indent,
            sort_keys=True,
        )


SERIALIZERS = {
    Serialization.JSONLINES: {
        "writer": JsonLinesWriter,
        "ext": "jsonl",
    },
    Serialization.MSGPACK: {
        "writer": RecordStreamWriter,
        "ext": "rec",
    },
}


def get_sink_writer(
    full_sink_path: Path,
    serialization: Serialization,
    compression: Compression | None = None,
    new_sink: bool = True,
) -> JsonfileWriter | RecordStreamWriter:
    # create parent directories if they are missing
    full_sink_path.parent.mkdir(parents=True, exist_ok=True)

    mode = "wb" if new_sink else "ab"

    fh = open_path(full_sink_path, mode=mode, compression=compression)
    writer_cls = SERIALIZERS[serialization]["writer"]
    return writer_cls(fh)


@contextmanager
def cached_sink_writers(state: DumpState) -> Iterator[Callable]:
    # Poor man's cache that cleans up when it hits the limit of `OPEN_WRITERS_LIMIT`.
    # The cache is needed to reduce file handler open/close flickering for unsorted records stream.
    writers_cache = {}

    def close_writers() -> None:
        for path, writer in writers_cache.items():
            writer.close()
            log.debug("Sink writer closed", writer=writer, path=path)
        writers_cache.clear()

    def write_element(element: RecordStreamElement) -> int:
        sink_path = get_relative_sink_path(
            element,
            state.serialization,
            compression=state.compression,
        )
        element.sink_path = sink_path
        sink = state.get_sink(sink_path)

        new_sink = False
        if sink and not sink.is_dirty:
            log.error("Can not write to a clean finished sink", sink=sink, state=state.path)
            raise ValueError("Can not write to a clean finished sink")
        if not sink:
            sink = state.create_sink(sink_path, element)
            new_sink = True

        if sink.path in writers_cache:
            writer = writers_cache[sink.path]
        else:
            writer = writers_cache[sink.path] = get_sink_writer(
                state.get_full_sink_path(sink),
                state.serialization,
                compression=state.compression,
                new_sink=new_sink,
            )
            log.debug("Sink writer opened", writer=writer, path=sink.path)

        writer.write(element.record)
        fh_position = writer.fp.tell()

        state.update(element, fh_position)

        log.debug(
            "Record written to sink",
            sink_path=sink.path,
            record=element.record,
            writer=writer.__class__.__name__,
            position_bytes=fh_position,
            new_sink=new_sink,
        )

        if len(writers_cache) >= OPEN_WRITERS_LIMIT:
            close_writers()

        return fh_position

    try:
        yield write_element
    finally:
        close_writers()


def get_current_utc_time() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def parse_datetime_iso(datetime_str: str) -> datetime.datetime:
    return datetime.datetime.fromisoformat(datetime_str)


class PairSinkWriters:
    """Lazily opened sink writers for a single (target, plugin) pair.

    Each record descriptor gets its own sink file. Writers are closed together when the
    whole pair has been consumed, and disk sizes are only recorded after closing.
    """

    def __init__(self, state: DumpState):
        self.state = state
        self.writers: dict[Path, Any] = {}
        self.sinks: dict[Path, Sink] = {}

    def write(self, element: RecordStreamElement) -> None:
        sink_path = get_relative_sink_path(
            element,
            self.state.serialization,
            compression=self.state.compression,
        )
        element.sink_path = sink_path

        if sink_path not in self.writers:
            sink = self.state.create_sink(sink_path, element)
            self.sinks[sink_path] = sink
            self.writers[sink_path] = get_sink_writer(
                self.state.get_full_sink_path(sink),
                self.state.serialization,
                compression=self.state.compression,
                new_sink=True,
            )
            log.debug("Sink writer opened", writer=self.writers[sink_path].__class__.__name__, path=sink_path)

        self.writers[sink_path].write(element.record)
        self.sinks[sink_path].record_count += 1

    def close(self) -> list[Sink]:
        for sink_path, writer in self.writers.items():
            writer.close()
            log.debug("Sink writer closed", writer=writer.__class__.__name__, path=sink_path)
        closed_sinks = list(self.sinks.values())
        self.writers.clear()
        self.sinks.clear()
        return closed_sinks


def finalize_pair_sinks(state: DumpState, sinks: list[Sink]) -> None:
    """Record the on-disk size of every closed sink file belonging to a finished pair."""
    for sink in sinks:
        full_path = state.get_full_sink_path(sink)
        sink.size_bytes = full_path.stat().st_size
        log.debug("Pair sink finalized", sink=sink.path, record_count=sink.record_count, size=sink.size_bytes)


def remove_pair_outputs(state: DumpState, target: Target, function: FunctionDescriptor) -> None:
    """Delete sink files left over from an earlier, unfinished attempt of this pair."""
    target_name = str(target.path)
    for sink in [s for s in state.sinks if s.target_path == target_name and s.func == function.name]:
        full_path = state.get_full_sink_path(sink)
        try:
            full_path.unlink()
        except FileNotFoundError:
            pass
        state.sinks.remove(sink)
        log.info("Removed partial sink from an unfinished pair", sink=full_path)


def iter_pair_records(
    target: Target,
    function: FunctionDescriptor,
    arguments: list[str],
    cache_dir: Path | None,
) -> tuple[Iterator[Record], dict[str, Any]]:
    """Return the record iterator for a pair plus cleanup/context information.

    When ``cache_dir`` is set, caches carrying a valid marker are reused (no plugin call),
    while plain legacy caches are never read. The built-in plugin cache is disabled for the
    duration of the pair so this function fully controls cache lifecycle.
    """
    target_attr, kwargs, plugin_cls = resolve_record_function(target, function, arguments)

    context: dict[str, Any] = {
        "kwargs": kwargs,
        "plugin_cls": plugin_cls,
        "cache_dir": cache_dir,
        "reusing_cache": False,
    }

    if cache_dir is not None:
        cache_file, marker_file = get_plugin_cache_paths(target, function, kwargs, plugin_cls, cache_dir)
        context["cache_file"] = cache_file
        context["marker_file"] = marker_file

        marker = read_cache_marker(marker_file, target, function)
        if marker is not None and cache_file.exists() and cache_file.stat().st_size > 0:
            log.info("Reusing committed plugin cache", cache=cache_file, func=function.name)
            context["reusing_cache"] = True
            return iter(RecordReader(str(cache_file))), context

        result = target_attr() if callable(target_attr) else target_attr
        return iter(result), context

    result = target_attr() if callable(target_attr) else target_attr
    return iter(result), context


def execute_complete_pairs_pipeline(
    state: DumpState,
    targets: Iterable[Target],
    dry_run: bool,
    arguments: list[str],
    limit: int | None = None,
) -> None:
    """Run the all-or-nothing (target, plugin) pair pipeline."""
    # Make sure a readable state file exists before any output is produced.
    state.persist_atomic()

    records_remaining = limit
    pair_index = 0

    # The generic Cache.call file cache is bypassed in this mode: cache reuse is only allowed
    # for caches explicitly committed together with a completed pair marker.
    original_ignore_cache = cache_helper.IGNORE_CACHE
    cache_helper.IGNORE_CACHE = True
    try:
        for target in targets:
            cache_dir = get_cache_dir(target)
            for function in find_and_filter_plugins(state.functions, target, state.excluded_functions):
                if state.is_pair_completed(target, function):
                    log.info(
                        "Skipping completed target/func pair",
                        target=target.path,
                        func=function.name,
                        state=state.path,
                    )
                    continue

                if dry_run:
                    print(f"  execute: {function.name} ({function.path})")
                    continue

                if records_remaining is not None and records_remaining <= 0:
                    log.info("Record limit reached, stopping before starting another pair", limit=limit)
                    return

                pair_index += 1
                log.info(
                    "Exporting target/func pair",
                    pair=pair_index,
                    target=target.path,
                    func=function.name,
                )

                # Any half-written records from a previous aborted run must not mix in.
                remove_pair_outputs(state, target, function)

                pair_writers = PairSinkWriters(state)
                pair_record_count = 0
                cache_temp_file = None
                cache_writer = None
                context: dict[str, Any] = {}
                pair_interrupted = False
                stream_consumed = False
                closed_sinks: list[Sink] = []

                try:
                    record_iter, context = iter_pair_records(target, function, arguments, cache_dir)

                    if cache_dir is not None and "cache_file" in context and not context["reusing_cache"]:
                        cache_file: Path = context["cache_file"]
                        cache_temp_file = cache_file.with_name(
                            f".{cache_file.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
                        )
                        cache_temp_file.parent.mkdir(parents=True, exist_ok=True)
                        cache_writer = RecordWriter(str(cache_temp_file))

                    for record in record_iter:
                        if records_remaining is not None and records_remaining <= 0:
                            pair_interrupted = True
                            break

                        element = RecordStreamElement(target=target, func=function, record=record)
                        pair_writers.write(element)

                        if cache_writer is not None:
                            cache_writer.write(record)

                        pair_record_count += 1
                        if records_remaining is not None:
                            records_remaining -= 1
                    stream_consumed = not pair_interrupted
                finally:
                    # Close sink and cache writers regardless of how the pair ended.
                    # A close error must still trigger partial-output cleanup and exit 1.
                    close_error: Exception | None = None
                    try:
                        closed_sinks = pair_writers.close()
                        if cache_writer is not None:
                            cache_writer.close()
                    except Exception as e:
                        close_error = e
                        stream_consumed = False
                        # ``close`` may have raised before returning its sink list, so recover
                        # every sink created for this pair directly from the state.
                        closed_sinks = [
                            sink
                            for sink in state.sinks
                            if sink.target_path == str(target.path) and sink.func == function.name
                        ]

                    if not stream_consumed:
                        # The pair never reached the end of the plugin stream, so its partial
                        # output must be discarded and it may never be marked as completed.
                        for sink in closed_sinks:
                            try:
                                state.get_full_sink_path(sink).unlink()
                            except FileNotFoundError:
                                pass
                            if sink in state.sinks:
                                state.sinks.remove(sink)
                        if cache_temp_file is not None:
                            try:
                                cache_temp_file.unlink()
                            except FileNotFoundError:
                                pass
                        state.persist_atomic()
                        log.info(
                            "Pair not marked as completed",
                            target=target.path,
                            func=function.name,
                            records=pair_record_count,
                            interrupted_by_limit=pair_interrupted,
                        )

                    if close_error is not None:
                        raise close_error

                if pair_interrupted:
                    return

                # Plugin stream fully consumed and all sink writers closed successfully.
                finalize_pair_sinks(state, closed_sinks)
                state.mark_pair_completed(target, function)
                # Commit state before publishing the cache marker so a cache can never be
                # reused by an export whose pair was not durably completed.
                state.persist_atomic()

                if cache_writer is not None and cache_temp_file is not None:
                    commit_plugin_cache(
                        cache_temp_file,
                        context["cache_file"],
                        context["marker_file"],
                        target,
                        function,
                    )
                    try:
                        cache_temp_file.unlink()
                    except FileNotFoundError:
                        pass

                log.info(
                    "Pair completed",
                    target=target.path,
                    func=function.name,
                    records=pair_record_count,
                    sinks=len(closed_sinks),
                )
    finally:
        cache_helper.IGNORE_CACHE = original_ignore_cache

    log.info("Pipeline has finished")


def execute_pipeline(
    state: DumpState,
    targets: Iterator[Target],
    dry_run: bool,
    arguments: list[str],
    limit: int | None = None,
) -> None:
    """Run the record generation, processing and sinking pipeline."""
    if state.complete_pairs:
        execute_complete_pairs_pipeline(
            state=state,
            targets=targets,
            dry_run=dry_run,
            arguments=arguments,
            limit=limit,
        )
        return

    target_func_pairs_stream = produce_target_func_pairs(targets, state)
    record_stream = itertools.islice(execute_functions(target_func_pairs_stream, dry_run, arguments), limit)
    record_stream = sink_records(record_stream, state)
    record_stream = log_progress(record_stream)
    record_stream = persist_processing_state(record_stream, state)

    # exhaust the generator, executing all pipeline steps
    deque(record_stream, maxlen=0)

    log.info("Pipeline has finished")


def parse_arguments() -> tuple[argparse.Namespace, list[str]]:
    help_formatter = argparse.ArgumentDefaultsHelpFormatter
    parser = argparse.ArgumentParser(
        description="dissect.target",
        fromfile_prefix_chars="@",
        formatter_class=help_formatter,
        add_help=False,
    )
    parser.add_argument("targets", metavar="TARGET", nargs="*", help="targets to load")

    configure_plugin_arguments(parser)

    parser.add_argument(
        "-c",
        "--compression",
        choices=[c.value for c in Compression if c is not Compression.NONE],
        type=Compression,
        help="compression method",
        default=Compression.NONE,
    )
    parser.add_argument(
        "--restart",
        action="store_true",
        help="restart the session and overwrite the state file if it exists",
    )
    parser.add_argument(
        "-s",
        "--serialization",
        choices=[s.value for s in Serialization],
        default=Serialization.JSONLINES,
        type=Serialization,
        help="serialization method",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=".",
        required=True,
        help="output directory",
    )
    parser.add_argument("--limit", type=int, help="limit number of records produced")
    parser.add_argument(
        "--complete-pairs",
        action="store_true",
        help=(
            "only mark a (target, plugin) pair as completed when the plugin reached the end of its "
            "record stream and every sink file was closed successfully; incomplete pairs are restarted "
            "and their partial records are discarded"
        ),
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=None,
        help=(
            "plugin cache directory (sets CACHE_DIR); in --complete-pairs mode a cache is reused only "
            "after its export pair completed successfully"
        ),
    )

    configure_generic_arguments(parser)

    args, rest = parser.parse_known_args()
    process_generic_arguments(parser, args)

    if not args.function and ("-h" in rest or "--help" in rest):
        parser.print_help()
        parser.exit(0)

    process_plugin_arguments(parser, args, rest)

    return args, rest


def main() -> None:
    args, rest = parse_arguments()

    try:
        state = configure_state(args)
        if state is None:
            # Error was already shown above, stopping execution
            return
        targets = apply_cache_dir(open_targets(args), args.cache_dir)
        execute_pipeline(
            state=state,
            targets=targets,
            arguments=rest,
            dry_run=args.dry_run,
            limit=args.limit,
        )
    except DumpConfigurationError:
        log.exception("Invalid dump configuration")
        sys.exit(1)
    except Exception:
        log.exception("Exception while running the pipeline")
        sys.exit(1)


def apply_cache_dir(targets: Iterable[Target], cache_dir: Path | None) -> Iterator[Target]:
    """Configure ``CACHE_DIR`` on every target when a cache directory was requested."""
    for target in targets:
        if cache_dir is not None and target._config is not None:
            target._config.CACHE_DIR = str(cache_dir)
        yield target


if __name__ == "__main__":
    main()
