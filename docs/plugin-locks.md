# Plugin locks (`--plugin-lock`)

When several cases are processed in one forensic process, each case should only use the
external Dissect Target parsers that were explicitly reviewed for that case. A **plugin lock**
provides an auditable, hash-pinned allowlist of standalone external plugin files and binds that
allowlist to one or more `Target` objects.

A lock is a UTF-8 encoded JSON object. Each key is the plain filename of a standalone `.py`
plugin file located in the **same directory as the lock file**; each value is the lowercase
hexadecimal SHA-256 digest (exactly 64 characters) of that file's bytes:

```json
{
  "case_custom_parser.py": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15d0f0082",
  "another_parser.py": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
}
```

Properties and rules:

- Keys must be ordinary `.py` filenames directly in the lock directory. Path separators
  (`/` and `\`), absolute paths and `..` components are rejected.
- Symbolic links (and any non-regular file) at a lock entry are rejected.
- Duplicate JSON object keys are rejected.
- Digest values must match `^[0-9a-f]{64}$`.
- Only standalone, ordinary plugin files are supported. A locked file may import the Python
  standard library and installed packages (including `dissect.target`), but it is not a plugin
  package and cannot rely on sibling modules or a plugin directory layout.
- **All** lock entries are read and their digests verified before any locked plugin code is
  executed. The verified bytes are compiled and executed directly; the source file is never
  re-read for the scope.
- Duplicate exported function names within one lock, or a locked export with the same name as a
  built-in plugin function, raise `PluginError`.
- Lock format, file read, digest or plugin import errors raise `PluginError` (and the CLI exits
  with code `2`).

After a lock is successfully loaded, replacing or deleting the plugin source files or the lock
file does not change the existing scope: the approved modules and classes are kept in memory.
Approving a new version of a plugin at the same path is done by writing new source and a new
lock (with the new digest) and calling `PluginScope.from_lock` again; the old scope keeps using
the old approved version.

## Library usage

Create a scope from a lock and bind it to a target with `Target.open(..., plugin_scope=scope)`:

```python
from dissect.target.plugin import PluginScope, find_functions
from dissect.target.target import Target

scope = PluginScope.from_lock("/cases/case-42/plugin-lock.json")

# The scope contains all built-in plugins plus only the locked external plugins.
target = Target.open("/cases/case-42/disk-image.raw", plugin_scope=scope)

# Discovery is scope-aware when the target is passed explicitly.
descriptors, invalid = find_functions("case_custom_parser*", target)

# Function lookup and execution use the scope bound to the target.
plugin, func = target.get_function("case_custom_parser")
result = func()
```

A bare `Target(plugin_scope=scope)` can be used for unit-style usage without opening a forensic
source. Targets without a bound scope keep the original behavior, including plugins loaded with
`load_modules_from_paths` or the `DISSECT_PLUGINS` environment variable.

Scopes are fully isolated: two scopes created from locks that contain files with identical names
and export names each register into a private registry with unique in-memory module names.
Interleaved or concurrent `find_functions` / `Target.get_function` calls therefore always
resolve the descriptor version approved by the target's own scope. Passing a descriptor that
belongs to another scope to `Target.get_function` raises `PluginNotFoundError`, even if a
function with the same name is already cached on the target.

Creating a scope never modifies the global plugin registry or any other target, including when
scope creation fails.

## Command-line usage

`target-query` accepts `--plugin-lock PATH`:

```bash
target-query --plugin-lock /cases/case-42/plugin-lock.json \
    -f case_custom_parser /cases/case-42/disk-image.raw
```

List only the functions discoverable through the approved scope (built-ins plus locked externals):

```bash
target-query --plugin-lock /cases/case-42/plugin-lock.json --list
target-query --plugin-lock /cases/case-42/plugin-lock.json --list case_custom_parser
```

When `--plugin-lock` is enabled:

- `DISSECT_PLUGINS` is ignored and `--plugin-path` must not be passed at the same time; combining
  them is a command-line error (exit code `2`).
- Any lock format, read, digest or import failure is reported as a command-line error and exits
  with code `2`.
- `--list` and `-f` discovery and execution are restricted to the target's bound scope, i.e. the
  built-in plugins plus exactly the external functions approved by the lock.

The existing `--plugin-path` / `DISSECT_PLUGINS` workflow remains unchanged when
`--plugin-lock` is not used.
