"""The names a project's GDExtensions register, so the mangler keeps them (#85).

``engine_members.json`` reserves every engine class member, but an extension's
classes exist only once Godot loads it. The editor that exports runs
``plugin/addons/fortressgd/gdextension_names.gd`` against the project, before
anything is rewritten, and the export reserves what it reports (DESIGN.md §9).
An extension Godot cannot load here (no library for this OS, or one that fails
to load) is reported back, and the export keeps its warning for that extension.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

from fortressgd.core.gdc import NAMELESS_ENV
from fortressgd.core.pack_dialect import PACK_PARAMS_ENV
from fortressgd.core.paths import plugin_source_dir
from fortressgd.core.string_table import STRINGS_ENV

COLLECTOR_NAME = "gdextension_names.gd"
COLLECTOR_FORMAT = 1
# A headless editor that only loads the project's settings and extensions starts
# in seconds; this only bounds a hang.
COLLECT_TIMEOUT_SECONDS = 300


@dataclass
class ExtensionNames:
    """names: name -> the extension classes that have it (a class names itself).
    failed: project-relative .gdextension path -> why its names are missing."""

    names: dict[str, list[str]] = field(default_factory=dict)
    failed: dict[str, str] = field(default_factory=dict)


# The collector needs no secret or key: none reaches the editor it runs.
SECRET_ENV_NAMES = (
    "FORTRESSGD_SECRET",
    "GODOT_SCRIPT_ENCRYPTION_KEY",
    "SCRIPT_AES256_ENCRYPTION_KEY",
    PACK_PARAMS_ENV,
    NAMELESS_ENV,
    STRINGS_ENV,
)


def collector_env(environ: Mapping[str, str]) -> dict[str, str]:
    """environ without the project secret or any key derived from it."""
    return {k: v for k, v in environ.items() if k not in SECRET_ENV_NAMES}


def _skipped_folder(path: Path) -> bool:
    """A folder Godot's editor does not scan: a dot folder (.godot, .git), one
    holding a .gdignore, or another project (EditorFileSystem::_should_skip_directory)."""
    return path.name.startswith(".") or (path / ".gdignore").exists() or (path / "project.godot").exists()


def project_extensions(root: Path) -> list[str]:
    """res://-relative paths of the .gdextension files Godot would load, sorted.

    Like the editor's scan (and mangle.gd gdextension_paths): skips dot entries,
    folders with a .gdignore and nested projects, and follows symbolic links,
    so an extension folder linked in from elsewhere is listed by its path in the
    project.
    """
    root = Path(root)
    found: list[str] = []
    seen: set[str] = set()
    for folder, dirs, files in os.walk(root, followlinks=True):
        real = os.path.realpath(folder)
        if real in seen:  # a link loop
            dirs[:] = []
            continue
        seen.add(real)
        here = Path(folder)
        dirs[:] = sorted(d for d in dirs if not _skipped_folder(here / d))
        rel_dir = here.relative_to(root).as_posix()
        for name in files:
            if name.endswith(".gdextension") and not name.startswith("."):
                found.append(name if rel_dir == "." else rel_dir + "/" + name)
    return sorted(found)


def _error_line(output: str, rel: str) -> str:
    """Godot's first ERROR line that names res://<rel>, without the prefix."""
    for line in output.splitlines():
        text = line.strip()
        if text.startswith("ERROR:") and "res://" + rel in text:
            return text[len("ERROR:"):].strip()
    return ""


def parse_collector_output(raw: str, extensions: list[str]) -> ExtensionNames:
    """Read the collector's JSON. Raises ValueError when it is not what the
    collector writes."""
    data = json.loads(raw)
    if not isinstance(data, dict) or data.get("format") != COLLECTOR_FORMAT:
        raise ValueError("unknown format")
    names_in = data.get("names")
    failed_in = data.get("failed")
    if not isinstance(names_in, dict) or not isinstance(failed_in, dict):
        raise ValueError("missing names or failed")
    names: dict[str, list[str]] = {}
    for name, owners in names_in.items():
        if not isinstance(name, str) or not isinstance(owners, list):
            raise ValueError("bad entry")
        names[name] = sorted(str(owner) for owner in owners)
    failed: dict[str, str] = {}
    for path, reason in failed_in.items():
        rel = str(path)
        if rel.startswith("res://"):
            rel = rel[len("res://"):]
        failed[rel] = str(reason)
    # An extension the collector never mentions is one it was not asked about;
    # nothing to report for it.
    return ExtensionNames(names=names, failed={rel: failed[rel] for rel in extensions if rel in failed})


def collect_extension_names(
    root: Path,
    binary: str,
    env: Mapping[str, str],
    extensions: list[str] | None = None,
) -> ExtensionNames:
    """Run the collector with ``binary`` (the editor that exports) on ``root``.

    ``env`` is the caller's environment, before any key is added for the export
    (plus the shared editor's XDG_CACHE_HOME); SECRET_ENV_NAMES are removed too.
    Never raises for Godot's failures: every extension is reported as failed,
    with the reason.
    """
    root = Path(root)
    rels = project_extensions(root) if extensions is None else list(extensions)
    if not rels:
        return ExtensionNames()
    script = plugin_source_dir() / COLLECTOR_NAME

    def all_failed(reason: str) -> ExtensionNames:
        return ExtensionNames(failed={rel: reason for rel in rels})

    with tempfile.TemporaryDirectory(prefix="fortressgd-gdext-") as tmp:
        out = Path(tmp) / "names.json"
        # --log-file: Godot's own log goes here, not to the game's user://logs,
        # where each run would push out a log from playing the game.
        cmd = [binary, "--headless", "--log-file", str(Path(tmp) / "godot.log"), "--path", str(root)]
        cmd += ["--script", str(script), "--", str(out)]
        cmd += ["res://" + rel for rel in rels]
        output = ""
        try:
            proc = subprocess.run(
                cmd,
                cwd=tmp,
                env=collector_env(env),
                capture_output=True,
                text=True,
                timeout=COLLECT_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired:
            # The list is written before Godot shuts down: an extension that hangs
            # in its teardown leaves a complete one.
            missing = "Godot did not finish listing them in {0} s".format(COLLECT_TIMEOUT_SECONDS)
        except OSError as exc:
            return all_failed("cannot run {0}: {1}".format(binary, exc.strerror or exc))
        else:
            output = (proc.stderr or "") + "\n" + (proc.stdout or "")
            missing = "Godot did not list them (exit code {0})".format(proc.returncode)
        try:
            raw = out.read_text(encoding="utf-8")
        except OSError:
            return all_failed(missing)
        try:
            result = parse_collector_output(raw, rels)
        except ValueError:
            return all_failed("Godot's list of them cannot be read")
    for rel, reason in list(result.failed.items()):
        detail = _error_line(output, rel)
        if detail:
            result.failed[rel] = "{0}: {1}".format(reason, detail)
    return result


def extension_warning(failed: Mapping[str, str]) -> str:
    """The export warning for extensions whose names are not reserved."""
    listed = "; ".join("{0} ({1})".format(rel, reason) for rel, reason in sorted(failed.items()))
    return (
        "GDExtension names are not reserved for {0}: the editor could not list the "
        "names the extension registers, so a name your scripts declare that is also a "
        "member of one of its classes is renamed everywhere, bare uses of that member "
        "included; mark such names ## fortressgd:keep, or export where the extension's "
        "library loads".format(listed)
    )
