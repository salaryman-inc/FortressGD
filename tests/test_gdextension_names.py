"""The names a project's GDExtensions register are kept by the mangler (#85).

tests/gdextension/ holds a minimal C GDExtension (probe.c, class FgdProbe) and a
project whose player.gd declares four names FgdProbe also has, while gadget.gd
extends FgdProbe and uses them by bare name. names.json is what
gdextension_names.gd reported for that project under Godot 4.6.2.

The unit tests run everywhere: the collector's output, a stub editor, and the
recorded names. GodotTests builds the extension and runs the project under a
real Godot when FORTRESSGD_GODOT_TESTS=1 (CI's Godot job).
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fortressgd.core import gdextension_names as gx
from fortressgd.core.gdextension_names import (
    ExtensionNames,
    collect_extension_names,
    collector_env,
    extension_warning,
    parse_collector_output,
    project_extensions,
)
from fortressgd.core.mangle import iter_gdscript_files, mangle_scripts
from fortressgd.core.mangle_report import ENGINE, EXTENSION, analyze_project, format_report
from fortressgd.core.paths import plugin_source_dir
from tests.support import ROOT, base_env, run_fortressgd

HERE = ROOT / "tests" / "gdextension"
PROJECT = HERE / "project"
RECORDED = json.loads((HERE / "names.json").read_text(encoding="utf-8"))
# The names player.gd declares that FgdProbe also has.
SHARED = ["PROBE_LIMIT", "probe_fired", "probe_level", "probe_ping"]
KEY = "ab" * 32


def _mangle(root: Path, exclude: set[str]) -> dict[str, str]:
    """Mangle root's scripts in place; returns the rename map."""
    sources = {p.relative_to(root).as_posix(): p.read_text(encoding="utf-8") for p in iter_gdscript_files(root)}
    out, mapping = mangle_scripts(sources, mangle_key=KEY, rename=True, exclude=exclude)
    for rel, text in out.items():
        (root / rel).write_text(text, encoding="utf-8")
    return mapping


def _fake_editor(directory: Path, body: str) -> Path:
    """An executable `godot` that runs body (Python) with argv and environ."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "godot"
    path.write_text("#!{0}\nimport json, os, sys, time\n{1}\n".format(sys.executable, body), encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


class CollectorOutputTests(unittest.TestCase):
    def test_recorded_output_parses(self) -> None:
        found = parse_collector_output(json.dumps(RECORDED), ["fgd_probe.gdextension"])
        self.assertEqual(found.failed, {})
        self.assertTrue(set(SHARED) <= set(found.names))
        self.assertEqual(found.names["probe_level"], ["FgdProbe"])
        # The class itself, its accessors, enum and enum values are all listed.
        for name in ("FgdProbe", "get_probe_level", "set_probe_level", "ProbeMode", "PROBE_FAST", "PROBE_SLOW"):
            self.assertIn(name, found.names)

    def test_failed_paths_lose_res_prefix_and_only_asked_ones_are_kept(self) -> None:
        raw = json.dumps({"format": 1, "names": {}, "failed": {"res://a.gdextension": "failed", "res://b.gdextension": "x"}})
        self.assertEqual(parse_collector_output(raw, ["a.gdextension"]).failed, {"a.gdextension": "failed"})

    def test_unknown_output_is_refused(self) -> None:
        for raw in ('{"format": 2, "names": {}, "failed": {}}', '{"format": 1}', "[]", '{"format": 1, "names": {"a": 1}, "failed": {}}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                parse_collector_output(raw, [])

    def test_project_extensions_are_the_ones_godot_scans(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "game"
            outside = Path(tmp) / "shared" / "steam"
            outside.mkdir(parents=True)
            (outside / "steam.gdextension").write_text("", encoding="utf-8")
            for rel in (
                "project.godot",
                "a.gdextension",
                "bin/b.gdextension",
                ".godot/c.gdextension",
                ".hidden/d.gdextension",
                "bin/.e.gdextension",
                # Godot skips a folder with a .gdignore, and another project.
                "tools/.gdignore",
                "tools/old.gdextension",
                "vendor/godot-cpp/test/project/project.godot",
                "vendor/godot-cpp/test/project/example.gdextension",
                "notes.txt",
            ):
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text("", encoding="utf-8")
            # A folder linked in from elsewhere is scanned, by its path in the project,
            # and a link back up the tree is not followed forever.
            (root / "addons").mkdir()
            os.symlink(outside, root / "addons" / "steam")
            os.symlink(root, root / "bin" / "loop")
            self.assertEqual(
                project_extensions(root), ["a.gdextension", "addons/steam/steam.gdextension", "bin/b.gdextension"]
            )
            mangle_gd = (plugin_source_dir() / "mangle.gd").read_text(encoding="utf-8")
            body = mangle_gd[mangle_gd.index("static func _walk_gdextensions"):]
            for rule in ('".gdignore"', '"project.godot"', 'begins_with(".")'):
                self.assertIn(rule, body, "mangle.gd gdextension_paths skips what the Python side skips")

    def test_collector_env_has_no_secret_or_key(self) -> None:
        env = collector_env({name: "x" for name in gx.SECRET_ENV_NAMES} | {"PATH": "/bin", "XDG_CACHE_HOME": "/c"})
        self.assertEqual(env, {"PATH": "/bin", "XDG_CACHE_HOME": "/c"})

    def test_warning_names_each_extension_and_reason(self) -> None:
        text = extension_warning({"b.gdextension": "failed", "a.gdextension": "not loaded"})
        self.assertIn("a.gdextension (not loaded); b.gdextension (failed)", text)
        self.assertIn("## fortressgd:keep", text)

    def test_the_plugin_ships_the_collector_and_mangle_gd_uses_it(self) -> None:
        collector = plugin_source_dir() / gx.COLLECTOR_NAME
        self.assertTrue(collector.is_file())
        text = collector.read_text(encoding="utf-8")
        self.assertIn("extends MainLoop", text, "a MainLoop runs no autoload of the project")
        self.assertIn("const FORMAT := {0}".format(gx.COLLECTOR_FORMAT), text)
        mangle_gd = (plugin_source_dir() / "mangle.gd").read_text(encoding="utf-8")
        self.assertIn('preload("res://addons/fortressgd/gdextension_names.gd")', mangle_gd)
        self.assertIn("FGDExtensionNames.collect(Array(extensions), false)", mangle_gd)


class CollectTests(unittest.TestCase):
    """collect_extension_names against stub editors."""

    def _project(self, tmp: str) -> Path:
        root = Path(tmp) / "game"
        shutil.copytree(PROJECT, root)
        return root

    def test_names_come_from_the_editor_without_secrets_in_its_environment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            log = Path(tmp) / "log.json"
            editor = _fake_editor(
                Path(tmp) / "bin",
                "json.dump({{'argv': sys.argv, 'env': sorted(os.environ)}}, open({0!r}, 'w'))\n"
                "open(sys.argv[sys.argv.index('--') + 1], 'w').write(json.dumps({1}))".format(
                    str(log), json.dumps(RECORDED)
                ),
            )
            env = dict(os.environ, **{name: "11" * 32 for name in gx.SECRET_ENV_NAMES})
            found = collect_extension_names(root, str(editor), env)
            self.assertEqual(found.failed, {})
            self.assertTrue(set(SHARED) <= set(found.names))
            seen = json.loads(log.read_text(encoding="utf-8"))
            argv = seen["argv"]
            self.assertEqual(argv[1], "--headless")
            self.assertEqual(argv[argv.index("--path") + 1], str(root))
            self.assertEqual(argv[argv.index("--script") + 1], str(plugin_source_dir() / gx.COLLECTOR_NAME))
            # Godot's log goes to the temporary folder, not to the game's user://logs.
            log_file = Path(argv[argv.index("--log-file") + 1])
            self.assertEqual(log_file.parent, Path(argv[argv.index("--") + 1]).parent)
            self.assertEqual(seen["argv"][-1], "res://fgd_probe.gdextension")
            for name in gx.SECRET_ENV_NAMES:
                self.assertNotIn(name, seen["env"])

    def test_a_project_without_extensions_runs_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(collect_extension_names(Path(tmp), "/nonexistent/godot", {}), ExtensionNames())

    def test_failures_are_reported_per_extension(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            cases = {
                "silent": ("sys.exit(3)", "Godot did not list them (exit code 3)"),
                "garbage": ("open(sys.argv[sys.argv.index('--') + 1], 'w').write('not json')", "cannot be read"),
                "load error": (
                    "sys.stderr.write(\"ERROR: GDExtension dynamic library not found: 'res://fgd_probe.gdextension'.\\n\")\n"
                    "open(sys.argv[sys.argv.index('--') + 1], 'w').write(json.dumps("
                    "{'format': 1, 'names': {}, 'failed': {'res://fgd_probe.gdextension': 'failed'}}))",
                    "failed: GDExtension dynamic library not found: 'res://fgd_probe.gdextension'.",
                ),
            }
            for label, (body, reason) in cases.items():
                with self.subTest(case=label):
                    editor = _fake_editor(Path(tmp) / label.replace(" ", "_"), body)
                    found = collect_extension_names(root, str(editor), dict(os.environ))
                    self.assertEqual(found.names, {})
                    self.assertEqual(list(found.failed), ["fgd_probe.gdextension"])
                    self.assertIn(reason, found.failed["fgd_probe.gdextension"])
            missing = collect_extension_names(root, str(Path(tmp) / "no-such-godot"), dict(os.environ))
            self.assertIn("cannot run", missing.failed["fgd_probe.gdextension"])

    def test_a_hung_editor_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            editor = _fake_editor(Path(tmp) / "bin", "time.sleep(30)")
            with mock.patch.object(gx, "COLLECT_TIMEOUT_SECONDS", 1):
                found = collect_extension_names(root, str(editor), dict(os.environ))
            self.assertIn("did not finish", found.failed["fgd_probe.gdextension"])

    def test_a_list_written_before_a_hang_counts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            editor = _fake_editor(
                Path(tmp) / "bin",
                "open(sys.argv[sys.argv.index('--') + 1], 'w').write(json.dumps({0}))\n"
                "time.sleep(30)".format(json.dumps(RECORDED)),
            )
            with mock.patch.object(gx, "COLLECT_TIMEOUT_SECONDS", 2):
                found = collect_extension_names(root, str(editor), dict(os.environ))
            self.assertEqual(found.failed, {})
            self.assertIn("probe_level", found.names)


class RecordedNamesTests(unittest.TestCase):
    """The mangler with the names Godot 4.6.2 reported for the probe (names.json)."""

    def test_reserved_names_are_not_renamed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kept_root = Path(tmp) / "kept"
            shutil.copytree(PROJECT, kept_root)
            mapping = _mangle(kept_root, set(RECORDED["names"]))
            self.assertEqual([name for name in SHARED if name in mapping], [])
            gadget = (kept_root / "gadget.gd").read_text(encoding="utf-8")
            for name in SHARED:
                self.assertIn(name, gadget)
            # Without them the shared names are renamed, gadget.gd's bare uses too.
            bare_root = Path(tmp) / "bare"
            shutil.copytree(PROJECT, bare_root)
            bare = _mangle(bare_root, set())
            self.assertEqual(sorted(name for name in SHARED if name in bare), SHARED)

    def test_mangle_report_lists_them(self) -> None:
        report = analyze_project(PROJECT, extension_names=RECORDED["names"])
        by_reason = report.by_reason()
        self.assertEqual(sorted(by_reason[EXTENSION]), SHARED)
        self.assertEqual(by_reason[EXTENSION]["probe_level"], ["player.gd"])
        self.assertNotIn("probe_level", report.renamed)
        self.assertEqual(by_reason[ENGINE], {})
        without = analyze_project(PROJECT, extensions_failed={"fgd_probe.gdextension": "failed"})
        self.assertTrue(set(SHARED) <= set(without.renamed))
        self.assertIn("note: names from fgd_probe.gdextension are not listed (failed)", format_report(without))
        self.assertEqual(json.loads(without.to_json())["extensions_failed"], {"fgd_probe.gdextension": "failed"})


class MangleReportCliTests(unittest.TestCase):
    def _env(self, **extra: str) -> dict[str, str]:
        env = base_env()
        for key in ("FORTRESSGD_GODOT", "GODOT", "GODOT_BIN"):
            env.pop(key, None)
        env["PATH"] = os.pathsep.join(
            p
            for p in env.get("PATH", "").split(os.pathsep)
            if not (shutil.which("godot", path=p) or shutil.which("godot4", path=p))
        )
        env.update(extra)
        return env

    def test_the_report_asks_godot_for_the_names(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "game"
            shutil.copytree(PROJECT, root)
            editor = _fake_editor(
                Path(tmp) / "bin",
                "open(sys.argv[sys.argv.index('--') + 1], 'w').write(json.dumps({0}))".format(json.dumps(RECORDED)),
            )
            proc = run_fortressgd("mangle-report", "--json", cwd=root, env=self._env(GODOT=str(editor)))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(sorted(n for n, reasons in data["kept"].items() if EXTENSION in reasons), SHARED)
            self.assertEqual(data["extensions_failed"], {})

    def test_without_godot_the_report_says_so(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "game"
            shutil.copytree(PROJECT, root)
            proc = run_fortressgd("mangle-report", cwd=root, env=self._env())
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("note: names from fgd_probe.gdextension are not listed (no Godot editor found", proc.stdout)

    def test_no_godot_runs_no_editor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "game"
            shutil.copytree(PROJECT, root)
            marker = Path(tmp) / "ran"
            editor = _fake_editor(Path(tmp) / "bin", "open({0!r}, 'w').write('ran')".format(str(marker)))
            proc = run_fortressgd("mangle-report", "--no-godot", cwd=root, env=self._env(GODOT=str(editor)))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertFalse(marker.exists(), "Godot must not run")
            self.assertIn("note: names from fgd_probe.gdextension are not listed (--no-godot)", proc.stdout)


class GodotTests(unittest.TestCase):
    """Builds probe.c and runs the project under a real Godot editor."""

    def setUp(self) -> None:
        if os.environ.get("FORTRESSGD_GODOT_TESTS") != "1":
            self.skipTest("set FORTRESSGD_GODOT_TESTS=1 to build and load a GDExtension under Godot")
        from fortressgd.core.errors import UserError
        from fortressgd.core.export import find_godot_bin

        try:
            self.godot = find_godot_bin(os.environ)
        except UserError:
            self.skipTest("no Godot binary found (GODOT / FORTRESSGD_GODOT / PATH)")
        cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
        if cc is None:
            self.skipTest("no C compiler (cc, gcc or clang)")
        self.cc = cc
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        # The editor's own header, so the probe builds against the Godot under test.
        header_dir = self.tmp / "header"
        header_dir.mkdir()
        dump = subprocess.run(
            [self.godot, "--headless", "--dump-gdextension-interface"],
            cwd=header_dir, capture_output=True, text=True, timeout=120,
        )
        self.assertTrue((header_dir / "gdextension_interface.h").is_file(), dump.stdout + dump.stderr)
        self.library = self.tmp / "libfgdprobe.so"
        build = subprocess.run(
            [cc, "-std=c11", "-O2", "-fPIC", "-shared", "-fvisibility=hidden", "-I", str(header_dir),
             "-o", str(self.library), str(HERE / "probe.c")],
            capture_output=True, text=True,
        )
        self.assertEqual(build.returncode, 0, build.stderr)

    def _project(self, name: str, *, loaded_at_startup: bool = True) -> Path:
        root = self.tmp / name
        shutil.copytree(PROJECT, root)
        (root / "bin").mkdir()
        shutil.copy2(self.library, root / "bin" / "libfgdprobe.so")
        if loaded_at_startup:
            # What the editor writes once it has seen the extension. Without it the
            # editor loads the extension mid-run, and Godot 4.6.2 and 4.7.2
            # headless editors crash once it registers a class.
            (root / ".godot").mkdir()
            (root / ".godot" / "extension_list.cfg").write_text("res://fgd_probe.gdextension\n", encoding="utf-8")
        return root

    def _run(self, root: Path, script: str = "res://main.gd") -> subprocess.CompletedProcess:
        # --quit-after: a mangled script that fails to load never reaches quit().
        return subprocess.run(
            [self.godot, "--headless", "--path", str(root), "--script", script, "--quit-after", "600"],
            capture_output=True, text=True, timeout=300,
        )

    @staticmethod
    def _lines(proc: subprocess.CompletedProcess) -> list[str]:
        return [line for line in proc.stdout.splitlines() if line.startswith(("player ", "gadget "))]

    def test_the_collector_lists_what_godot_reported(self) -> None:
        # A project never opened in the editor: the collector loads the extension.
        root = self._project("fresh", loaded_at_startup=False)
        before = sorted(p.relative_to(root).as_posix() for p in root.rglob("*"))
        found = collect_extension_names(root, self.godot, dict(os.environ))
        self.assertEqual(found.failed, {})
        self.assertEqual(found.names, RECORDED["names"])
        self.assertEqual(sorted(p.relative_to(root).as_posix() for p in root.rglob("*")), before, "nothing written")

    def test_an_extension_without_a_library_here_is_reported(self) -> None:
        root = self._project("broken")
        (root / "other.gdextension").write_text(
            '[configuration]\nentry_symbol = "other_init"\ncompatibility_minimum = "4.5"\n\n'
            '[libraries]\nwindows.x86_64 = "res://bin/other.dll"\n',
            encoding="utf-8",
        )
        found = collect_extension_names(root, self.godot, dict(os.environ))
        self.assertEqual(list(found.failed), ["other.gdextension"])
        self.assertTrue(found.failed["other.gdextension"].startswith("failed"), found.failed)
        self.assertIn("probe_level", found.names)

    def test_the_mangled_project_runs_when_the_names_are_kept(self) -> None:
        original = self._lines(self._run(self._project("original")))
        self.assertEqual(
            original, ["player ping=102 heard=1", "gadget level=5 ping=42 limit=8 heard=1"], "the probe works"
        )
        kept = self._project("kept")
        found = collect_extension_names(kept, self.godot, dict(os.environ))
        self.assertEqual(found.failed, {})
        mapping = _mangle(kept, set(found.names))
        self.assertTrue({"heard", "_count"} <= set(mapping), "the project's own names are renamed")
        self.assertEqual(self._lines(self._run(kept)), original)
        # Renaming the shared names breaks gadget.gd: the test can fail.
        renamed = self._project("renamed")
        _mangle(renamed, set())
        self.assertNotEqual(self._lines(self._run(renamed)), original)

    def test_the_plugin_finds_the_extensions_python_finds(self) -> None:
        # Linked folders, one linking back up, two links to one folder, and the
        # folders Godot skips: mangle.gd gdextension_paths lists what
        # project_extensions lists.
        root = self._project("walk")
        shared = self.tmp / "shared"
        (shared / "steam" / "sub").mkdir(parents=True)
        (shared / "steam" / "steam.gdextension").write_text("", encoding="utf-8")
        (shared / "steam" / "sub" / "deep.gdextension").write_text("", encoding="utf-8")
        os.symlink("../..", shared / "steam" / "sub" / "up")
        os.symlink(shared / "steam", root / "steam_a")
        os.symlink(shared / "steam", root / "steam_b")
        for rel in ("tools/.gdignore", "tools/old.gdextension", "vendor/project.godot", "vendor/x.gdextension"):
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text("", encoding="utf-8")
        (root / "list.gd").write_text(
            "extends SceneTree\n\n\nfunc _init() -> void:\n"
            '\tprint("FGD_PATHS " + JSON.stringify(Array(preload("res://addons/fortressgd/mangle.gd").gdextension_paths())))\n'
            "\tquit()\n",
            encoding="utf-8",
        )
        init = run_fortressgd("init", cwd=root)
        self.assertEqual(init.returncode, 0, init.stderr)
        proc = self._run(root, "res://list.gd")
        lines = [line for line in proc.stdout.splitlines() if line.startswith("FGD_PATHS ")]
        self.assertEqual(len(lines), 1, proc.stdout + proc.stderr)
        listed = [path[len("res://"):] for path in json.loads(lines[0][len("FGD_PATHS "):])]
        python = project_extensions(root)
        self.assertIn("fgd_probe.gdextension", python)
        self.assertNotIn("tools/old.gdextension", python)
        self.assertNotIn("vendor/x.gdextension", python)
        self.assertEqual(len(listed), len(set(listed)), listed)
        self.assertLessEqual(len(listed), len(python) + 2, listed)
        # Each folder reached through a link is listed under one of the links.
        real = {os.path.realpath(root / rel) for rel in listed}
        self.assertEqual(real, {os.path.realpath(root / rel) for rel in python})

    def test_the_editor_plugin_keeps_them_too(self) -> None:
        root = self._project("plugin")
        init = run_fortressgd("init", cwd=root)
        self.assertEqual(init.returncode, 0, init.stderr)
        (root / "addons" / "fgdtest").mkdir()
        shutil.copy2(ROOT / "tests" / "gd" / "run_gdextension_mangle.gd", root / "addons" / "fgdtest" / "driver.gd")
        # One the editor did not load: its names cannot be listed, so a warning.
        (root / "other.gdextension").write_text(
            '[configuration]\nentry_symbol = "other_init"\ncompatibility_minimum = "4.5"\n\n'
            '[libraries]\nwindows.x86_64 = "res://bin/other.dll"\n',
            encoding="utf-8",
        )
        # One Godot does not scan (a .gdignore folder): neither listed nor warned about.
        (root / "tools").mkdir()
        (root / "tools" / ".gdignore").write_text("", encoding="utf-8")
        shutil.copy2(root / "other.gdextension", root / "tools" / "old.gdextension")
        original = self._lines(self._run(root))
        proc = self._run(root, "res://addons/fgdtest/driver.gd")
        out = proc.stdout + proc.stderr
        names = [line for line in proc.stdout.splitlines() if line.startswith("FGD_NAMES ")]
        self.assertEqual(len(names), 1, out)
        self.assertEqual(
            json.loads(names[0][len("FGD_NAMES "):]),
            {"names": RECORDED["names"], "failed": {"res://other.gdextension": "not loaded"}},
        )
        self.assertIn("GDExtension names are not reserved for res://other.gdextension (not loaded)", out)
        self.assertNotIn("old.gdextension", out)
        mappings = [line for line in proc.stdout.splitlines() if line.startswith("FGD_MAPPING ")]
        self.assertEqual(len(mappings), 1, out)
        renamed = json.loads(mappings[0][len("FGD_MAPPING "):])
        self.assertTrue({"heard", "_count"} <= set(renamed), renamed)
        self.assertEqual([name for name in SHARED if name in renamed], [])
        self.assertEqual(self._lines(self._run(root)), original)


if __name__ == "__main__":
    unittest.main()
