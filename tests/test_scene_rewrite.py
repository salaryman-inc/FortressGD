"""Scene rewrite (#34): fortressgd/core/scene_rewrite.py, export, verify and mangle-report.

The golden corpus in tests/scene_corpus holds the rewrite's output. With
FORTRESSGD_GODOT_TESTS=1 and a Godot binary, the corpus project also runs under
Godot before and after the rewrite and must print the same lines.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from fortressgd.core.mangle import MangleError
from fortressgd.core.kdf import secret_hash
from fortressgd.core.mangle import collect_user_identifiers, derive_mangle_key, mangle_scripts
from fortressgd.core.mangle_report import analyze_project
from fortressgd.core.scene_rewrite import (
    GODOT_FORMAT_NAMES,
    ResourceParseError,
    leaked_original_names,
    mangle_with_scenes,
    parse_resource_text,
    plan_scene_rewrite,
    project_scripts,
    resource_text_words,
    script_declarations,
    unescape,
)
from fortressgd.core.secret import read_secret_file
from fortressgd.core.templates import patchset_for_tag, template_filename, templates_cache_dir
from fortressgd.core.verify import VerifyError, find_source_map, renamed_names_from_map, verify_with_config
from tests.scene_corpus.regen import CORPUS, CORPUS_SECRET_HEX, expected, iter_cases, run_case
from tests.support import PKG, ROOT, base_env, run_fortressgd

PROJECT = CORPUS / "project" / "input"


class CorpusTests(unittest.TestCase):
    def test_corpus_has_cases(self) -> None:
        names = {case.name for case in iter_cases()}
        self.assertGreaterEqual(names, {"project", "godot46_saved", "unfollowable", "engine_names", "global_names",
                                        "autoload_node_path", "binary_resource", "compressed_binary"})

    def test_rewrite_matches_corpus(self) -> None:
        for case in iter_cases():
            with self.subTest(case=case.name):
                self.assertEqual(run_case(case / "input"), expected(case))

    def test_the_four_reference_kinds_are_renamed(self) -> None:
        """#34's acceptance sample: an editor-connected signal, an exported var set in
        a scene, an animation method track and an autoload, all renamed."""
        mapping = expected(CORPUS / "project")["mapping"]
        for name in ("took_damage", "_on_player_took_damage", "move_speed", "max_health", "strike", "wrap_up", "GameState"):
            self.assertIn(name, mapping)
        # Godot 4.6 saves animation libraries as `libraries/<name>` keys.
        saved = expected(CORPUS / "godot46_saved")["mapping"]
        for name in ("apply_hit", "armor", "got_hit", "on_got_hit", "max_hp"):
            self.assertIn(name, saved)

    def test_unfollowable_references_keep_their_names(self) -> None:
        mapping = expected(CORPUS / "unfollowable")["mapping"]
        self.assertEqual(set(mapping), {"spawn_rate", "high_score"})

    def test_rewritten_resources_hold_no_renamed_name(self) -> None:
        for case in iter_cases():
            result = expected(case)
            if not result["ok"]:
                continue
            for rel, text in result["files"].items():
                if rel.endswith(".gd"):
                    continue
                with self.subTest(case=case.name, file=rel):
                    self.assertEqual(leaked_original_names(rel, text.encode("utf-8"), result["mapping"]), [])

    def test_godot_runs_the_same_after_the_rewrite(self) -> None:
        if os.environ.get("FORTRESSGD_GODOT_TESTS") != "1":
            self.skipTest("set FORTRESSGD_GODOT_TESTS=1 to run the scene rewrite under Godot")
        from fortressgd.core.errors import UserError
        from fortressgd.core.export import find_godot_bin

        try:
            godot = find_godot_bin(os.environ)
        except UserError:
            self.skipTest("no Godot binary found (GODOT / FORTRESSGD_GODOT / PATH)")

        def run(project: Path) -> list[str]:
            shutil.rmtree(project / ".godot", ignore_errors=True)
            subprocess.run([godot, "--headless", "--path", str(project), "--import"],
                           capture_output=True, text=True, timeout=300)
            proc = subprocess.run([godot, "--headless", "--path", str(project), "--quit-after", "2000"],
                                  capture_output=True, text=True, timeout=300)
            self.assertNotIn("ERROR", proc.stdout + proc.stderr, proc.stdout + proc.stderr)
            return [line for line in proc.stdout.splitlines() if line and not line.startswith("Godot Engine")]

        cases = [case for case in iter_cases() if (case / "expected_run.txt").is_file()]
        self.assertGreaterEqual(len(cases), 2)
        for case in cases:
            with self.subTest(case=case.name), tempfile.TemporaryDirectory() as tmp:
                want = (case / "expected_run.txt").read_text(encoding="utf-8").splitlines()
                project = Path(tmp) / "project"
                shutil.copytree(case / "input", project)
                self.assertEqual(run(project), want, "before the rewrite")
                for rel, text in expected(case)["files"].items():
                    (project / rel).write_text(text, encoding="utf-8", newline="")
                self.assertEqual(run(project), want, "after the rewrite")


class ParserTests(unittest.TestCase):
    def test_sections_props_and_attributes(self) -> None:
        text = (
            '[gd_scene load_steps=2 format=3 uid="uid://x"]\n\n'
            '[ext_resource type="Script" path="res://a.gd" id="1"]\n\n'
            '[node name="A" type="Node" groups=["g", &"h"]]\n'
            'script = ExtResource("1")\n'
            '"quoted key" = 1\n'
            "; a comment\n"
            "multi = \"line one\nline \\\"two\\\"\"\n"
            "dict = {\n\"k\": [1, {\"x\": &\"y\"}]\n}\n"
        )
        sections = parse_resource_text(text)
        # The first, untagged section holds keys before any header (project.godot).
        self.assertEqual([s.tag for s in sections], ["", "gd_scene", "ext_resource", "node"])
        node = sections[3]
        self.assertEqual(node.attr_str("name"), "A")
        self.assertEqual([p.key for p in node.props], ["script", "quoted key", "multi", "dict"])
        self.assertTrue(node.props[1].quoted_key)
        multi = node.prop("multi")
        assert multi is not None
        self.assertEqual(unescape(multi.value[0].text), 'line one\nline "two"')

    def test_spans_point_into_the_text(self) -> None:
        text = '[node name="A" type="Node"]\nspeed = 1\n'
        prop = parse_resource_text(text)[1].props[0]
        self.assertEqual(text[prop.key_start:prop.key_end], "speed")

    def test_unterminated_string_is_a_parse_error(self) -> None:
        with self.assertRaises(ResourceParseError):
            parse_resource_text('[node name="A]\n')
        with self.assertRaises(ResourceParseError):
            parse_resource_text('[node name="A" type="Node"]\nx = "never closed\n')

    def test_non_ascii_letter_in_a_value(self) -> None:
        sections = parse_resource_text('[node name="A" type="Node"]\nx = caf\u00e9\n')
        self.assertEqual([t.text for t in sections[1].props[0].value], ["caf", "\u00e9"])

    def test_unescape(self) -> None:
        self.assertEqual(unescape(r"a\tbé\\"), "a\tbé\\")

    def test_text_words_skip_structure(self) -> None:
        words = resource_text_words('[node name="Main" type="Node" parent="."]\nspeed = NodePath("Label:text")\n')
        self.assertIn("Main", words)
        self.assertIn("speed", words)
        self.assertIn("Label", words)
        self.assertIn("text", words)
        # Section tags and attribute names are the format's, not the game's.
        self.assertNotIn("node", words)
        self.assertNotIn("parent", words)


class DeclarationTests(unittest.TestCase):
    def test_members_parent_and_class_name(self) -> None:
        source = (
            "@tool\nclass_name Hero\nextends \"res://base.gd\"\n\n"
            "signal hit(amount)\n@export var speed := 1.0\n@onready var label = $L\n"
            "static func make() -> Hero:\n\treturn null\nconst MAX = 3\nenum Mode { A, B }\n"
            "func _ready():\n\tvar local = 1\n\nclass Inner:\n\tvar inner_field = 2\n"
            "var long_one = [\n\t1,\n]\nfunc after():\n\tpass\n"
        )
        members, parent, class_name = script_declarations(source)
        self.assertEqual(class_name, "Hero")
        self.assertEqual(parent, ("path", "res://base.gd"))
        self.assertTrue({"hit", "speed", "label", "make", "MAX", "Mode", "_ready", "long_one", "after"} <= members)
        self.assertNotIn("local", members)
        self.assertNotIn("inner_field", members)

    def test_extends_a_class_name_or_engine_class(self) -> None:
        self.assertEqual(script_declarations("extends Hero\n")[1], ("class", "Hero"))


def _write(root: Path, files: dict[str, str | bytes]) -> Path:
    for rel, body in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(body, bytes):
            path.write_bytes(body)
        else:
            path.write_text(body, encoding="utf-8")
    return root


class PlanTests(unittest.TestCase):
    def _plan(self, files: dict[str, str | bytes]):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = _write(Path(tmp.name), files)
        return root, plan_scene_rewrite(root, project_scripts(root))

    def test_property_of_a_node_without_a_user_script_is_kept(self) -> None:
        _root, plan = self._plan({
            "a.gd": "extends Node\n@export var speed := 1\n",
            "main.tscn": '[gd_scene format=3]\n\n[node name="Main" type="Label"]\nspeed = 3\n',
        })
        self.assertIn("speed", plan.excluded)

    def test_property_of_a_scripted_node_is_followed(self) -> None:
        _root, plan = self._plan({
            "a.gd": "extends Node\n@export var speed := 1\n",
            "main.tscn": (
                '[gd_scene format=3]\n\n[ext_resource type="Script" path="res://a.gd" id="1"]\n\n'
                '[node name="Main" type="Node"]\nscript = ExtResource("1")\nspeed = 3\n'
            ),
        })
        self.assertNotIn("speed", plan.excluded)
        self.assertEqual([name for _s, _e, name in plan.occurrences["main.tscn"]], ["speed"])

    def test_a_name_in_a_string_value_is_kept(self) -> None:
        _root, plan = self._plan({
            "a.gd": "extends Node\nvar target := 1\n",
            "main.tscn": '[gd_scene format=3]\n\n[node name="Main" type="Label"]\ntext = "the target"\n',
        })
        self.assertIn("target", plan.excluded)

    def test_autoloads_are_candidates_and_section_tags_are_kept(self) -> None:
        _root, plan = self._plan({
            "state.gd": "extends Node\n",
            "project.godot": 'config_version=5\n\n[autoload]\n\nState="*res://state.gd"\n',
        })
        self.assertEqual(plan.autoloads, {"State"})
        self.assertIn("autoload", plan.excluded)

    def test_only_the_root_project_godot_declares_autoloads(self) -> None:
        _root, plan = self._plan({
            "state.gd": "extends Node\n",
            "old/project.godot": 'config_version=5\n\n[autoload]\n\nState="*res://state.gd"\n',
        })
        self.assertEqual(plan.autoloads, set())

    def test_node_paths_in_scripts_keep_their_names(self) -> None:
        _root, plan = self._plan({
            "a.gd": 'extends Node\nfunc _ready():\n\tprint($"/root/GameState", $Hud/Score, %Menu)\n',
        })
        for name in ("root", "GameState", "Hud", "Score", "Menu"):
            self.assertIn(name, plan.excluded)

    def test_compressed_binary_error_names_the_editor_setting(self) -> None:
        with self.assertRaises(MangleError) as ctx:
            self._plan({"a.gd": "extends Node\n", "level.scn": b"RSCC\x02\0\0\0junk"})
        self.assertIn("compress_binary_resources", str(ctx.exception))

    def test_format_names_are_always_kept(self) -> None:
        _root, plan = self._plan({"a.gd": "extends Node\nvar nodes := 1\n"})
        self.assertTrue(GODOT_FORMAT_NAMES <= set(plan.excluded))

    def test_fortressgd_addon_is_not_scanned(self) -> None:
        _root, plan = self._plan({
            "addons/fortressgd/x.tres": '[gd_resource format=3]\n\n[resource]\nmy_name = 1\n',
        })
        self.assertNotIn("my_name", plan.excluded)

    def test_unparseable_resource_fails(self) -> None:
        with self.assertRaises(MangleError) as ctx:
            self._plan({"bad.tscn": '[node name="A]\n'})
        self.assertIn("cannot parse bad.tscn", str(ctx.exception))

    def test_non_utf8_resource_fails(self) -> None:
        with self.assertRaises(MangleError):
            self._plan({"bad.tres": b'[gd_resource format=3]\n\n[resource]\ntext = "caf\xe9"\n'})

    def test_bom_is_kept_on_rewrite(self) -> None:
        root, _plan = self._plan({
            "a.gd": "extends Node\n@export var speed := 1\n",
            "main.tscn": "﻿" + (
                '[gd_scene format=3]\n\n[ext_resource type="Script" path="res://a.gd" id="1"]\n\n'
                '[node name="Main" type="Node"]\nscript = ExtResource("1")\nspeed = 3\n'
            ),
        })
        sources = {"a.gd": (root / "a.gd").read_text(encoding="utf-8")}
        _mangled, mapping, resources = mangle_with_scenes(root, sources, mangle_key=derive_mangle_key(b"k" * 32))
        before, after = resources["main.tscn"]
        self.assertEqual(before, (root / "main.tscn").read_bytes())
        self.assertTrue(after.startswith(b"\xef\xbb\xbf[gd_scene"))
        self.assertIn(mapping["speed"].encode("ascii") + b" = 3", after)


class LeakCheckTests(unittest.TestCase):
    def test_text_resource(self) -> None:
        body = b'[node name="Main" type="Node"]\nmove_speed = 2\ntext = "fine"\n'
        self.assertEqual(leaked_original_names("res://main.tscn", body, ["move_speed", "node", "fine_name"]), ["move_speed"])

    def test_binary_resource_strings(self) -> None:
        def string(text: bytes) -> bytes:
            return struct.pack("<I", len(text) + 1) + text + b"\0"

        body = b"RSRC" + b"\0" * 16 + string(b"move_speed") + string(b"names") + b"loose max_health bytes"
        leaked = leaked_original_names("main.scn", body, ["move_speed", "max_health", "names", "move"])
        # Only whole names inside a length-prefixed string count; format names never do.
        self.assertEqual(leaked, ["move_speed"])

    def test_names_deep_in_a_long_binary_string(self) -> None:
        text = b"extends Node\n" + b"#" * 20000 + b"\nfunc deep_name():\n\tpass\n"
        body = b"RSRC" + b"\0" * 16 + struct.pack("<I", len(text) + 1) + text + b"\0"
        self.assertEqual(leaked_original_names("a.res", body, ["deep_name", "other"]), ["deep_name"])

    def test_imported_assets_are_not_checked(self) -> None:
        from fortressgd.core.scene_rewrite import is_packed_resource

        self.assertFalse(is_packed_resource("res://.godot/imported/model.gltf-0123.scn"))
        self.assertTrue(is_packed_resource("res://.godot/exported/1/export-0123-main.scn"))
        self.assertTrue(is_packed_resource("res://levels/a.tres"))
        self.assertTrue(is_packed_resource("project.binary"))

    def test_project_godot_comments_are_not_names(self) -> None:
        body = b"; move_speed is set in player.tscn\nconfig_version=5\n"
        self.assertEqual(leaked_original_names("project.godot", body, ["move_speed"]), [])

    def test_compressed_binary_resource(self) -> None:
        self.assertEqual(leaked_original_names("a.scn", b"RSCC\x02junk", ["x"]), ["<compressed resource: cannot check>"])

    def test_project_binary(self) -> None:
        def ustr(text: bytes) -> bytes:
            return struct.pack("<I", len(text)) + text

        def entry(key: bytes, value: bytes) -> bytes:
            return ustr(key) + struct.pack("<I", len(value)) + value

        string_value = struct.pack("<II", 4, len(b"*res://state.gd")) + b"*res://state.gd" + b"\0"
        body = b"ECFG" + struct.pack("<I", 1) + entry(b"autoload/GameState", string_value)
        self.assertEqual(leaked_original_names("res://project.binary", body, ["GameState", "Other"]), ["GameState"])


class ExportTests(unittest.TestCase):
    """`fortressgd export` with rewrite_scenes, through the stub `godot` (tests/godot_stub.py)."""

    FILES = "main.tscn,player.tscn,boss.tscn,sword.tres,project.godot,main.gdc"

    def _project(self, tmp: str, *, rewrite: bool = True, mangle: bool = True) -> Path:
        root = Path(tmp) / "game"
        shutil.copytree(PROJECT, root)
        self.assertEqual(run_fortressgd("init", cwd=root).returncode, 0)
        toml = root / ".fortressgd.toml"
        text = toml.read_text(encoding="utf-8")
        text = text.replace('cache_dir = "~/.cache/fortressgd"', 'cache_dir = "{0}"'.format((root / "cache").as_posix()))
        text = text.replace("dialect = true", "dialect = false")
        if not mangle:
            text = text.replace("mangle_scripts = true", "mangle_scripts = false")
        if rewrite:
            text = text.replace("rewrite_scenes = false", "rewrite_scenes = true")
        toml.write_text(text, encoding="utf-8")
        (root / "export_presets.cfg").write_text(
            '[preset.0]\nname="Linux"\nplatform="Linux"\ncustom_features="fortressgd_production"\n'
            'export_path="build/game.x86_64"\n\n[preset.0.options]\n',
            encoding="utf-8",
        )
        self.assertEqual(run_fortressgd("secret", "generate", cwd=root).returncode, 0)
        secret = bytes.fromhex(read_secret_file(root / ".fortressgd.secret"))
        cache = templates_cache_dir(root / "cache")
        cache.mkdir(parents=True, exist_ok=True)
        name = template_filename("4.6.2", "linux", "x86_64", patchset_for_tag("4.6.2"), secret_hash(secret))
        (cache / name).write_bytes(b"stub-template")
        return root

    def _snapshot(self, root: Path) -> dict[str, bytes]:
        return {
            p.relative_to(root).as_posix(): p.read_bytes()
            for p in sorted(root.rglob("*"))
            if p.is_file() and p.suffix in (".gd", ".tscn", ".tres", ".godot")
            and not p.relative_to(root).as_posix().startswith(("addons/", ".fortressgd/"))
        }

    def _env(self, root: Path, log: Path, **extra: str) -> dict[str, str]:
        bindir = root.parent / "bin"
        bindir.mkdir(exist_ok=True)
        stub = bindir / "godot"
        stub.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "from pathlib import Path\n"
            "root = Path.cwd()\n"
            "seen = {{p.relative_to(root).as_posix(): p.read_text(encoding='utf-8')\n"
            "        for p in root.rglob('*') if p.is_file() and p.suffix in ('.gd', '.tscn', '.tres', '.godot')\n"
            "        and not p.relative_to(root).as_posix().startswith('addons/')}}\n"
            "Path({0!r}).write_text(json.dumps(seen), encoding='utf-8')\n"
            "sys.path.insert(0, {1!r})\n"
            "from tests.godot_stub import write_artifact\n"
            "write_artifact(sys.argv)\n".format(str(log), str(ROOT)),
            encoding="utf-8",
        )
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
        env = base_env()
        for key in ("FORTRESSGD_GODOT", "GODOT", "GODOT_BIN"):
            env.pop(key, None)
        env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
        env["FGD_STUB_FILES"] = self.FILES
        env["FGD_STUB_RESOURCES"] = "1"
        env.update(extra)
        return env

    def _export(self, root: Path, **extra: str) -> tuple[subprocess.CompletedProcess, dict]:
        log = root.parent / "seen.json"
        proc = run_fortressgd("export", "--preset", "Linux", cwd=root, env=self._env(root, log, **extra))
        seen = json.loads(log.read_text(encoding="utf-8")) if log.is_file() else {}
        return proc, seen

    def _map(self, root: Path) -> dict[str, str]:
        found = find_source_map(root, root / "build" / "game.x86_64")
        assert found is not None
        return json.loads(found.read_text(encoding="utf-8"))["identifiers"]

    def test_example_config_has_rewrite_scenes_off(self) -> None:
        self.assertIn("rewrite_scenes = false", (PKG / "fortressgd.example.toml").read_text(encoding="utf-8"))

    def test_export_rewrites_scenes_for_godots_run_and_restores_them(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            before = self._snapshot(root)
            proc, seen = self._export(root)
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertEqual(self._snapshot(root), before, "every file is put back byte for byte")
            mapping = self._map(root)
            self.assertTrue({"GameState", "move_speed", "took_damage", "strike"} <= set(mapping))
            for rel in ("main.tscn", "player.tscn", "boss.tscn", "sword.tres", "project.godot"):
                with self.subTest(file=rel):
                    self.assertNotEqual(seen[rel], before[rel].decode("utf-8"))
                    self.assertEqual(leaked_original_names(rel, seen[rel].encode("utf-8"), mapping), [])
            self.assertIn(mapping["GameState"] + '="*res://game_state.gd"', seen["project.godot"])
            # mangle-report agrees with the map export wrote.
            self.assertEqual(analyze_project(root, rewrite_scenes=True).renamed, sorted(mapping))

            ok = run_fortressgd("verify", "build/game.x86_64", cwd=root)
            self.assertEqual(ok.returncode, 0, ok.stderr + ok.stdout)
            bad_map = Path(tmp) / "bad.json"
            bad_map.write_text(json.dumps({"identifiers": {"Label": "_x", "health": "_y"}}), encoding="utf-8")
            bad = run_fortressgd("verify", "build/game.x86_64", "--map", str(bad_map), cwd=root)
            self.assertEqual(bad.returncode, 2, bad.stderr + bad.stdout)
            self.assertIn("renamed names still in packed scenes or resources", bad.stderr)
            self.assertIn("main.tscn: Label, health", bad.stderr)

    def test_a_stale_packed_scene_fails_the_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            before = self._snapshot(root)
            proc, _seen = self._export(root, FGD_STUB_STALE_DIR=str(PROJECT))
            self.assertEqual(proc.returncode, 2, proc.stderr + proc.stdout)
            self.assertIn("renamed names still in packed scenes or resources (rewrite_scenes)", proc.stderr)
            self.assertIn("main.tscn:", proc.stderr)
            self.assertEqual(self._snapshot(root), before)

    def test_without_verify_on_export_a_stale_scene_still_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            toml = root / ".fortressgd.toml"
            toml.write_text(
                toml.read_text(encoding="utf-8").replace("verify_on_export = true", "verify_on_export = false"),
                encoding="utf-8",
            )
            proc, _seen = self._export(root, FGD_STUB_STALE_DIR=str(PROJECT))
            self.assertEqual(proc.returncode, 1, proc.stderr + proc.stdout)
            self.assertIn("rewrite_scenes: renamed names are still in packed scenes or resources", proc.stderr)
            self.assertIn("main.tscn:", proc.stderr)

    def test_zip_export_is_refused_before_godot_runs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            presets = root / "export_presets.cfg"
            presets.write_text(presets.read_text(encoding="utf-8").replace("game.x86_64", "game.zip"), encoding="utf-8")
            before = self._snapshot(root)
            proc, seen = self._export(root)
            self.assertEqual(proc.returncode, 1, proc.stderr + proc.stdout)
            self.assertIn("rewrite_scenes does not support .zip exports", proc.stderr)
            self.assertEqual(seen, {}, "Godot must not run")
            self.assertEqual(self._snapshot(root), before)

    def test_gdextension_names_are_kept(self) -> None:
        # #85: the editor lists the names the extension registers (the stub plays
        # gdextension_names.gd) and the export keeps them; no warning.
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            (root / "bin").mkdir()
            (root / "bin" / "terrain.gdextension").write_text("[configuration]\n", encoding="utf-8")
            log = Path(tmp) / "collector.json"
            proc, _seen = self._export(
                root,
                FGD_STUB_GDEXT_NAMES=json.dumps({"strike": ["Terrain"], "Terrain": ["Terrain"]}),
                FGD_STUB_GDEXT_LOG=str(log),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertNotIn("GDExtension", proc.stdout + proc.stderr)
            mapping = self._map(root)
            self.assertNotIn("strike", mapping)
            self.assertIn("move_speed", mapping)
            collector = json.loads(log.read_text(encoding="utf-8"))
            self.assertIn("--script", collector["argv"])
            self.assertEqual(collector["argv"][-1], "res://bin/terrain.gdextension")
            for name in ("FORTRESSGD_SECRET", "GODOT_SCRIPT_ENCRYPTION_KEY", "FORTRESSGD_PACK_PARAMS"):
                self.assertNotIn(name, collector["env"])
            # The summary counts what mangle-report counts with the same names.
            report = analyze_project(root, rewrite_scenes=True, extension_names=["strike", "Terrain"])
            self.assertIn("{0} stay readable".format(len(report.kept)), proc.stdout)
            self.assertIn("strike", report.kept)

    def test_gdextension_names_are_kept_without_rewrite_scenes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp, rewrite=False)
            (root / "terrain.gdextension").write_text("[configuration]\n", encoding="utf-8")
            # gear is renamed in this branch unless an extension class has it.
            self.assertIn("gear", analyze_project(root).renamed)
            proc, _seen = self._export(root, FGD_STUB_GDEXT_NAMES=json.dumps({"gear": ["Terrain"]}))
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertNotIn("GDExtension", proc.stdout + proc.stderr)
            mapping = self._map(root)
            self.assertNotIn("gear", mapping)
            self.assertIn("damage_log", mapping)

    def test_a_gdextension_godot_cannot_load_is_warned_about(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            (root / "bin").mkdir()
            (root / "bin" / "terrain.gdextension").write_text("[configuration]\n", encoding="utf-8")
            proc, _seen = self._export(
                root, FGD_STUB_GDEXT_FAILED=json.dumps({"res://bin/terrain.gdextension": "failed"})
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertIn(
                "GDExtension names are not reserved for bin/terrain.gdextension (failed)", proc.stdout + proc.stderr
            )
            silent, _seen = self._export(root, FGD_STUB_GDEXT_SILENT="1")
            self.assertEqual(silent.returncode, 0, silent.stderr + silent.stdout)
            self.assertIn(
                "GDExtension names are not reserved for bin/terrain.gdextension (Godot did not list them",
                silent.stdout + silent.stderr,
            )

    def test_rewrite_scenes_needs_mangle_scripts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp, mangle=False)
            proc, seen = self._export(root)
            self.assertEqual(proc.returncode, 1, proc.stderr + proc.stdout)
            self.assertIn("rewrite_scenes needs mangle_scripts = true", proc.stderr)
            self.assertEqual(seen, {}, "Godot must not run")

    def test_without_rewrite_scenes_scene_names_are_kept(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp, rewrite=False)
            proc, seen = self._export(root)
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            mapping = self._map(root)
            self.assertNotIn("move_speed", mapping)
            self.assertNotIn("GameState", mapping)
            self.assertEqual(seen["main.tscn"], (PROJECT / "main.tscn").read_text(encoding="utf-8"))


class VerifyTests(unittest.TestCase):
    CFG = {"godot": "4.6.2", "production": {"mangle_scripts": True, "rewrite_scenes": True}}

    def test_missing_map_is_an_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "game.pck"
            artifact.write_bytes(b"x")
            with self.assertRaises(VerifyError) as ctx:
                verify_with_config(artifact, self.CFG, b"s" * 32, project_root=Path(tmp))
            self.assertIn("no source map for game.pck", str(ctx.exception))

    def test_find_source_map_takes_the_executables_map_for_a_sibling_pack(self) -> None:
        from fortressgd.core.mangle import source_map_path

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            exe_map = source_map_path(root, Path("build/game.x86_64"))
            exe_map.parent.mkdir(parents=True)
            exe_map.write_text(json.dumps({"identifiers": {"b": "_1", "a": "_2"}}), encoding="utf-8")
            found = find_source_map(root, Path("build/game.pck"))
            self.assertEqual(found, exe_map)
            assert found is not None
            self.assertEqual(renamed_names_from_map(found), ["a", "b"])
            self.assertIsNone(find_source_map(root, Path("build/other.pck")))

    def test_unreadable_map(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "m.json"
            path.write_text("{}", encoding="utf-8")
            with self.assertRaises(VerifyError):
                renamed_names_from_map(path)


class EngineMemberTests(unittest.TestCase):
    def test_engine_members_are_reserved(self) -> None:
        from fortressgd.core.mangle import reserved_names

        reserved = reserved_names()
        for name in ("velocity", "text", "position", "play", "body_entered", "NOTIFICATION_READY",
                     "OK", "smoothstep", "KEY_A", "Label", "ProjectSettings"):
            self.assertIn(name, reserved)

    def test_the_editor_mangler_reads_them_and_fails_closed(self) -> None:
        mangle_gd = (PKG / "plugin" / "addons" / "fortressgd" / "mangle.gd").read_text(encoding="utf-8")
        self.assertIn('"res://addons/fortressgd/engine_members.json"', mangle_gd)
        self.assertIn('not reserved.has("velocity")', mangle_gd)

    def test_the_list_covers_this_godots_api(self) -> None:
        if os.environ.get("FORTRESSGD_GODOT_TESTS") != "1":
            self.skipTest("set FORTRESSGD_GODOT_TESTS=1 to dump the engine API from Godot")
        from fortressgd.core.errors import UserError
        from fortressgd.core.export import find_godot_bin
        from tests.engine_members import ENGINE_MEMBERS, api_member_names

        try:
            godot = find_godot_bin(os.environ)
        except UserError:
            self.skipTest("no Godot binary found (GODOT / FORTRESSGD_GODOT / PATH)")
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([godot, "--headless", "--dump-extension-api"], cwd=tmp,
                           capture_output=True, text=True, timeout=300)
            api = json.loads((Path(tmp) / "extension_api.json").read_text(encoding="utf-8"))
        listed = set(json.loads(ENGINE_MEMBERS.read_text(encoding="utf-8"))["names"])
        missing = sorted(api_member_names(api) - listed)
        self.assertEqual(missing, [], "run tests/engine_members.py with this Godot's extension_api.json")


class MangleIntegrationTests(unittest.TestCase):
    def test_exports_are_candidates_only_when_asked(self) -> None:
        source = "extends Node\n@export var speed := 1\nvar other := 2\n"
        self.assertNotIn("speed", collect_user_identifiers(source))
        self.assertIn("speed", collect_user_identifiers(source, include_exports=True))

    def test_extra_candidates_are_renamed_where_scripts_use_them(self) -> None:
        sources = {"a.gd": "extends Node\nfunc _ready():\n\tState.go()\n"}
        mangled, mapping = mangle_scripts(sources, mangle_key="k" * 32, rename=True, extra={"State"})
        self.assertIn("State", mapping)
        self.assertIn(mapping["State"] + ".go()", mangled["a.gd"])


class PluginTests(unittest.TestCase):
    def test_editor_export_refuses_rewrite_scenes(self) -> None:
        text = (PKG / "plugin" / "addons" / "fortressgd" / "export_plugin.gd").read_text(encoding="utf-8")
        self.assertIn("rewrite_scenes needs a CLI export", text)
        schema = json.loads((PKG / "plugin" / "addons" / "fortressgd" / "schema.json").read_text(encoding="utf-8"))
        self.assertIn("rewrite_scenes", json.dumps(schema))


if __name__ == "__main__":
    unittest.main()
