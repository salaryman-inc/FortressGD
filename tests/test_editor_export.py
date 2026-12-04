"""Editor exports under a real Godot: the plugin puts back every file it changes.

Runs when FORTRESSGD_GODOT_TESTS=1 and a Godot binary is found (CI's Godot job).
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.support import ROOT, base_env, run_fortressgd
from tests.test_shader_minify import EDITOR_PRESETS, _NeedsGodot

# A user function the mangler renames, with a BOM and CRLF line ends: the restore
# must give these bytes back exactly.
SCRIPT = (
    "﻿extends Node\r\n\r\n# strip this comment\r\nfunc _ready() -> void:\r\n"
    "\tmy_secret_attack()\r\n\r\n\r\nfunc my_secret_attack() -> void:\r\n\tpass\r\n"
).encode("utf-8")


class EditorExportRestoreTests(_NeedsGodot, unittest.TestCase):
    def _project(self, tmp: str, *, minify: bool, rewrite_scenes: bool = False) -> Path:
        project = Path(tmp) / "project"
        shutil.copytree(ROOT / "testdata" / "sample_project", project)
        self.assertEqual(run_fortressgd("init", cwd=project).returncode, 0)
        self.assertEqual(run_fortressgd("secret", "generate", cwd=project).returncode, 0)
        toml = project / ".fortressgd.toml"
        text = toml.read_text(encoding="utf-8").replace("dialect = true", "dialect = false")
        self.assertIn("mangle_scripts = true", text)
        if minify:
            text = text.replace("minify_shaders = false", "minify_shaders = true")
        if rewrite_scenes:
            text = text.replace("rewrite_scenes = false", "rewrite_scenes = true")
        toml.write_text(text, encoding="utf-8")
        (project / "export_presets.cfg").write_text(EDITOR_PRESETS, encoding="utf-8")
        (project / "player.gd").write_bytes(SCRIPT)
        (project / "build").mkdir()
        return project

    def _export(self, project: Path) -> str:
        godot = self._godot()
        env = base_env()
        env.pop("FORTRESSGD_CLI_EXPORT", None)
        subprocess.run([godot, "--headless", "--path", str(project), "--import"],
                       capture_output=True, text=True, timeout=300, env=env)
        proc = subprocess.run(
            [godot, "--headless", "--path", str(project), "--export-pack", "Linux", "build/game.pck"],
            capture_output=True, text=True, timeout=300, env=env,
        )
        return proc.stdout + proc.stderr

    def test_mangled_scripts_come_back_byte_for_byte(self) -> None:
        self._godot()
        with tempfile.TemporaryDirectory() as tmp:
            project = self._project(tmp, minify=False)
            log = self._export(project)
            self.assertTrue((project / "build" / "game.pck").is_file(), log)
            maps = list((project / ".fortressgd" / "maps").rglob("*.fortressgd.map.json"))
            self.assertEqual(len(maps), 1, log)
            self.assertIn("my_secret_attack", maps[0].read_text(encoding="utf-8"), "was the script mangled?")
            self.assertEqual((project / "player.gd").read_bytes(), SCRIPT)

    def test_an_abort_after_mangling_still_restores_the_scripts(self) -> None:
        # A shader that cannot be minified aborts the export after the scripts
        # were mangled on disk; the abort used to drop the backups.
        self._godot()
        with tempfile.TemporaryDirectory() as tmp:
            project = self._project(tmp, minify=True)
            (project / "broken.gdshader").write_text("shader_type canvas_item;\n/* never closed\n", encoding="utf-8")
            log = self._export(project)
            self.assertIn("cannot minify shader res://broken.gdshader", log)
            self.assertFalse((project / "build" / "game.pck").exists(), log)
            self.assertEqual((project / "player.gd").read_bytes(), SCRIPT)

    def test_rewrite_scenes_is_refused(self) -> None:
        # Only `fortressgd export` rewrites scenes (#34); mangling the scripts alone
        # would leave scenes pointing at the old names.
        self._godot()
        with tempfile.TemporaryDirectory() as tmp:
            project = self._project(tmp, minify=False, rewrite_scenes=True)
            log = self._export(project)
            self.assertIn("rewrite_scenes needs a CLI export", log)
            self.assertFalse((project / "build" / "game.pck").exists(), log)
            self.assertEqual((project / "player.gd").read_bytes(), SCRIPT)


if __name__ == "__main__":
    unittest.main()
