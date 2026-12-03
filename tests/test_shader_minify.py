"""Shader minifier (#32): core/shader_minify.py, its GDScript twin, and export.

The golden corpus in tests/shader_corpus holds both minifiers to the same
output. The GDScript side runs under a real Godot when FORTRESSGD_GODOT_TESTS=1
and a Godot binary is found (CI's godot-tests job).
"""

from __future__ import annotations

import json
import os
import random
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from fortressgd.core.filters import shader_has_comments
from fortressgd.core.kdf import secret_hash
from fortressgd.core.secret import read_secret_file
from fortressgd.core.shader_minify import (
    ShaderMinifyError,
    iter_shader_files,
    minify_shader,
    strip_comments,
    tokenize,
)
from fortressgd.core.templates import patchset_for_tag, template_filename, templates_cache_dir
from tests.shader_corpus.regen import CORPUS, expected, iter_inputs, run_python
from tests.support import PKG, ROOT, base_env, run_fortressgd, write_godot_stub

RESULT_PREFIX = "FGD_SHADER "
SHADER_GD = PKG / "plugin" / "addons" / "fortressgd" / "shader_minify.gd"


def _code_tokens(text: str) -> list[list[str]]:
    """Tokens per non-directive line of comment-free text, empty lines dropped:
    what the minifier must keep exactly."""
    out = []
    in_directive = False
    for line in strip_comments(text).split("\n"):
        if in_directive or line.lstrip(" \t").startswith("#"):
            in_directive = line.endswith("\\")
            continue
        tokens = tokenize(line)
        if tokens:
            out.append(tokens)
    return out


class TokenizerTests(unittest.TestCase):
    def test_tokens_cover_every_non_space_character(self) -> None:
        line = 'a- -1 x<<=1 1e+5f .5 a.b "s t" @@> $ \\'
        tokens = tokenize(line)
        self.assertEqual("".join(tokens).replace('"st"', '"s t"'), "".join(line.split()).replace('"st"', '"s t"'))
        self.assertEqual(
            tokens,
            ["a", "-", "-", "1", "x", "<<=", "1", "1e+5f", ".5", "a", ".", "b", '"s t"', "@@>", "$", "\\"],
        )

    def test_numbers_glue_like_c_preprocessing_numbers(self) -> None:
        # A superset of what Godot reads as one number, so no needed space is lost.
        for text in ("1.0", "1e-5", "2.0E+3", "0x1Fu", "1.5f", ".25", "3u", "1.0.x", "1abc"):
            with self.subTest(text=text):
                self.assertEqual(tokenize(text), [text])


class MinifyRuleTests(unittest.TestCase):
    def test_keeps_spaces_godot_needs(self) -> None:
        self.assertEqual(minify_shader("int b = a - -1;\n"), "int b=a- -1;\n")
        self.assertEqual(minify_shader("int b = a + +1;\n"), "int b=a+ +1;\n")
        self.assertEqual(minify_shader("int b = a++ + ++c;\n"), "int b=a+++ ++c;\n")
        self.assertEqual(minify_shader("bool b = a < <1;\n"), "bool b=a< <1;\n")
        self.assertEqual(minify_shader("float k = a / *p;\n"), "float k=a/ *p;\n")
        self.assertEqual(minify_shader("float x = 1.0 / .5;\n"), "float x=1.0/.5;\n")
        self.assertEqual(minify_shader("return x;\n"), "return x;\n")

    def test_comments_follow_godots_comment_remover(self) -> None:
        # A block comment leaves only its newlines, so it does not separate tokens.
        self.assertEqual(strip_comments("a/**/b"), "ab")
        self.assertEqual(strip_comments("a/*\n\n*/b"), "a\n\nb")
        self.assertEqual(strip_comments("a // x\nb"), "a \nb")
        self.assertEqual(strip_comments("a // x"), "a ")
        # Quoted text is not a comment, and quotes toggle across lines.
        self.assertEqual(strip_comments('#include "res://a//b"'), '#include "res://a//b"')
        self.assertEqual(strip_comments('"\n// kept\n"'), '"\n// kept\n"')
        with self.assertRaisesRegex(ShaderMinifyError, "line 2: unterminated /\\* comment"):
            strip_comments("a\n/* open")
        with self.assertRaisesRegex(ShaderMinifyError, "line 1: \\*/ without a matching /\\*"):
            strip_comments("a */")

    def test_line_breaks_stay_so_macros_expand_per_line_as_before(self) -> None:
        # Godot expands macros one line at a time, at most 50 passes per line.
        src = "#define K 2.0\n" + "".join("float v{0} = K * K;\n".format(i) for i in range(60))
        out = minify_shader(src)
        self.assertEqual(out.count("\n"), 61)
        self.assertTrue(all(line.count("K") == 2 for line in out.splitlines()[1:]))

    def test_directives_are_kept_as_written(self) -> None:
        self.assertEqual(minify_shader("  #define A (x)   \n"), "#define A (x)\n")
        self.assertEqual(minify_shader("#define A(x)  x  +  1\n"), "#define A(x)  x  +  1\n")
        self.assertEqual(
            minify_shader('#include "res://my  file.gdshaderinc"\n'),
            '#include "res://my  file.gdshaderinc"\n',
        )
        self.assertEqual(minify_shader("#endif // GUARD\n"), "#endif\n")

    def test_continuations(self) -> None:
        src = "#define W \\\n    (1.0 + \\\n  2.0)\nfloat x = W;\n"
        self.assertEqual(minify_shader(src), "#define W \\\n    (1.0 + \\\n  2.0)\nfloat x=W;\n")
        # A blank line ending a continuation stays, or the next line would join it.
        self.assertEqual(minify_shader("#define A 1 \\\n\nfloat x;\n"), "#define A 1 \\\n\nfloat x;\n")
        # "\" then a space is not a continuation in Godot; trimming must not make it one.
        self.assertEqual(minify_shader("#define A 1 \\ \nfloat x;\n"), "#define A 1 \\ \nfloat x;\n")
        self.assertEqual(minify_shader("#define A 1 \\\r\nfloat x;\n"), "#define A 1 \\\r\nfloat x;\n")

    def test_crlf_bom_and_blank_input(self) -> None:
        self.assertEqual(minify_shader("a = 1;\r\n\r\nb = 2;\r\n"), "a=1;\nb=2;\n")
        self.assertEqual(minify_shader("#define A 1\r\n"), "#define A 1\n")
        self.assertEqual(minify_shader("\ufeff#define A (x)\n"), "\ufeff#define A (x)\n")
        self.assertEqual(minify_shader(""), "")
        self.assertEqual(minify_shader("// only a comment\n\n"), "")

    def test_output_has_no_comments_and_is_stable(self) -> None:
        for path in iter_inputs():
            result = run_python(path)
            if not result["ok"]:
                continue
            with self.subTest(case=path.name):
                text = result["text"]
                self.assertFalse(shader_has_comments(text))
                self.assertEqual(minify_shader(text), text)
                self.assertEqual(_code_tokens(text), _code_tokens(path.read_bytes().decode("utf-8")))

    def test_random_code_round_trips_through_the_tokenizer(self) -> None:
        pieces = [
            "a", "b1", "_c", "1", "2.0", ".5", "1e-3", "0x1Fu", "+", "-", "*", "/", "%", "<", ">", "=",
            "!", "&", "|", "^", "~", "?", ":", ";", ",", ".", "(", ")", "[", "]", "{", "}", "@", "#",
            "++", "--", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "+=", "-=", "<<=", '"s"',
        ]
        rng = random.Random(32)
        for _ in range(2000):
            line = "".join(rng.choice(pieces) + rng.choice(["", " ", "  ", "\t"]) for _ in range(12))
            line = "x " + line.replace("//", "/ /").replace("/*", "/ *").replace("*/", "* /")
            tokens = tokenize(line)
            out = minify_shader(line)
            self.assertEqual(tokenize(out.rstrip("\n")), tokens, line)


class CorpusTests(unittest.TestCase):
    def test_corpus_has_cases(self) -> None:
        names = {p.name for p in iter_inputs()}
        self.assertGreaterEqual(len(names), 8)
        self.assertIn("noise.gdshaderinc", names)
        self.assertIn("unterminated_comment.gdshader", names)

    def test_python_minifier_matches_corpus(self) -> None:
        for path in iter_inputs():
            with self.subTest(case=path.name):
                self.assertEqual(run_python(path), expected(path))

    def test_gdscript_minifier_matches_corpus(self) -> None:
        if os.environ.get("FORTRESSGD_GODOT_TESTS") != "1":
            self.skipTest("set FORTRESSGD_GODOT_TESTS=1 to run the GDScript minifier under Godot")
        from fortressgd.core.errors import UserError
        from fortressgd.core.export import find_godot_bin

        try:
            godot = find_godot_bin(os.environ)
        except UserError:
            self.skipTest("no Godot binary found (GODOT / FORTRESSGD_GODOT / PATH)")
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "project"
            write_godot_stub(project)
            init = run_fortressgd("init", cwd=project)
            self.assertEqual(init.returncode, 0, init.stderr)
            shutil.copy2(ROOT / "tests" / "gd" / "run_shader_corpus.gd", project / "run_shader_corpus.gd")
            proc = subprocess.run(
                [godot, "--headless", "--path", str(project), "--script", "res://run_shader_corpus.gd",
                 "--", str(CORPUS)],
                capture_output=True, text=True, timeout=300,
            )
            results = {}
            for line in proc.stdout.splitlines():
                if line.startswith(RESULT_PREFIX):
                    payload = json.loads(line[len(RESULT_PREFIX):])
                    results[payload.pop("case")] = payload
            self.assertEqual(sorted(results), sorted(p.name for p in iter_inputs()), proc.stdout + proc.stderr)
            for path in iter_inputs():
                with self.subTest(case=path.name):
                    self.assertEqual(results[path.name], expected(path))


# Corpus shaders that are valid Godot code, compiled before and after minifying.
# canvas_tint includes noise.gdshaderinc from res://shaders/lib/.
COMPILE_CASES = ("canvas_tint.gdshader", "directives_and_crlf.gdshader", "operators.gdshader")
INCLUDE_CASE = ("noise.gdshaderinc", "shaders/lib/noise.gdshaderinc")
COMPILE_PREFIX = "FGD_COMPILE "
COMPILE_FAILED = "Shader compilation failed"


class _NeedsGodot:
    def _godot(self) -> str:
        if os.environ.get("FORTRESSGD_GODOT_TESTS") != "1":
            self.skipTest("set FORTRESSGD_GODOT_TESTS=1 to compile shaders under Godot")
        from fortressgd.core.errors import UserError
        from fortressgd.core.export import find_godot_bin

        try:
            return find_godot_bin(os.environ)
        except UserError:
            self.skipTest("no Godot binary found (GODOT / FORTRESSGD_GODOT / PATH)")


class GodotCompileTests(_NeedsGodot, unittest.TestCase):
    """The acceptance test of #32 under a real Godot: minified shaders compile, and
    to the same uniforms (names, types, hints) as the originals."""

    def _compile(self, godot: str, files: dict[str, str]) -> tuple[dict, str]:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            write_godot_stub(project)
            shutil.copy2(ROOT / "tests" / "gd" / "compile_shaders.gd", project / "compile_shaders.gd")
            for rel, text in files.items():
                (project / rel).parent.mkdir(parents=True, exist_ok=True)
                (project / rel).write_bytes(text.encode("utf-8"))
            proc = subprocess.run(
                [godot, "--headless", "--path", str(project), "--script", "res://compile_shaders.gd"],
                capture_output=True, text=True, timeout=300,
            )
        results = {}
        for line in proc.stdout.splitlines():
            if line.startswith(COMPILE_PREFIX):
                payload = json.loads(line[len(COMPILE_PREFIX):])
                results[payload.pop("case")] = payload
        return results, proc.stdout + proc.stderr

    def _files(self, transform) -> dict[str, str]:
        files = {"cases/" + name: transform((CORPUS / name).read_bytes().decode("utf-8")) for name in COMPILE_CASES}
        files[INCLUDE_CASE[1]] = transform((CORPUS / INCLUDE_CASE[0]).read_bytes().decode("utf-8"))
        return files

    def test_minified_shaders_compile_to_the_same_uniforms(self) -> None:
        godot = self._godot()
        original, original_log = self._compile(godot, self._files(lambda text: text))
        minified, minified_log = self._compile(godot, self._files(minify_shader))
        self.assertNotIn(COMPILE_FAILED, original_log)
        self.assertNotIn(COMPILE_FAILED, minified_log)
        self.assertEqual(sorted(original), sorted(COMPILE_CASES), original_log)
        for name in COMPILE_CASES:
            with self.subTest(case=name):
                self.assertTrue(original[name]["uniforms"], "no uniforms: did {0} compile?".format(name))
                self.assertEqual(minified[name], original[name])

    def test_the_check_sees_a_compile_error(self) -> None:
        godot = self._godot()
        broken = "shader_type spatial;\nuniform float a = 1.0;\nvoid fragment() { ALBEDO = vec3(a) * ; }\n"
        _results, log = self._compile(godot, {"cases/broken.gdshader": broken})
        self.assertIn(COMPILE_FAILED, log)


EDITOR_PRESETS = """[preset.0]

name="Linux"
platform="Linux"
runnable=true
custom_features="fortressgd_production"
export_filter="all_resources"
include_filter=""
exclude_filter=""
export_path="build/game.x86_64"
encrypt_pck=false
encrypt_directory=false

[preset.0.options]
binary_format/embed_pck=false
"""


class GodotEditorExportTests(_NeedsGodot, unittest.TestCase):
    """The plugin's path under a real editor: an export run without the CLI packs
    the minified shaders (add_file) and leaves the sources alone."""

    def test_editor_export_packs_minified_shaders(self) -> None:
        godot = self._godot()
        tint = (CORPUS / "canvas_tint.gdshader").read_bytes()
        noise = (CORPUS / "noise.gdshaderinc").read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "project"
            shutil.copytree(ROOT / "testdata" / "sample_project", project)
            self.assertEqual(run_fortressgd("init", cwd=project).returncode, 0)
            toml = project / ".fortressgd.toml"
            text = toml.read_text(encoding="utf-8")
            text = text.replace("minify_shaders = false", "minify_shaders = true")
            # Shaders only: mangling needs a secret, and the stock editor has no dialect.
            text = text.replace("mangle_scripts = true", "mangle_scripts = false").replace("dialect = true", "dialect = false")
            toml.write_text(text, encoding="utf-8")
            (project / "export_presets.cfg").write_text(EDITOR_PRESETS, encoding="utf-8")
            (project / "shaders" / "lib").mkdir(parents=True)
            (project / "tint.gdshader").write_bytes(tint)
            (project / "shaders" / "lib" / "noise.gdshaderinc").write_bytes(noise)
            (project / "build").mkdir()
            env = base_env()
            env.pop("FORTRESSGD_CLI_EXPORT", None)
            subprocess.run([godot, "--headless", "--path", str(project), "--import"],
                           capture_output=True, text=True, timeout=300, env=env)
            proc = subprocess.run(
                [godot, "--headless", "--path", str(project), "--export-pack", "Linux", "build/game.pck"],
                capture_output=True, text=True, timeout=300, env=env,
            )
            log = proc.stdout + proc.stderr
            pack = project / "build" / "game.pck"
            self.assertTrue(pack.is_file(), log)
            data = pack.read_bytes()
            # The preset does not encrypt, so packed text is readable here.
            self.assertIn(minify_shader(tint.decode("utf-8")).encode("utf-8"), data, log)
            self.assertIn(minify_shader(noise.decode("utf-8")).encode("utf-8"), data, log)
            for comment in (b"Author notes", b"HUD tint", b"smoothstep", b"Value noise helpers"):
                self.assertNotIn(comment, data)
            self.assertEqual((project / "tint.gdshader").read_bytes(), tint)
            self.assertEqual((project / "shaders" / "lib" / "noise.gdshaderinc").read_bytes(), noise)


class PluginTests(unittest.TestCase):
    def test_export_plugin_minifies_in_memory_unless_cli_did(self) -> None:
        export_gd = (PKG / "plugin" / "addons" / "fortressgd" / "export_plugin.gd").read_text(encoding="utf-8")
        self.assertIn('preload("res://addons/fortressgd/shader_minify.gd")', export_gd)
        self.assertIn('production.get("minify_shaders", false)) and not cli_export', export_gd)
        self.assertIn("add_file(path, str(result[\"text\"]).to_utf8_buffer(), false)", export_gd)
        # A shader that cannot be minified aborts the export, like a mangle failure.
        body = export_gd[export_gd.index("func _export_minified_shader"):]
        self.assertEqual(body.count("_mangle_abort = true"), 2)

    def test_gdscript_twin_has_the_same_operator_tables(self) -> None:
        from fortressgd.core import shader_minify

        gd = SHADER_GD.read_text(encoding="utf-8")
        for op in shader_minify._OPS3 + shader_minify._OPS2:
            self.assertIn('"{0}"'.format(op), gd)


def _write_godot_stub_bin(directory: Path, log_path: Path) -> None:
    """A `godot` that records the project's shaders as Godot would read them,
    then writes a pack holding them (tests/godot_stub.py)."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "godot"
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "root = Path.cwd()\n"
        "shaders = {{p.relative_to(root).as_posix(): p.read_bytes().decode('utf-8')\n"
        "           for p in root.rglob('*.gdshader*') if not p.name.endswith('.uid')}}\n"
        "Path({0!r}).write_text(json.dumps({{'shaders': shaders,\n"
        "    'FORTRESSGD_CLI_EXPORT': os.environ.get('FORTRESSGD_CLI_EXPORT')}}), encoding='utf-8')\n"
        "sys.path.insert(0, {1!r})\n"
        "from tests.godot_stub import write_artifact\n"
        "write_artifact(sys.argv)\n".format(str(log_path), str(ROOT)),
        encoding="utf-8",
    )
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


PRESETS = """[preset.0]
name="Linux"
platform="Linux"
custom_features="fortressgd_production"
export_path="build/game.x86_64"

[preset.0.options]
"""

TINT = (CORPUS / "canvas_tint.gdshader").read_bytes()
NOISE = (CORPUS / "noise.gdshaderinc").read_bytes().replace(b"\n", b"\r\n")


class ExportTests(unittest.TestCase):
    def _project(self, tmp: str, *, minify: bool, mangle: bool = False) -> Path:
        root = Path(tmp)
        write_godot_stub(root)
        self.assertEqual(run_fortressgd("init", cwd=root).returncode, 0)
        toml = root / ".fortressgd.toml"
        text = toml.read_text(encoding="utf-8")
        text = text.replace('cache_dir = "~/.cache/fortressgd"', 'cache_dir = "{0}"'.format((root / "cache").as_posix()))
        text = text.replace("dialect = true", "dialect = false").replace("mangle_scripts = true", "mangle_scripts = false")
        if minify:
            text = text.replace("minify_shaders = false", "minify_shaders = true")
        if mangle:
            text = text.replace("mangle_scripts = false", "mangle_scripts = true")
        toml.write_text(text, encoding="utf-8")
        (root / "export_presets.cfg").write_text(PRESETS, encoding="utf-8")
        self.assertEqual(run_fortressgd("secret", "generate", cwd=root).returncode, 0)
        (root / "fx").mkdir()
        (root / "fx" / "tint.gdshader").write_bytes(TINT)
        (root / "fx" / "noise.gdshaderinc").write_bytes(NOISE)
        secret = bytes.fromhex(read_secret_file(root / ".fortressgd.secret"))
        cache = templates_cache_dir(root / "cache")
        cache.mkdir(parents=True, exist_ok=True)
        name = template_filename("4.6.2", "linux", "x86_64", patchset_for_tag("4.6.2"), secret_hash(secret))
        (cache / name).write_bytes(b"stub-template")
        return root

    def _export(self, root: Path) -> tuple[subprocess.CompletedProcess, dict]:
        log = root / "godot-shaders.json"
        _write_godot_stub_bin(root / "bin", log)
        env = base_env()
        # The stub on PATH, even in CI's Godot job where GODOT names a real editor.
        for key in ("FORTRESSGD_GODOT", "GODOT", "GODOT_BIN"):
            env.pop(key, None)
        env["PATH"] = str(root / "bin") + os.pathsep + env.get("PATH", "")
        env["FGD_STUB_FILES"] = "main.tscn,main.gdc,fx/tint.gdshader,fx/noise.gdshaderinc"
        proc = run_fortressgd("export", "--preset", "Linux", cwd=root, env=env)
        data = json.loads(log.read_text(encoding="utf-8")) if log.is_file() else {}
        return proc, data

    def test_example_config_has_minify_shaders_off(self) -> None:
        example = (PKG / "fortressgd.example.toml").read_text(encoding="utf-8")
        self.assertIn("minify_shaders = false", example)

    def test_export_minifies_for_godots_run_and_restores_the_sources(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp, minify=True)
            proc, data = self._export(root)
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertIn("minified 2 shaders", proc.stdout)
            self.assertIn("ok: no production leaks in game.x86_64 (4 packed files)", proc.stdout)
            self.assertEqual(data["FORTRESSGD_CLI_EXPORT"], "1")
            seen = data["shaders"]
            self.assertEqual(seen["fx/tint.gdshader"], minify_shader(TINT.decode("utf-8")))
            self.assertEqual(seen["fx/noise.gdshaderinc"], minify_shader(NOISE.decode("utf-8")))
            for text in seen.values():
                self.assertFalse(shader_has_comments(text))
            # Byte for byte, CRLF included.
            self.assertEqual((root / "fx" / "tint.gdshader").read_bytes(), TINT)
            self.assertEqual((root / "fx" / "noise.gdshaderinc").read_bytes(), NOISE)

    def test_without_minify_shaders_verify_fails_on_the_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp, minify=False)
            proc, data = self._export(root)
            self.assertEqual(proc.returncode, 2, proc.stderr + proc.stdout)
            self.assertIn("fx/tint.gdshader", proc.stderr)
            self.assertIn("shader-source", proc.stderr)
            self.assertNotEqual(data["FORTRESSGD_CLI_EXPORT"], "1")
            self.assertEqual(data["shaders"]["fx/tint.gdshader"], TINT.decode("utf-8"))

    def test_a_bad_shader_fails_before_godot_and_nothing_is_rewritten(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp, minify=True, mangle=True)
            script = "extends Node\n\nvar my_secret_speed := 3\n\n\nfunc _ready() -> void:\n\tprint(my_secret_speed)\n"
            (root / "player.gd").write_text(script, encoding="utf-8")
            broken = b"shader_type canvas_item;\n/* never closed\n"
            (root / "fx" / "z_broken.gdshader").write_bytes(broken)
            proc, data = self._export(root)
            self.assertEqual(proc.returncode, 1, proc.stderr + proc.stdout)
            self.assertIn("cannot minify shader fx/z_broken.gdshader: line 2: unterminated /* comment", proc.stderr)
            self.assertEqual(data, {}, "Godot must not run")
            self.assertEqual((root / "fx" / "tint.gdshader").read_bytes(), TINT)
            self.assertEqual((root / "fx" / "z_broken.gdshader").read_bytes(), broken)
            # The mangler had not written the scripts yet.
            self.assertEqual((root / "player.gd").read_text(encoding="utf-8"), script)

    def test_a_non_utf8_shader_fails_the_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp, minify=True)
            (root / "fx" / "latin1.gdshader").write_bytes(b"// caf\xe9\nshader_type canvas_item;\n")
            proc, _data = self._export(root)
            self.assertEqual(proc.returncode, 1, proc.stderr + proc.stdout)
            self.assertIn("cannot minify shader fx/latin1.gdshader: not UTF-8", proc.stderr)

    def test_shader_files_skip_the_fortressgd_addon_and_godot_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in ("a.gdshader", "addons/x/b.gdshaderinc", "addons/fortressgd/c.gdshader",
                        ".godot/d.gdshader", "e.gdshader.uid", "F.GDSHADER"):
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text("x", encoding="utf-8")
            found = [p.relative_to(root.resolve()).as_posix() for p in iter_shader_files(root)]
            self.assertEqual(sorted(found), ["F.GDSHADER", "a.gdshader", "addons/x/b.gdshaderinc"])


if __name__ == "__main__":
    unittest.main()
