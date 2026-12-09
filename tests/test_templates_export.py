"""CLI templates list + export with a stub godot recording GODOT_SCRIPT_ENCRYPTION_KEY."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from fortressgd.core.kdf import aes_key_hex, pack_iv_seed, secret_hash
from fortressgd.core.pack_dialect import dialect_params_for_secret, format_pack_params
from fortressgd.core.secret import read_secret_file
from fortressgd.core.templates import (
    patchset_for_tag,
    template_filename,
    templates_cache_dir,
)
from fortressgd.generator.dialect import derive_dialect_salt
from tests.support import ROOT, base_env, run_fortressgd, write_godot_stub


PRESETS = """[preset.0]

name="Linux"
platform="Linux"
runnable=true
dedicated_server=false
custom_features="fortressgd_production"
export_filter="all_resources"
export_path="build/game.x86_64"
encrypt_pck=false
encrypt_directory=false
script_export_mode=1

[preset.0.options]

custom_template/debug=""
custom_template/release=""
"""


def _write_godot_stub_bin(directory: Path, log_path: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "godot"
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "log = Path({0!r})\n"
        "payload = {{\n"
        "    'argv': sys.argv,\n"
        "    'GODOT_SCRIPT_ENCRYPTION_KEY': os.environ.get('GODOT_SCRIPT_ENCRYPTION_KEY'),\n"
        "    'FORTRESSGD_SECRET': os.environ.get('FORTRESSGD_SECRET'),\n"
        "    'FORTRESSGD_PACK_PARAMS': os.environ.get('FORTRESSGD_PACK_PARAMS'),\n"
        "    'FORTRESSGD_NAMELESS': os.environ.get('FORTRESSGD_NAMELESS'),\n"
        "    'FORTRESSGD_STRINGS': os.environ.get('FORTRESSGD_STRINGS'),\n"
        "    'XDG_CACHE_HOME': os.environ.get('XDG_CACHE_HOME'),\n"
        "    'presets': (Path(sys.argv[sys.argv.index('--path') + 1]) / 'export_presets.cfg')"
        ".read_text(encoding='utf-8') if '--path' in sys.argv else None,\n"
        "}}\n"
        "log.write_text(json.dumps(payload), encoding='utf-8')\n"
        "sys.path.insert(0, {1!r})\n"
        "from tests.godot_stub import write_artifact\n"
        "write_artifact(sys.argv)\n"
        "raise SystemExit(0)\n".format(str(log_path), str(ROOT)),
        encoding="utf-8",
    )
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


class TemplatesExportCliTests(unittest.TestCase):
    def _project(self, tmp: str) -> Path:
        root = Path(tmp)
        write_godot_stub(root)
        self.assertEqual(run_fortressgd("init", cwd=root).returncode, 0)
        toml = root / ".fortressgd.toml"
        text = toml.read_text(encoding="utf-8")
        cache = root / "cache"
        text = text.replace(
            'cache_dir = "~/.cache/fortressgd"',
            'cache_dir = "{0}"'.format(cache.as_posix()),
        )
        toml.write_text(text, encoding="utf-8")
        (root / "export_presets.cfg").write_text(PRESETS, encoding="utf-8")
        self.assertEqual(run_fortressgd("secret", "generate", cwd=root).returncode, 0)
        return root

    def _set_dialect(self, root: Path, enabled: bool) -> None:
        toml = root / ".fortressgd.toml"
        text = toml.read_text(encoding="utf-8")
        if enabled:
            text = text.replace("dialect = false", "dialect = true")
        else:
            text = text.replace("dialect = true", "dialect = false")
        toml.write_text(text, encoding="utf-8")

    def test_templates_list_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            proc = run_fortressgd("templates", "list", cwd=root)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("no templates cached", proc.stdout)

    def test_export_sets_derived_key_not_secret_and_does_not_persist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            self._set_dialect(root, False)
            secret_hex = read_secret_file(root / ".fortressgd.secret")
            secret = bytes.fromhex(secret_hex)
            salt = derive_dialect_salt(secret, "4.6.2")
            derived = aes_key_hex(secret, salt)
            self.assertNotEqual(derived, secret_hex)
            sh = secret_hash(secret)
            pset = patchset_for_tag("4.6.2")
            cache = templates_cache_dir(root / "cache")
            cache.mkdir(parents=True, exist_ok=True)
            name = template_filename("4.6.2", "linux", "x86_64", pset, sh)
            (cache / name).write_bytes(b"stub-template")

            logs = []
            keys = []
            for i in range(2):
                bindir = root / "bin{0}".format(i)
                log = root / "godot-env-{0}.json".format(i)
                _write_godot_stub_bin(bindir, log)
                env = base_env()
                env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
                env.pop("FORTRESSGD_SECRET", None)
                proc = run_fortressgd("export", "--preset", "Linux", cwd=root, env=env)
                self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
                data = json.loads(log.read_text(encoding="utf-8"))
                logs.append(data)
                keys.append(data["GODOT_SCRIPT_ENCRYPTION_KEY"])
                self.assertEqual(data["GODOT_SCRIPT_ENCRYPTION_KEY"], derived)
                self.assertNotEqual(data["GODOT_SCRIPT_ENCRYPTION_KEY"], secret_hex)
                self.assertIsNone(data["FORTRESSGD_SECRET"])
                self.assertIn("--export-release", data["argv"])
                self.assertNotIn("--export-pack", data["argv"])

            self.assertEqual(keys[0], keys[1])
            presets = (root / "export_presets.cfg").read_text(encoding="utf-8")
            self.assertNotIn(derived, presets)
            self.assertNotIn(secret_hex, presets)
            self.assertEqual(presets, PRESETS)
            for path in cache.rglob("*"):
                if path.is_file():
                    blob = path.read_bytes()
                    self.assertNotIn(secret_hex.encode("ascii"), blob)
                    self.assertNotIn(derived.encode("ascii"), blob)

    def _cache_linux_template(self, root: Path) -> None:
        secret = bytes.fromhex(read_secret_file(root / ".fortressgd.secret"))
        cache = templates_cache_dir(root / "cache")
        cache.mkdir(parents=True, exist_ok=True)
        name = template_filename("4.6.2", "linux", "x86_64", patchset_for_tag("4.6.2"), secret_hash(secret))
        (cache / name).write_bytes(b"stub-template")

    def _export_and_read_presets_seen_by_godot(self, root: Path) -> str:
        bindir = root / "bin"
        log = root / "godot-env.json"
        _write_godot_stub_bin(bindir, log)
        env = base_env()
        env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
        proc = run_fortressgd("export", "--preset", "Linux", cwd=root, env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        return json.loads(log.read_text(encoding="utf-8"))["presets"]

    def test_export_creates_missing_output_folder(self) -> None:
        # Godot refuses an output folder that does not exist (the stub does too),
        # so export must create build/linux/ before running it.
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            self._set_dialect(root, False)
            (root / "export_presets.cfg").write_text(
                PRESETS.replace('export_path="build/game.x86_64"', 'export_path="build/linux/game.x86_64"'),
                encoding="utf-8",
            )
            self._cache_linux_template(root)
            self.assertFalse((root / "build").exists())
            self._export_and_read_presets_seen_by_godot(root)
            self.assertTrue((root / "build" / "linux" / "game.x86_64").is_file())

    def test_export_encrypts_every_file_body_by_default(self) -> None:
        # Godot encrypts a body only when it matches encryption_include_filters;
        # empty encrypts none. export sets "*" for its run and restores the file.
        for dialect in (False, True):
            with self.subTest(dialect=dialect), tempfile.TemporaryDirectory() as tmp:
                root = self._project(tmp)
                self._set_dialect(root, dialect)
                self._cache_linux_template(root)
                seen = self._export_and_read_presets_seen_by_godot(root)
                section = seen.split("[preset.0.options]")[0]
                self.assertIn('encryption_include_filters="*"', section)
                self.assertIn("encrypt_pck=true", section)
                self.assertIn("encrypt_directory=true", section)
                self.assertEqual((root / "export_presets.cfg").read_text(encoding="utf-8"), PRESETS)

    def test_export_keeps_a_preset_encryption_filter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            self._set_dialect(root, False)
            presets = PRESETS.replace(
                "encrypt_directory=false\n",
                'encrypt_directory=false\nencryption_include_filters="*.gdc, *.tscn"\n',
            )
            (root / "export_presets.cfg").write_text(presets, encoding="utf-8")
            self._cache_linux_template(root)
            seen = self._export_and_read_presets_seen_by_godot(root)
            # project.binary is always added: it holds the fortressgd_production
            # feature tag and the plugin path, which name the tool (#20).
            self.assertIn('encryption_include_filters="*.gdc, *.tscn, project.binary"', seen)
            self.assertNotIn('encryption_include_filters="*"', seen)
            self.assertEqual((root / "export_presets.cfg").read_text(encoding="utf-8"), presets)

    def test_export_sets_the_derived_iv_seed_for_one_run(self) -> None:
        # Godot gives every encrypted file a random IV when the preset seed is 0, its
        # default, so every export would rewrite every encrypted byte (DESIGN.md §5.2).
        for existing in ("", "seed=0\n", "seed=12345\n"):
            with self.subTest(existing=existing), tempfile.TemporaryDirectory() as tmp:
                root = self._project(tmp)
                self._set_dialect(root, False)
                presets = PRESETS.replace("encrypt_pck=false\n", existing + "encrypt_pck=false\n")
                (root / "export_presets.cfg").write_text(presets, encoding="utf-8")
                self._cache_linux_template(root)
                secret = bytes.fromhex(read_secret_file(root / ".fortressgd.secret"))
                expected = pack_iv_seed(secret, derive_dialect_salt(secret, "4.6.2"))
                self.assertNotEqual(expected, 0)
                self.assertLess(expected, 1 << 63)
                seen = self._export_and_read_presets_seen_by_godot(root)
                section = seen.split("[preset.0.options]")[0]
                seeds = [line for line in section.splitlines() if line.startswith("seed=")]
                self.assertEqual(seeds, ["seed={0}".format(expected)])
                self.assertEqual((root / "export_presets.cfg").read_text(encoding="utf-8"), presets)

    def test_unchanged_project_exports_to_identical_bytes(self) -> None:
        # What a chunk-based updater (Steam's SteamPipe) needs: no new bytes when
        # nothing changed. The stub encrypts like Godot, from the preset seed.
        for dialect in (False, True):
            with self.subTest(dialect=dialect), tempfile.TemporaryDirectory() as tmp:
                root = self._project(tmp)
                self._set_dialect(root, dialect)
                packs = []
                for _ in range(2):
                    proc = self._export_with_stub(root, FGD_STUB_GDSC="1")
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    # dialect = true exports the pack alone (--export-pack), as game.pck.
                    artifacts = sorted((root / "build").iterdir())
                    self.assertEqual(len(artifacts), 1, artifacts)
                    packs.append(artifacts[0].read_bytes())
                self.assertEqual(packs[0], packs[1])

    def test_export_verify_fails_on_random_ivs(self) -> None:
        # An exporter that ignores the seed: verify_on_export names the problem.
        for dialect in (False, True):
            with self.subTest(dialect=dialect), tempfile.TemporaryDirectory() as tmp:
                root = self._project(tmp)
                self._set_dialect(root, dialect)
                proc = self._export_with_stub(root, FGD_STUB_GDSC="1", FGD_STUB_RANDOM_IV="1")
                combined = proc.stdout + proc.stderr
                self.assertEqual(proc.returncode, 2, combined)
                self.assertIn("random IVs on encrypted files in game.", combined)
                self.assertIn("(checked main.gdc)", combined)
                self.assertIn("delta update", combined)

    def test_missing_templates_prints_build_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            bindir = root / "bin"
            log = root / "godot-env.json"
            _write_godot_stub_bin(bindir, log)
            env = base_env()
            env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
            proc = run_fortressgd("export", "--preset", "Linux", cwd=root, env=env)
            self.assertNotEqual(proc.returncode, 0)
            combined = proc.stdout + proc.stderr
            self.assertIn("error:", combined)
            self.assertIn("fortressgd templates build", combined)

    def test_dialect_export_uses_export_pack_not_python_packer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            self._set_dialect(root, True)
            secret_hex = read_secret_file(root / ".fortressgd.secret")
            secret = bytes.fromhex(secret_hex)
            salt = derive_dialect_salt(secret, "4.6.2")
            derived = aes_key_hex(secret, salt)
            sh = secret_hash(secret)
            pset = patchset_for_tag("4.6.2")
            cache = templates_cache_dir(root / "cache")
            cache.mkdir(parents=True, exist_ok=True)
            name = template_filename("4.6.2", "linux", "x86_64", pset, sh)
            (cache / name).write_bytes(b"stub-template")

            editor_caches = []
            for i in range(2):
                bindir = root / "bin-dialect-{0}".format(i)
                log = root / "godot-dialect-{0}.json".format(i)
                _write_godot_stub_bin(bindir, log)
                env = base_env()
                env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
                env.pop("FORTRESSGD_SECRET", None)
                proc = run_fortressgd("export", "--preset", "Linux", cwd=root, env=env)
                self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
                data = json.loads(log.read_text(encoding="utf-8"))
                self.assertIn("--export-pack", data["argv"])
                self.assertNotIn("--export-release", data["argv"])
                self.assertEqual(data["GODOT_SCRIPT_ENCRYPTION_KEY"], derived)
                self.assertIsNone(data["FORTRESSGD_SECRET"])
                magic, perm, _key = dialect_params_for_secret(secret, "4.6.2")
                self.assertEqual(data["FORTRESSGD_PACK_PARAMS"], format_pack_params(magic, perm))
                # The editor gets its own Godot cache under the FortressGD cache dir,
                # never the user's ~/.cache/godot (DESIGN.md §18.5).
                editor_cache = Path(data["XDG_CACHE_HOME"]).resolve()
                self.assertTrue(
                    editor_cache.is_relative_to((root / "cache" / "editor-cache").resolve()),
                    editor_cache,
                )
                self.assertTrue(editor_cache.name.startswith("godot-"), editor_cache)
                editor_caches.append(editor_cache)
                argv_join = " ".join(data["argv"])
                self.assertNotIn("pack.py", argv_join)
                self.assertNotIn("python -m", argv_join)

            # Two editor binaries never share a cache.
            self.assertNotEqual(editor_caches[0], editor_caches[1])
            presets = (root / "export_presets.cfg").read_text(encoding="utf-8")
            self.assertNotIn(derived, presets)
            self.assertNotIn(secret_hex, presets)
            self.assertEqual(presets, PRESETS)


    def test_stock_export_never_passes_pack_params(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            self._set_dialect(root, False)
            proc = self._export_with_stub(
                root, FORTRESSGD_PACK_PARAMS="1:9f3c1a77:2013", XDG_CACHE_HOME="/users/own/cache"
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            data = json.loads((root / "godot-env.json").read_text(encoding="utf-8"))
            self.assertIsNone(data["FORTRESSGD_PACK_PARAMS"])
            # A stock export runs the user's own editor with their own cache.
            self.assertEqual(data["XDG_CACHE_HOME"], "/users/own/cache")

    def test_dialect_export_fails_when_the_editor_writes_a_stock_pack(self) -> None:
        # An official editor ignores FORTRESSGD_PACK_PARAMS and writes GDPC, which
        # the dialect template could not open.
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            self._set_dialect(root, True)
            self._set_verify_on_export(root, False)
            proc = self._export_with_stub(root, FGD_STUB_IGNORE_PARAMS="1")
            self.assertEqual(proc.returncode, 1, proc.stderr + proc.stdout)
            self.assertIn("did not write a dialect pack", proc.stderr)
            self.assertIn("fortressgd templates build --editor --godot 4.6.2", proc.stderr)

    def test_dialect_export_still_accepts_a_project_built_editor(self) -> None:
        # 0.1 users built a patched editor with their own dialect.gen.h and pointed
        # FORTRESSGD_GODOT at it. It ignores the variable and writes the dialect.
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            self._set_dialect(root, True)
            proc = self._export_with_stub(root, FGD_STUB_BAKED_DIALECT="1")
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)

    def test_dialect_export_prefers_fortressgd_editor_over_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            self._set_dialect(root, True)
            editor_log = root / "editor-env.json"
            editor = _write_godot_stub_bin(root / "editor-bin", editor_log)
            proc = self._export_with_stub(root, FORTRESSGD_EDITOR=str(editor))
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            # Each stub logs to its own file: only the FORTRESSGD_EDITOR one ran.
            self.assertTrue(editor_log.is_file())
            self.assertFalse((root / "godot-env.json").exists())

    def _set_nameless(self, root: Path, enabled: bool) -> None:
        toml = root / ".fortressgd.toml"
        text = toml.read_text(encoding="utf-8")
        text = text.replace(
            "nameless_bytecode = {0}".format("false" if enabled else "true"),
            "nameless_bytecode = {0}".format("true" if enabled else "false"),
        )
        self.assertIn("nameless_bytecode = {0}".format("true" if enabled else "false"), text)
        toml.write_text(text, encoding="utf-8")

    def _packed_gdc(self, root: Path, dialect: bool) -> bytes:
        """The decrypted main.gdc of the pack the last export wrote."""
        from fortressgd.core.pack_dialect import decrypt_fae_blob, read_dialect_listing
        from fortressgd.core.verify import read_stock_listing

        secret = bytes.fromhex(read_secret_file(root / ".fortressgd.secret"))
        data = (root / "build" / ("game.pck" if dialect else "game.x86_64")).read_bytes()
        magic, perm, key = dialect_params_for_secret(secret, "4.6.2")
        if dialect:
            listing = read_dialect_listing(data, magic=magic, perm=perm, aes_key=key)
        else:
            listing = read_stock_listing(data, secret=secret, godot_tag="4.6.2", source="pack")
        item = next(i for i in listing.files if i.path.endswith("main.gdc"))
        return decrypt_fae_blob(listing.blob(data, item), key)

    def test_nameless_export_asks_the_shared_editor_for_nameless_bytecode(self) -> None:
        # #73: the shared editor writes nameless bytecode only when the export sets
        # FORTRESSGD_NAMELESS=1, for dialect = false (stock packs, --export-release)
        # as well as dialect = true.
        from fortressgd.core.gdc import has_debug_name_tables

        for dialect in (False, True):
            with self.subTest(dialect=dialect), tempfile.TemporaryDirectory() as tmp:
                root = self._project(tmp)
                self._set_dialect(root, dialect)
                self._set_nameless(root, True)
                proc = self._export_with_stub(root, FGD_STUB_GDSC="1", XDG_CACHE_HOME="/users/own/cache")
                # verify_on_export is on: the pack passed the nameless_bytecode check.
                self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
                data = json.loads((root / "godot-env.json").read_text(encoding="utf-8"))
                self.assertEqual(data["FORTRESSGD_NAMELESS"], "1")
                self.assertIn("--export-pack" if dialect else "--export-release", data["argv"])
                if not dialect:
                    self.assertIsNone(data["FORTRESSGD_PACK_PARAMS"])
                # It is the shared editor, so it gets its own Godot cache.
                self.assertNotEqual(data["XDG_CACHE_HOME"], "/users/own/cache")
                self.assertIn("editor-cache", data["XDG_CACHE_HOME"])
                self.assertFalse(has_debug_name_tables(self._packed_gdc(root, dialect)))

    def test_export_without_nameless_never_passes_the_variable(self) -> None:
        # Only a project that opted in gets nameless bytecode, even when the
        # caller's environment has the variable.
        from fortressgd.core.gdc import has_debug_name_tables

        for dialect in (False, True):
            with self.subTest(dialect=dialect), tempfile.TemporaryDirectory() as tmp:
                root = self._project(tmp)
                self._set_dialect(root, dialect)
                self._set_nameless(root, False)
                proc = self._export_with_stub(root, FGD_STUB_GDSC="1", FORTRESSGD_NAMELESS="1")
                self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
                data = json.loads((root / "godot-env.json").read_text(encoding="utf-8"))
                self.assertIsNone(data["FORTRESSGD_NAMELESS"])
                self.assertTrue(has_debug_name_tables(self._packed_gdc(root, dialect)))

    def test_nameless_export_fails_when_the_editor_ignores_the_variable(self) -> None:
        # An official editor, or a shared editor built before #73, writes the stock
        # tables. Export fails even with verify_on_export off.
        cases = ((False, "FGD_STUB_IGNORE_PARAMS"), (False, "FGD_STUB_IGNORE_NAMELESS"), (True, "FGD_STUB_IGNORE_NAMELESS"))
        for dialect, switch in cases:
            with self.subTest(dialect=dialect, editor=switch), tempfile.TemporaryDirectory() as tmp:
                root = self._project(tmp)
                self._set_dialect(root, dialect)
                self._set_nameless(root, True)
                self._set_verify_on_export(root, False)
                proc = self._export_with_stub(root, FGD_STUB_GDSC="1", **{switch: "1"})
                self.assertEqual(proc.returncode, 1, proc.stderr + proc.stdout)
                self.assertIn("main.gdc with stock identifier and line tables", proc.stderr)
                self.assertIn("FORTRESSGD_NAMELESS", proc.stderr)
                self.assertIn("fortressgd templates build --editor --godot 4.6.2", proc.stderr)

    def test_nameless_export_without_an_editor_names_the_build_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            self._set_dialect(root, False)
            self._set_nameless(root, True)
            secret = bytes.fromhex(read_secret_file(root / ".fortressgd.secret"))
            cache = templates_cache_dir(root / "cache")
            cache.mkdir(parents=True, exist_ok=True)
            name = template_filename("4.6.2", "linux", "x86_64", patchset_for_tag("4.6.2"), secret_hash(secret))
            (cache / name).write_bytes(b"stub-template")
            env = base_env()
            env["PATH"] = str(root / "empty-bin")
            for key in ("FORTRESSGD_GODOT", "GODOT", "GODOT_BIN", "FORTRESSGD_EDITOR"):
                env.pop(key, None)
            proc = run_fortressgd("export", "--preset", "Linux", cwd=root, env=env)
            self.assertEqual(proc.returncode, 1, proc.stderr + proc.stdout)
            self.assertIn("nameless_bytecode = true needs one", proc.stderr)
            self.assertIn("fortressgd templates build --editor --godot 4.6.2", proc.stderr)

    def _set_strings(self, root: Path, enabled: bool, plain: list[str] | None = None) -> None:
        toml = root / ".fortressgd.toml"
        text = toml.read_text(encoding="utf-8")
        text = text.replace(
            "encrypt_strings = {0}".format("false" if enabled else "true"),
            "encrypt_strings = {0}".format("true" if enabled else "false"),
        )
        self.assertIn("encrypt_strings = {0}".format("true" if enabled else "false"), text)
        if plain is not None:
            self.assertIn("plain_strings = []", text)
            text = text.replace("plain_strings = []", "plain_strings = {0}".format(json.dumps(plain)))
        toml.write_text(text, encoding="utf-8")

    def _packed_constants(self, root: Path, dialect: bool) -> list[tuple[int, object]]:
        from fortressgd.core.gdc import gdsc_constants

        return gdsc_constants(self._packed_gdc(root, dialect))

    def test_encrypt_strings_export_passes_the_string_key_for_one_run(self) -> None:
        # #19: the shared editor encrypts string constants only when the export sets
        # FORTRESSGD_STRINGS, with the per-build string key, for dialect = false
        # (stock packs, --export-release) as well as dialect = true.
        from fortressgd.core.gdc import STRING_VARIANTS, VARIANT_PACKED_BYTE_ARRAY
        from fortressgd.core.string_table import decrypt_constant, format_strings_env, string_key_for_secret
        from tests.godot_stub import STUB_CONSTANTS

        for dialect in (False, True):
            with self.subTest(dialect=dialect), tempfile.TemporaryDirectory() as tmp:
                root = self._project(tmp)
                self._set_dialect(root, dialect)
                self._set_strings(root, True)
                proc = self._export_with_stub(root, FGD_STUB_GDSC="1", XDG_CACHE_HOME="/users/own/cache")
                # verify_on_export is on: the pack passed the encrypt_strings check.
                self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
                secret = bytes.fromhex(read_secret_file(root / ".fortressgd.secret"))
                key = string_key_for_secret(secret, "4.6.2")
                data = json.loads((root / "godot-env.json").read_text(encoding="utf-8"))
                self.assertEqual(data["FORTRESSGD_STRINGS"], format_strings_env(key))
                self.assertIsNone(data["FORTRESSGD_NAMELESS"])
                self.assertIn("--export-pack" if dialect else "--export-release", data["argv"])
                self.assertIn("editor-cache", data["XDG_CACHE_HOME"])
                # The key reaches the editor's environment only: not the CLI's
                # output, not the presets it wrote for the run.
                self.assertNotIn(key.hex(), proc.stdout + proc.stderr)
                self.assertNotIn(key.hex(), data["presets"])
                self.assertNotIn(key.hex(), (root / "export_presets.cfg").read_text(encoding="utf-8"))
                constants = self._packed_constants(root, dialect)
                self.assertFalse([c for c in constants if c[0] in STRING_VARIANTS])
                texts = [
                    decrypt_constant(key, value)[1] for vtype, value in constants if vtype == VARIANT_PACKED_BYTE_ARRAY
                ]
                self.assertEqual(texts, [text for vtype, text in STUB_CONSTANTS if vtype in STRING_VARIANTS])

    def test_plain_strings_stay_plain_and_pass_verify(self) -> None:
        from fortressgd.core.gdc import VARIANT_STRING, VARIANT_STRING_NAME

        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            self._set_dialect(root, False)
            self._set_strings(root, True, plain=["on_hit"])
            proc = self._export_with_stub(root, FGD_STUB_GDSC="1")
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            data = json.loads((root / "godot-env.json").read_text(encoding="utf-8"))
            self.assertTrue(data["FORTRESSGD_STRINGS"].endswith(":" + b"on_hit".hex()))
            constants = self._packed_constants(root, False)
            self.assertIn((VARIANT_STRING_NAME, "on_hit"), constants)
            self.assertNotIn((VARIANT_STRING, "FortressGD sample project"), constants)
            proc = run_fortressgd("verify", "build/game.x86_64", cwd=root)
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)

    def test_export_without_encrypt_strings_never_passes_the_key(self) -> None:
        # Only a project that opted in gets encrypted strings, even when the
        # caller's environment has the variable.
        from fortressgd.core.gdc import VARIANT_STRING

        for dialect in (False, True):
            with self.subTest(dialect=dialect), tempfile.TemporaryDirectory() as tmp:
                root = self._project(tmp)
                self._set_dialect(root, dialect)
                self._set_strings(root, False)
                proc = self._export_with_stub(root, FGD_STUB_GDSC="1", FORTRESSGD_STRINGS="1:" + "ab" * 32)
                self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
                data = json.loads((root / "godot-env.json").read_text(encoding="utf-8"))
                self.assertIsNone(data["FORTRESSGD_STRINGS"])
                self.assertIn((VARIANT_STRING, "FortressGD sample project"), self._packed_constants(root, dialect))

    def test_encrypt_strings_export_fails_when_the_editor_ignores_the_key(self) -> None:
        # An official editor, or a shared editor built before #19, writes the
        # literals as text. Export fails even with verify_on_export off, and the
        # error counts the literals without quoting them.
        cases = ((False, "FGD_STUB_IGNORE_PARAMS"), (False, "FGD_STUB_IGNORE_STRINGS"), (True, "FGD_STUB_IGNORE_STRINGS"))
        for dialect, switch in cases:
            with self.subTest(dialect=dialect, editor=switch), tempfile.TemporaryDirectory() as tmp:
                root = self._project(tmp)
                self._set_dialect(root, dialect)
                self._set_strings(root, True)
                self._set_verify_on_export(root, False)
                proc = self._export_with_stub(root, FGD_STUB_GDSC="1", **{switch: "1"})
                self.assertEqual(proc.returncode, 1, proc.stderr + proc.stdout)
                self.assertIn("main.gdc: 3 string constant(s) as plain text", proc.stderr)
                self.assertIn("FORTRESSGD_STRINGS", proc.stderr)
                self.assertIn("fortressgd templates build --editor --godot 4.6.2", proc.stderr)
                self.assertNotIn("FortressGD sample project", proc.stderr + proc.stdout)

    def test_encrypt_strings_export_without_an_editor_names_the_build_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            self._set_dialect(root, False)
            self._set_strings(root, True)
            secret = bytes.fromhex(read_secret_file(root / ".fortressgd.secret"))
            cache = templates_cache_dir(root / "cache")
            cache.mkdir(parents=True, exist_ok=True)
            name = template_filename("4.6.2", "linux", "x86_64", patchset_for_tag("4.6.2"), secret_hash(secret))
            (cache / name).write_bytes(b"stub-template")
            env = base_env()
            env["PATH"] = str(root / "empty-bin")
            for key in ("FORTRESSGD_GODOT", "GODOT", "GODOT_BIN", "FORTRESSGD_EDITOR"):
                env.pop(key, None)
            proc = run_fortressgd("export", "--preset", "Linux", cwd=root, env=env)
            self.assertEqual(proc.returncode, 1, proc.stderr + proc.stdout)
            self.assertIn("encrypt_strings = true needs one", proc.stderr)
            self.assertIn("fortressgd templates build --editor --godot 4.6.2", proc.stderr)

    def _export_with_stub(self, root: Path, *, require_signature: bool = False, **stub_env: str):
        """Cache a stub template, then run `fortressgd export` with a stub godot."""
        secret = bytes.fromhex(read_secret_file(root / ".fortressgd.secret"))
        cache = templates_cache_dir(root / "cache")
        cache.mkdir(parents=True, exist_ok=True)
        name = template_filename(
            "4.6.2", "linux", "x86_64", patchset_for_tag("4.6.2"), secret_hash(secret),
            require_signature=require_signature,
        )
        (cache / name).write_bytes(b"stub-template")
        bindir = root / "bin"
        _write_godot_stub_bin(bindir, root / "godot-env.json")
        env = base_env()
        env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
        env.update(stub_env)
        return run_fortressgd("export", "--preset", "Linux", cwd=root, env=env)

    def _set_verify_on_export(self, root: Path, enabled: bool) -> None:
        toml = root / ".fortressgd.toml"
        text = toml.read_text(encoding="utf-8")
        text = text.replace(
            "verify_on_export = true", "verify_on_export = {0}".format("true" if enabled else "false")
        )
        toml.write_text(text, encoding="utf-8")

    def test_export_runs_verify_and_fails_on_leak(self) -> None:
        for dialect in (False, True):
            with self.subTest(dialect=dialect), tempfile.TemporaryDirectory() as tmp:
                root = self._project(tmp)
                self._set_dialect(root, dialect)
                proc = self._export_with_stub(root, FGD_STUB_FILES="main.tscn,scripts/main.gd")
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertIn("scripts/main.gd", proc.stderr)
                self.assertIn("leaked", proc.stderr)

    def test_export_verify_passes_clean_pack(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            self._set_dialect(root, False)
            proc = self._export_with_stub(root)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("ok: exported preset Linux", proc.stdout)
            self.assertIn("ok: no production leaks in game.x86_64 (2 packed files)", proc.stdout)

    def test_export_verify_off_skips(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            self._set_dialect(root, False)
            self._set_verify_on_export(root, False)
            proc = self._export_with_stub(root, FGD_STUB_FILES="main.tscn,scripts/main.gd")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertNotIn("no production leaks", proc.stdout)

    def test_export_verify_absent_key_means_on(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            self._set_dialect(root, False)
            toml = root / ".fortressgd.toml"
            toml.write_text(
                toml.read_text(encoding="utf-8").replace("verify_on_export = true\n", ""), encoding="utf-8"
            )
            self.assertNotIn("verify_on_export", toml.read_text(encoding="utf-8"))
            proc = self._export_with_stub(root, FGD_STUB_FILES="main.tscn,scripts/main.gd")
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)

    def test_export_verify_uses_sibling_pck(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            self._set_dialect(root, False)
            proc = self._export_with_stub(root, FGD_STUB_SIBLING="1")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("ok: no production leaks in game.pck", proc.stdout)
            leak = self._export_with_stub(root, FGD_STUB_SIBLING="1", FGD_STUB_FILES="main.tscn,x.gd")
            self.assertEqual(leak.returncode, 2, leak.stdout + leak.stderr)
            self.assertIn("x.gd", leak.stderr)

    def test_export_verify_scans_the_executable_next_to_the_pack(self) -> None:
        # #20: the template next to a separate pack must not name the tool or hold
        # a KeyDot anchor, whole or in a 16-byte piece.
        for planted, kind in (
            ("FortressGD", "fingerprint"),
            ("Can't open encrypted pack directory.", "anchor-string"),
            ("Can't open encry", "anchor-string"),
        ):
            with self.subTest(planted=planted), tempfile.TemporaryDirectory() as tmp:
                root = self._project(tmp)
                self._set_dialect(root, False)
                proc = self._export_with_stub(root, FGD_STUB_SIBLING="1", FGD_STUB_EXE_TEXT=planted)
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertIn("game.x86_64 at offset", proc.stderr)
                self.assertIn(kind, proc.stderr)

    def test_export_verify_without_any_pack_names_both_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            self._set_dialect(root, False)
            proc = self._export_with_stub(root, FGD_STUB_NO_ARTIFACT="1")
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("game.x86_64", proc.stderr)
            self.assertIn("game.pck", proc.stderr)

    def test_export_fails_when_godot_leaves_no_artifact_even_without_verify(self) -> None:
        # The plugin deletes a refused artifact and Godot still exits 0.
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            self._set_dialect(root, False)
            self._set_verify_on_export(root, False)
            proc = self._export_with_stub(root, FGD_STUB_NO_ARTIFACT="1")
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("produced no artifact", proc.stderr)
            self.assertNotIn("ok: exported", proc.stdout)


    def _enable_sign_packs(self, root: Path) -> None:
        toml = root / ".fortressgd.toml"
        toml.write_text(
            toml.read_text(encoding="utf-8").replace("sign_packs = false", "sign_packs = true"), encoding="utf-8"
        )

    def test_export_sign_packs_refuses_template_without_requirement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            self._set_dialect(root, False)
            self._enable_sign_packs(root)
            proc = self._export_with_stub(root, require_signature=False)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("without the signature requirement", proc.stderr)
            self.assertIn("fortressgd templates build", proc.stderr)

    def test_export_sign_packs_signs_encrypted_pack_and_verify_checks_it(self) -> None:
        for dialect in (False, True):
            for sibling in ("", "1"):
                with self.subTest(dialect=dialect, sibling=bool(sibling)), tempfile.TemporaryDirectory() as tmp:
                    root = self._project(tmp)
                    self._set_dialect(root, dialect)
                    self._enable_sign_packs(root)
                    proc = self._export_with_stub(root, require_signature=True, FGD_STUB_SIBLING=sibling)
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                    self.assertIn("no production leaks", proc.stdout)
                    pack = root / "build" / ("game.pck" if sibling or dialect else "game.x86_64")
                    data = bytearray(pack.read_bytes())
                    self.assertNotEqual(bytes(data[40:104]), b"\x00" * 64)
                    ok = run_fortressgd("verify", str(pack), cwd=root)
                    self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
                    # A zeroed signature no longer verifies.
                    data[40:104] = b"\x00" * 64
                    pack.write_bytes(bytes(data))
                    bad = run_fortressgd("verify", str(pack), cwd=root)
                    self.assertEqual(bad.returncode, 2, bad.stdout + bad.stderr)
                    self.assertIn("pack signature", bad.stderr)


    def test_export_without_export_path_fails_early(self) -> None:
        for presets in (PRESETS.replace('export_path="build/game.x86_64"\n', ""),
                        PRESETS.replace('export_path="build/game.x86_64"', 'export_path=""')):
            with tempfile.TemporaryDirectory() as tmp:
                root = self._project(tmp)
                self._set_dialect(root, False)
                (root / "export_presets.cfg").write_text(presets, encoding="utf-8")
                proc = self._export_with_stub(root)
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                self.assertIn('export preset "Linux" has no export path', proc.stderr)
                self.assertEqual((root / "export_presets.cfg").read_text(encoding="utf-8"), presets)
                self.assertFalse((root / "godot-env.json").exists(), "stub godot must not run")
                # The old behavior wrote <project-dir>.fortressgd.map.json beside the project.
                self.assertFalse(Path(str(root.resolve()) + ".fortressgd.map.json").exists())


    def test_export_refuses_dotnet_project(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            self._set_dialect(root, False)
            (root / ".godot" / "mono").mkdir(parents=True)
            presets = (root / "export_presets.cfg").read_text(encoding="utf-8")
            proc = self._export_with_stub(root)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("error: .NET project (found .godot/mono)", proc.stderr)
            self.assertIn("issues/44", proc.stderr)
            self.assertIn("allow_dotnet_unprotected = true", proc.stderr)
            # Refused before anything is touched: Godot never ran, presets unchanged.
            self.assertFalse((root / "godot-env.json").exists(), "stub godot must not run")
            self.assertEqual((root / "export_presets.cfg").read_text(encoding="utf-8"), presets)

    def test_export_warns_on_dotnet_project_with_escape_hatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            self._set_dialect(root, False)
            toml = root / ".fortressgd.toml"
            toml.write_text(
                toml.read_text(encoding="utf-8").replace(
                    "allow_dotnet_unprotected = false", "allow_dotnet_unprotected = true"
                ),
                encoding="utf-8",
            )
            (root / ".godot" / "mono").mkdir(parents=True)
            proc = self._export_with_stub(root)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("warning: .NET project exported with [production].allow_dotnet_unprotected = true", proc.stderr)


class DescribeExitTests(unittest.TestCase):
    def test_exit_code(self) -> None:
        from fortressgd.core.export import describe_exit

        self.assertEqual(describe_exit(1), "exit code 1")

    def test_signal(self) -> None:
        import signal

        from fortressgd.core.export import describe_exit

        self.assertEqual(describe_exit(-int(signal.SIGSEGV)), "killed by SIGSEGV")
        self.assertEqual(describe_exit(-250), "killed by signal 250")


if __name__ == "__main__":
    unittest.main()
