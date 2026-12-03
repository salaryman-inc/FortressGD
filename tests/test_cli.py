"""Subprocess tests against the shipped fortressgd command."""

from __future__ import annotations

import os
import re
import shutil
import stat
import tempfile
import unittest
from pathlib import Path

from fortressgd.core.config import ALLOWED_KEYS, load_path, looks_like_secret_blob
from fortressgd.core.secret import ENV_NAME, SECRET_BYTES, SECRET_HEX_LEN
from tests.support import SAMPLE_PROJECT, base_env, run_fortressgd, write_godot_stub

_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


class CliTests(unittest.TestCase):
    def test_init_requires_godot_project(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_fortressgd("init", cwd=Path(tmp))
            self.assertEqual(proc.returncode, 1)
            combined = proc.stdout + proc.stderr
            self.assertIn("error:", combined)
            self.assertIn("Run:", combined)
            self.assertIn("fortressgd init", combined)

    def test_init_writes_toml_plugin_and_gitignore_suggestion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_godot_stub(root)
            (root / ".gitignore").write_text("*.os\n", encoding="utf-8")
            proc = run_fortressgd("init", cwd=root)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            combined = proc.stdout + proc.stderr
            self.assertIn(".fortressgd.secret", combined)
            toml_path = root / ".fortressgd.toml"
            self.assertTrue(toml_path.is_file())
            text = toml_path.read_text(encoding="utf-8")
            self.assertFalse(looks_like_secret_blob(text))
            self.assertNotIn("secret =", text.lower().replace(" ", ""))
            cfg = load_path(toml_path)
            self.assertEqual(set(cfg) - ALLOWED_KEYS["root"], set(ALLOWED_KEYS) - {"root"})
            for section, keys in ALLOWED_KEYS.items():
                if section == "root":
                    for key in keys:
                        self.assertIn(key, cfg)
                else:
                    self.assertIn(section, cfg)
                    for key in keys:
                        self.assertIn(key, cfg[section])
            plugin_cfg = root / "addons" / "fortressgd" / "plugin.cfg"
            plugin_gd = root / "addons" / "fortressgd" / "plugin.gd"
            self.assertTrue(plugin_cfg.is_file())
            self.assertIn("EditorPlugin", plugin_gd.read_text(encoding="utf-8"))
            gi = (root / ".gitignore").read_text(encoding="utf-8")
            self.assertIn(".fortressgd.secret", gi)

    def test_secret_generate_status_and_never_prints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_godot_stub(root)
            gen = run_fortressgd("secret", "generate", cwd=root)
            self.assertEqual(gen.returncode, 0, gen.stderr)
            secret_path = root / ".fortressgd.secret"
            self.assertTrue(secret_path.is_file())
            secret = secret_path.read_text(encoding="ascii").strip()
            self.assertEqual(len(secret), SECRET_HEX_LEN)
            self.assertTrue(_HEX64.fullmatch(secret))
            self.assertEqual(len(bytes.fromhex(secret)), SECRET_BYTES)
            self.assertEqual(stat.S_IMODE(secret_path.stat().st_mode), 0o600)
            gen_out = gen.stdout + gen.stderr
            self.assertNotIn(secret, gen_out)
            status = run_fortressgd("secret", "status", cwd=root)
            self.assertEqual(status.returncode, 0, status.stderr)
            status_out = status.stdout + status.stderr
            self.assertIn("present", status_out)
            self.assertNotIn(secret, status_out)

    def test_secret_generate_refuses_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_godot_stub(root)
            first = run_fortressgd("secret", "generate", cwd=root)
            self.assertEqual(first.returncode, 0, first.stderr)
            secret_path = root / ".fortressgd.secret"
            before = secret_path.read_text(encoding="ascii")
            second = run_fortressgd("secret", "generate", cwd=root)
            self.assertEqual(second.returncode, 1, second.stdout)
            self.assertIn("--force", second.stderr)
            self.assertIn("already exists", second.stderr)
            self.assertNotIn(before.strip(), second.stdout + second.stderr)
            self.assertEqual(secret_path.read_text(encoding="ascii"), before)

    def test_secret_generate_force_replaces(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_godot_stub(root)
            self.assertEqual(run_fortressgd("secret", "generate", cwd=root).returncode, 0)
            secret_path = root / ".fortressgd.secret"
            before = secret_path.read_text(encoding="ascii")
            forced = run_fortressgd("secret", "generate", "--force", cwd=root)
            self.assertEqual(forced.returncode, 0, forced.stderr)
            after = secret_path.read_text(encoding="ascii")
            self.assertNotEqual(after, before)
            self.assertEqual(len(after.strip()), SECRET_HEX_LEN)
            self.assertEqual(stat.S_IMODE(secret_path.stat().st_mode), 0o600)

    def test_secret_status_missing_and_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing = run_fortressgd("secret", "status", cwd=root)
            self.assertEqual(missing.returncode, 0, missing.stderr)
            miss_out = missing.stdout + missing.stderr
            self.assertIn("missing", miss_out)
            self.assertIn("Run:", miss_out)
            self.assertIn("fortressgd secret generate", miss_out)
            env = base_env()
            # Generate via --secret-file so cwd has no default file.
            other = root / "elsewhere.secret"
            gen = run_fortressgd(
                "--secret-file",
                str(other),
                "secret",
                "generate",
                cwd=root,
            )
            self.assertEqual(gen.returncode, 0, gen.stderr)
            secret = other.read_text(encoding="ascii").strip()
            self.assertNotIn(secret, gen.stdout + gen.stderr)
            env[ENV_NAME] = secret
            present = run_fortressgd("secret", "status", cwd=root, env=env)
            self.assertEqual(present.returncode, 0, present.stderr)
            present_out = present.stdout + present.stderr
            self.assertIn("present", present_out)
            self.assertIn(ENV_NAME, present_out)
            self.assertNotIn(secret, present_out)

    def test_doctor_valid_toml_ok_unknown_key_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_godot_stub(root)
            init = run_fortressgd("init", cwd=root)
            self.assertEqual(init.returncode, 0, init.stderr)
            ok = run_fortressgd("doctor", cwd=root)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            toml_path = root / ".fortressgd.toml"
            with toml_path.open("a", encoding="utf-8") as fh:
                fh.write("\n[bogus]\nnope = 1\n")
            bad = run_fortressgd("doctor", cwd=root)
            self.assertEqual(bad.returncode, 1)
            combined = bad.stdout + bad.stderr
            self.assertIn("bogus", combined)
            self.assertIn("error:", combined)
            self.assertIn("Run:", combined)
            self.assertRegex(combined, r"Run:\s*fortressgd\s+\S+")

    def test_doctor_fails_on_weak_or_placeholder_secret(self) -> None:
        for placeholder in ("00" * 32, "deadbeef" * 8, "0123456789abcdef" * 4, "ab" * 16 + "cd" * 16):
            with self.subTest(placeholder=placeholder[:8]):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    write_godot_stub(root)
                    self.assertEqual(run_fortressgd("init", cwd=root).returncode, 0)
                    env = base_env()
                    env[ENV_NAME] = placeholder
                    doc = run_fortressgd("doctor", cwd=root, env=env)
                    self.assertEqual(doc.returncode, 1, doc.stdout)
                    combined = doc.stdout + doc.stderr
                    self.assertIn("error:", combined)
                    self.assertIn("docs/secrets.md", combined)
                    self.assertIn("secret generate --force", combined)
                    self.assertNotIn(placeholder, combined)

    def test_doctor_fails_on_group_or_world_readable_secret_file(self) -> None:
        if os.name != "posix":
            self.skipTest("POSIX permissions only")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_godot_stub(root)
            self.assertEqual(run_fortressgd("init", cwd=root).returncode, 0)
            self.assertEqual(run_fortressgd("secret", "generate", cwd=root).returncode, 0)
            secret_path = root / ".fortressgd.secret"
            self.assertEqual(run_fortressgd("doctor", cwd=root).returncode, 0)
            secret_path.chmod(0o644)
            doc = run_fortressgd("doctor", cwd=root)
            self.assertEqual(doc.returncode, 1, doc.stdout)
            combined = doc.stdout + doc.stderr
            self.assertIn("0644", combined)
            self.assertIn("chmod 600", combined)
            self.assertNotIn(secret_path.read_text(encoding="ascii").strip(), combined)

    def test_doctor_rejects_tag_without_patches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_godot_stub(root)
            self.assertEqual(run_fortressgd("init", cwd=root).returncode, 0)
            toml = root / ".fortressgd.toml"
            toml.write_text(
                toml.read_text(encoding="utf-8").replace('godot = "4.6.2"', 'godot = "4.7.3"'), encoding="utf-8"
            )
            doc = run_fortressgd("doctor", cwd=root)
            self.assertEqual(doc.returncode, 1, doc.stdout)
            self.assertIn("4.7.3", doc.stderr)
            self.assertIn("4.6.2, 4.7.2", doc.stderr)
            toml.write_text(
                toml.read_text(encoding="utf-8").replace('godot = "4.7.3"', 'godot = "4.7.x"'), encoding="utf-8"
            )
            self.assertEqual(run_fortressgd("doctor", cwd=root).returncode, 0)

    def test_doctor_refuses_dotnet_project(self) -> None:
        for marker in ("Game.csproj", ".godot/mono"):
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                write_godot_stub(root)
                self.assertEqual(run_fortressgd("init", cwd=root).returncode, 0)
                plain = run_fortressgd("doctor", cwd=root)
                self.assertNotIn(".NET project", plain.stdout + plain.stderr)
                if marker.endswith(".csproj"):
                    (root / marker).write_text("<Project Sdk=\"Godot.NET.Sdk/4.6.2\" />\n", encoding="utf-8")
                else:
                    (root / marker).mkdir(parents=True)
                doc = run_fortressgd("doctor", cwd=root)
                self.assertEqual(doc.returncode, 1, doc.stdout + doc.stderr)
                self.assertIn("error: .NET project (found {0})".format(marker), doc.stderr)
                self.assertIn("C# scripts do not run", doc.stderr)
                self.assertIn("decompile to near-original C#", doc.stderr)
                self.assertIn("https://github.com/salaryman-inc/FortressGD/issues/44", doc.stderr)
                self.assertIn("Run: set allow_dotnet_unprotected = true under [production]", doc.stderr)

    def test_doctor_warns_on_dotnet_project_with_escape_hatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_godot_stub(root)
            self.assertEqual(run_fortressgd("init", cwd=root).returncode, 0)
            (root / "Game.csproj").write_text("<Project Sdk=\"Godot.NET.Sdk/4.6.2\" />\n", encoding="utf-8")
            toml = root / ".fortressgd.toml"
            text = toml.read_text(encoding="utf-8")
            self.assertIn("allow_dotnet_unprotected = false", text)
            toml.write_text(
                text.replace("allow_dotnet_unprotected = false", "allow_dotnet_unprotected = true"),
                encoding="utf-8",
            )
            doc = run_fortressgd("doctor", cwd=root)
            self.assertEqual(doc.returncode, 0, doc.stdout + doc.stderr)
            combined = doc.stdout + doc.stderr
            self.assertIn("warning: .NET project exported with [production].allow_dotnet_unprotected = true", combined)
            self.assertIn("C# scripts do not run", combined)
            self.assertIn("issues/44", combined)

    def test_doctor_warns_if_plugin_differs_from_cli_package(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_godot_stub(root)
            self.assertEqual(run_fortressgd("init", cwd=root).returncode, 0)
            plugin_gd = root / "addons" / "fortressgd" / "plugin.gd"
            plugin_gd.write_text(
                plugin_gd.read_text(encoding="utf-8") + "\n# drift\n",
                encoding="utf-8",
            )
            doc = run_fortressgd("doctor", cwd=root)
            self.assertEqual(doc.returncode, 0, doc.stderr)
            combined = doc.stdout + doc.stderr
            self.assertIn("warning", combined.lower())
            self.assertIn("differ", combined.lower())
            self.assertIn("Run:", combined)
            self.assertIn("fortressgd init", combined)

    def test_user_path_on_sample_project(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "sample"
            shutil.copytree(SAMPLE_PROJECT, root)
            init = run_fortressgd("init", cwd=root)
            self.assertEqual(init.returncode, 0, init.stderr)
            gen = run_fortressgd("secret", "generate", cwd=root)
            self.assertEqual(gen.returncode, 0, gen.stderr)
            secret = (root / ".fortressgd.secret").read_text(encoding="ascii").strip()
            status = run_fortressgd("secret", "status", cwd=root)
            self.assertEqual(status.returncode, 0)
            self.assertIn("present", status.stdout + status.stderr)
            self.assertNotIn(secret, status.stdout + status.stderr)
            doc = run_fortressgd("doctor", cwd=root)
            self.assertEqual(doc.returncode, 0, doc.stderr)


if __name__ == "__main__":
    unittest.main()
