"""Subprocess tests against shipped `fortressgd verify`."""

from __future__ import annotations

import json
import struct
import tempfile
import unittest
from pathlib import Path

from fortressgd.core.config import default_toml_text
from fortressgd.core.gdc import (
    FGDN_MAGIC,
    GDSC_MAGIC,
    TOKENIZER_VERSION,
    VARIANT_INT,
    VARIANT_NODE_PATH,
    VARIANT_PACKED_BYTE_ARRAY,
    VARIANT_STRING,
    VARIANT_STRING_NAME,
    encode_gdsc,
    encode_ident_entry,
    encode_identifier_token,
    has_debug_name_tables,
    parse_gdsc_engine_order,
)
from fortressgd.core.pack import PACK_DIR_ENCRYPTED, PACK_FILE_ENCRYPTED
from fortressgd.core.pack_dialect import (
    dialect_key_for_secret,
    dialect_params_for_secret,
    embed_exe_dialect,
    encode_dialect_index,
    encrypt_fae_directory,
    read_dialect_listing,
)
from fortressgd.core.pack_sign import apply_signature, public_key_for_secret, sign_index, verify_index
from fortressgd.core.secret import generate_secret_hex, read_secret_file, secret_bytes_from_hex
from fortressgd.core.string_table import (
    KIND_NODE_PATH,
    KIND_STRING,
    KIND_STRING_NAME,
    encrypt_constant,
    string_key_for_secret,
)
from tests.gdpc_fixture import embed_exe, make_gdpc
from tests.support import run_fortressgd, write_godot_stub

try:
    from compression import zstd as _zstd  # type: ignore[import-not-found]  # noqa: F401

    _HAVE_ZSTD = True
except ImportError:
    _HAVE_ZSTD = False


def _write_pck(directory: Path, name: str, paths: list[str], *, version: int = 3) -> Path:
    path = directory / name
    path.write_bytes(make_gdpc(paths, version=version))
    return path


class VerifyCliTests(unittest.TestCase):
    def test_clean_pck_and_exe_exit_0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pck = _write_pck(root, "game.pck", ["main.tscn", "main.gdc", "icon.svg"])
            exe = root / "game.exe"
            exe.write_bytes(embed_exe(make_gdpc(["main.tscn", "main.gdc"])))
            for artifact in (pck, exe):
                proc = run_fortressgd("verify", str(artifact), cwd=root)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("ok:", proc.stdout + proc.stderr)

    def test_each_leak_kind_exits_2_with_path(self) -> None:
        cases = [
            ("leaky.gd", "scripts/main.gd", "*.gd"),
            ("leaky.cs", "Net.cs", "*.cs"),
            ("leaky.blend", "hero.blend", "*.blend"),
            ("leaky.map", "out.fortressgd.map.json", "*.fortressgd.map.json"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, packed, pattern in cases:
                artifact = _write_pck(root, name + ".pck", ["main.tscn", packed])
                proc = run_fortressgd("verify", str(artifact), cwd=root)
                combined = proc.stdout + proc.stderr
                self.assertEqual(proc.returncode, 2, combined)
                self.assertIn("error:", combined)
                self.assertIn("Run:", combined)
                self.assertIn(packed, combined)
                self.assertIn(pattern, combined)

    def test_include_allowlist_exempts_gd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_godot_stub(root)
            text = default_toml_text().replace("include = []", 'include = ["*.gd"]')
            text = text.replace("dialect = true", "dialect = false")
            (root / ".fortressgd.toml").write_text(text, encoding="utf-8")
            pck = _write_pck(root, "mods.pck", ["main.tscn", "mods/hook.gd"])
            proc = run_fortressgd("verify", str(pck), cwd=root)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_custom_exclude_from_toml_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_godot_stub(root)
            text = default_toml_text().replace("dialect = true", "dialect = false")
            text = text.replace('  "*.tmp",\n', '  "*.tmp",\n  "design_docs/*",\n')
            self.assertIn("design_docs/*", text)
            (root / ".fortressgd.toml").write_text(text, encoding="utf-8")
            pck = _write_pck(root, "game.pck", ["main.tscn", "design_docs/notes.txt"])
            proc = run_fortressgd("verify", str(pck), cwd=root)
            combined = proc.stdout + proc.stderr
            self.assertEqual(proc.returncode, 2, combined)
            self.assertIn("design_docs/notes.txt", combined)
            self.assertIn("(design_docs/*)", combined)

    def test_pdb_in_pack_or_next_to_artifact_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inside = _write_pck(root, "inside.pck", ["main.tscn", "Game.pdb"])
            proc = run_fortressgd("verify", str(inside), cwd=root)
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertIn("Game.pdb", proc.stderr)
        for rel in ("Game.pdb", "data_Game_linuxbsd_x86_64/Game.pdb"):
            with self.subTest(rel=rel), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                build = root / "build"
                build.mkdir()
                exe = build / "game.x86_64"
                exe.write_bytes(embed_exe(make_gdpc(["main.tscn"])))
                clean = run_fortressgd("verify", str(exe), cwd=root)
                self.assertEqual(clean.returncode, 0, clean.stdout + clean.stderr)
                pdb = build / rel
                pdb.parent.mkdir(parents=True, exist_ok=True)
                pdb.write_bytes(b"Microsoft C/C++ MSF 7.00")
                proc = run_fortressgd("verify", str(exe), cwd=root)
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertIn(rel, proc.stderr)
                self.assertIn("next to the artifact", proc.stderr)

    def test_source_map_next_to_artifact_exits_2(self) -> None:
        # Older FortressGD wrote <artifact>.fortressgd.map.json beside the export;
        # anyone given the build folder would get the full rename map.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build = root / "build"
            build.mkdir()
            exe = build / "game.x86_64"
            exe.write_bytes(embed_exe(make_gdpc(["main.tscn"])))
            clean = run_fortressgd("verify", str(exe), cwd=root)
            self.assertEqual(clean.returncode, 0, clean.stdout + clean.stderr)
            (build / "game.x86_64.fortressgd.map.json").write_text('{"identifiers": {}}', encoding="utf-8")
            proc = run_fortressgd("verify", str(exe), cwd=root)
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertIn("game.x86_64.fortressgd.map.json", proc.stderr)
            self.assertIn("reverses mangling", proc.stderr)

    def test_shader_with_comments_exits_2(self) -> None:
        commented = b"shader_type canvas_item;\n// tint from the boss fight\nvoid fragment() { COLOR.r = 1.0; }\n"
        clean = b'shader_type canvas_item;\n#include "res://lib/noise.gdshaderinc"\nvoid fragment() { COLOR.r = 1.0 / 2.0; }\n'
        block = b"float n(vec2 p) { return 0.0; } /* TODO: better noise */\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ok = root / "ok.pck"
            ok.write_bytes(make_gdpc(["main.tscn", "fx/tint.gdshader"], contents={"fx/tint.gdshader": clean}))
            self.assertEqual(run_fortressgd("verify", str(ok), cwd=root).returncode, 0)
            for name, path, body in (("line", "fx/tint.gdshader", commented), ("block", "lib/noise.gdshaderinc", block)):
                with self.subTest(name):
                    pck = root / (name + ".pck")
                    pck.write_bytes(make_gdpc(["main.tscn", path], contents={path: body}))
                    proc = run_fortressgd("verify", str(pck), cwd=root)
                    self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                    self.assertIn(path, proc.stderr)
                    self.assertIn("shader-source: comments", proc.stderr)

    def test_shader_comment_check_respects_include(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_godot_stub(root)
            text = default_toml_text().replace("dialect = true", "dialect = false")
            text = text.replace("include = []", 'include = ["fx/*.gdshader"]')
            (root / ".fortressgd.toml").write_text(text, encoding="utf-8")
            pck = root / "game.pck"
            pck.write_bytes(make_gdpc(["fx/tint.gdshader"], contents={"fx/tint.gdshader": b"// ok\n"}))
            self.assertEqual(run_fortressgd("verify", str(pck), cwd=root).returncode, 0)

    def test_encrypted_shader_body_is_inspected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = self._derived_key_project(root)
            key = dialect_key_for_secret(secret, "4.6.2")
            body = encrypt_fae_directory(b"// secret technique\nshader_type spatial;\n", key, bytes(16))
            pck = root / "game.pck"
            pck.write_bytes(make_gdpc(
                ["main.tscn", "fx/a.gdshader"], contents={"fx/a.gdshader": body},
                file_flags={"fx/a.gdshader": PACK_FILE_ENCRYPTED},
            ))
            self.assertNotIn(b"secret technique", pck.read_bytes())
            proc = run_fortressgd("verify", str(pck), cwd=root)
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertIn("fx/a.gdshader", proc.stderr)
            (root / ".fortressgd.secret").unlink()
            no_key = run_fortressgd("verify", str(pck), cwd=root)
            self.assertEqual(no_key.returncode, 2, no_key.stdout + no_key.stderr)
            self.assertIn("project secret", no_key.stderr)

    def test_missing_and_unreadable_exit_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing = run_fortressgd("verify", str(root / "nope.pck"), cwd=root)
            combined = missing.stdout + missing.stderr
            self.assertEqual(missing.returncode, 1)
            self.assertIn("error:", combined)
            self.assertIn("Run:", combined)
            garbage = root / "garbage.pck"
            garbage.write_bytes(b"not-gdpc")
            bad = run_fortressgd("verify", str(garbage), cwd=root)
            bad_out = bad.stdout + bad.stderr
            self.assertEqual(bad.returncode, 1)
            self.assertIn("error:", bad_out)
            self.assertIn("Run:", bad_out)

    def test_verify_twice_is_consistent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            clean = _write_pck(root, "clean.pck", ["main.tscn"])
            leak = _write_pck(root, "leak.pck", ["main.gd"])
            codes_clean = []
            codes_leak = []
            for _ in range(2):
                a = run_fortressgd("verify", str(clean), cwd=root)
                b = run_fortressgd("verify", str(leak), cwd=root)
                codes_clean.append(a.returncode)
                codes_leak.append(b.returncode)
                self.assertIn("ok:", a.stdout + a.stderr)
                self.assertIn("main.gd", b.stdout + b.stderr)
            self.assertEqual(codes_clean, [0, 0])
            self.assertEqual(codes_leak, [2, 2])

    def _derived_key_project(self, root: Path) -> bytes:
        """The README's derived-key flow: dialect = false, encrypted stock pack."""
        write_godot_stub(root)
        text = default_toml_text().replace("dialect = true", "dialect = false")
        (root / ".fortressgd.toml").write_text(text, encoding="utf-8")
        self.assertEqual(run_fortressgd("secret", "generate", cwd=root).returncode, 0)
        return secret_bytes_from_hex(read_secret_file(root / ".fortressgd.secret"))

    def test_stock_encrypted_directory_with_secret_lists_and_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = self._derived_key_project(root)
            pck = root / "game.pck"
            pck.write_bytes(
                make_gdpc(
                    ["main.tscn", "main.gdc", "icon.png"],
                    flags=PACK_DIR_ENCRYPTED,
                    aes_key=dialect_key_for_secret(secret, "4.6.2"),
                )
            )
            exe = root / "game.exe"
            exe.write_bytes(embed_exe(pck.read_bytes()))
            for artifact in (pck, exe):
                proc = run_fortressgd("verify", str(artifact), cwd=root)
                combined = proc.stdout + proc.stderr
                self.assertEqual(proc.returncode, 0, combined)
                self.assertIn("3 packed files", combined)
                self.assertNotIn(secret.hex(), combined)

    def _encrypted_dir_pack(self, secret: bytes, plaintext: set[str]) -> bytes:
        """An encrypted-directory pack whose bodies are encrypted except `plaintext`."""
        key = dialect_key_for_secret(secret, "4.6.2")
        bodies = {"main.tscn": b"[gd_scene format=3]\n", "main.gdc": b"GDSC" + bytes(32), "icon.png": b"\x89PNG" + bytes(64)}
        contents = {}
        file_flags = {}
        for i, (path, body) in enumerate(bodies.items()):
            if path in plaintext:
                contents[path] = body
            else:
                contents[path] = encrypt_fae_directory(body, key, bytes([i]) * 16)
                file_flags[path] = PACK_FILE_ENCRYPTED
        return make_gdpc(
            list(bodies), flags=PACK_DIR_ENCRYPTED, aes_key=key, contents=contents, file_flags=file_flags
        )

    def test_encrypted_directory_without_any_encrypted_body_exits_2(self) -> None:
        # Godot's default: encrypt_pck on, Encryption Include Filters empty, so only
        # the directory is encrypted and every body ships readable.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = self._derived_key_project(root)
            pck = root / "game.pck"
            pck.write_bytes(self._encrypted_dir_pack(secret, {"main.tscn", "main.gdc", "icon.png"}))
            proc = run_fortressgd("verify", str(pck), cwd=root)
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            for path in ("main.tscn", "main.gdc", "icon.png"):
                self.assertIn(path, proc.stderr)
            self.assertIn("Encryption Include Filters was empty", proc.stderr)

    def test_encrypted_directory_with_plaintext_script_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = self._derived_key_project(root)
            pck = root / "game.pck"
            pck.write_bytes(self._encrypted_dir_pack(secret, {"main.gdc"}))
            proc = run_fortressgd("verify", str(pck), cwd=root)
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertIn("main.gdc (unencrypted script body)", proc.stderr)
            self.assertNotIn("main.tscn", proc.stderr)

    def test_encrypted_directory_may_leave_media_plaintext(self) -> None:
        # A preset filter such as "*.gdc, *.tscn" is the project's choice.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = self._derived_key_project(root)
            pck = root / "game.pck"
            pck.write_bytes(self._encrypted_dir_pack(secret, {"icon.png"}))
            proc = run_fortressgd("verify", str(pck), cwd=root)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_include_allowlist_exempts_plaintext_script_body(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = self._derived_key_project(root)
            toml = root / ".fortressgd.toml"
            toml.write_text(
                toml.read_text(encoding="utf-8").replace("include = []", 'include = ["main.gdc"]'),
                encoding="utf-8",
            )
            pck = root / "game.pck"
            pck.write_bytes(self._encrypted_dir_pack(secret, {"main.gdc"}))
            proc = run_fortressgd("verify", str(pck), cwd=root)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_stock_encrypted_directory_leak_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = self._derived_key_project(root)
            pck = root / "game.pck"
            pck.write_bytes(
                make_gdpc(
                    ["main.tscn", "main.gd"],
                    flags=PACK_DIR_ENCRYPTED,
                    aes_key=dialect_key_for_secret(secret, "4.6.2"),
                )
            )
            proc = run_fortressgd("verify", str(pck), cwd=root)
            combined = proc.stdout + proc.stderr
            self.assertEqual(proc.returncode, 2, combined)
            self.assertIn("main.gd", combined)

    def test_stock_encrypted_directory_without_secret_exits_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = self._derived_key_project(root)
            pck = root / "game.pck"
            pck.write_bytes(
                make_gdpc(["main.tscn"], flags=PACK_DIR_ENCRYPTED, aes_key=dialect_key_for_secret(secret, "4.6.2"))
            )
            (root / ".fortressgd.secret").unlink()
            proc = run_fortressgd("verify", str(pck), cwd=root)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("FORTRESSGD_SECRET", proc.stderr)
            self.assertIn("encrypted pack directory", proc.stderr)

    def test_stock_encrypted_directory_wrong_secret_exits_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._derived_key_project(root)
            other = secret_bytes_from_hex(generate_secret_hex())
            pck = root / "game.pck"
            pck.write_bytes(
                make_gdpc(["main.tscn"], flags=PACK_DIR_ENCRYPTED, aes_key=dialect_key_for_secret(other, "4.6.2"))
            )
            proc = run_fortressgd("verify", str(pck), cwd=root)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("invalid key", proc.stderr)

    def _dialect_project(self, root: Path) -> bytes:
        write_godot_stub(root)
        self.assertEqual(run_fortressgd("init", cwd=root).returncode, 0)
        self.assertEqual(run_fortressgd("secret", "generate", cwd=root).returncode, 0)
        secret = secret_bytes_from_hex(read_secret_file(root / ".fortressgd.secret"))
        return secret

    def test_dialect_clean_and_leak_twice(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = self._dialect_project(root)
            magic, perm, key = dialect_params_for_secret(secret, "4.6.2")
            clean = root / "clean-dialect.pck"
            leak = root / "leak-dialect.pck"
            clean.write_bytes(
                encode_dialect_index(
                    ["main.tscn", "main.gdc"],
                    magic=magic,
                    perm=perm,
                    flags=PACK_DIR_ENCRYPTED,
                    aes_key=key,
                )
            )
            leak.write_bytes(
                encode_dialect_index(
                    ["main.tscn", "scripts/main.gd"],
                    magic=magic,
                    perm=perm,
                    flags=PACK_DIR_ENCRYPTED,
                    aes_key=key,
                )
            )
            codes_clean = []
            codes_leak = []
            for _ in range(2):
                a = run_fortressgd("verify", str(clean), cwd=root)
                b = run_fortressgd("verify", str(leak), cwd=root)
                a_out = a.stdout + a.stderr
                b_out = b.stdout + b.stderr
                codes_clean.append(a.returncode)
                codes_leak.append(b.returncode)
                self.assertEqual(a.returncode, 0, a_out)
                self.assertIn("ok:", a_out)
                self.assertIn("2 packed files", a_out)
                self.assertEqual(b.returncode, 2, b_out)
                self.assertIn("error:", b_out)
                self.assertIn("Run:", b_out)
                self.assertIn("scripts/main.gd", b_out)
            self.assertEqual(codes_clean, [0, 0])
            self.assertEqual(codes_leak, [2, 2])

    def _enable_flags(
        self,
        root,
        *,
        nameless: bool = False,
        sign_packs: bool = False,
        dialect: bool | None = None,
        encrypt_strings: bool = False,
        plain_strings: list[str] | None = None,
    ) -> None:
        path = root / ".fortressgd.toml"
        text = path.read_text(encoding="utf-8") if path.is_file() else default_toml_text()
        if dialect is False:
            text = text.replace("dialect = true", "dialect = false")
        if dialect is True:
            text = text.replace("dialect = false", "dialect = true")
        if nameless:
            text = text.replace("nameless_bytecode = false", "nameless_bytecode = true")
        if sign_packs:
            text = text.replace("sign_packs = false", "sign_packs = true")
        if encrypt_strings:
            text = text.replace("encrypt_strings = false", "encrypt_strings = true")
        if plain_strings is not None:
            text = text.replace("plain_strings = []", "plain_strings = {0}".format(json.dumps(plain_strings)))
        path.write_text(text, encoding="utf-8")

    def test_nameless_identifier_tokens_require_fgdn_before_tokens(self) -> None:
        """Engine _binary_to_token looks up identifiers[] while walking tokens.

        A nameless blob with IDENTIFIER tokens must load FGDN first. The old
        trailer-after-tokens layout raises 'out of bounds' on the real lookup.
        """
        blob = encode_gdsc(["health", "attack"], nameless=True, token_count=2)
        names, resolved = parse_gdsc_engine_order(blob)
        self.assertEqual(names, ["health", "attack"])
        self.assertEqual(resolved, 2)

        tokens = encode_identifier_token(0) + encode_identifier_token(1)
        fgdn = FGDN_MAGIC + struct.pack("<I", 2)
        fgdn += encode_ident_entry("health") + encode_ident_entry("attack")
        # Buggy layout: tokens, then FGDN (what 0003 did before the fix).
        contents = struct.pack("<IIII", 0, 0, 0, 2) + tokens + fgdn
        buggy = GDSC_MAGIC + struct.pack("<II", TOKENIZER_VERSION, 0) + contents
        with self.assertRaises(ValueError) as ctx:
            parse_gdsc_engine_order(buggy)
        self.assertIn("out of bounds", str(ctx.exception).lower())

    def test_nameless_moves_line_starts_into_fgdn(self) -> None:
        """The binary tokenizer rebuilds NEWLINE and INDENT tokens from the line
        and column table (scan()), so nameless bytecode moves it into FGDN with
        the names instead of dropping it (#73). The stock tables stay empty."""
        named = encode_gdsc(["health", "attack"], token_line_count=2, token_count=2)
        nameless = encode_gdsc(["health", "attack"], nameless=True, token_line_count=2, token_count=2)
        self.assertTrue(has_debug_name_tables(named))
        self.assertFalse(has_debug_name_tables(nameless))
        self.assertEqual(struct.unpack_from("<IIII", nameless, 12), (0, 0, 0, 2))
        # The same 2 line starts (16 bytes each in the stock tables, 12 in FGDN).
        fgdn = nameless.index(FGDN_MAGIC)
        names = encode_ident_entry("health") + encode_ident_entry("attack")
        starts = nameless[fgdn + 8 + len(names) :]
        self.assertEqual(struct.unpack_from("<7I", starts), (2, 0, 1, 1, 1, 2, 1))
        self.assertEqual(starts[28:], encode_identifier_token(0) + encode_identifier_token(1))
        self.assertEqual(parse_gdsc_engine_order(nameless), (["health", "attack"], 2))
        # A line table cut short fails, as the engine does.
        cut = encode_gdsc(["health"], nameless=True, token_line_count=1)
        with self.assertRaises(ValueError) as ctx:
            parse_gdsc_engine_order(cut[:-4])
        self.assertIn("FGDN line table", str(ctx.exception))

    def test_nameless_bytecode_verify_on_and_off(self) -> None:
        named = encode_gdsc(["health", "my_attack"], nameless=False)
        nameless = encode_gdsc(["health", "my_attack"], nameless=True)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_godot_stub(root)
            self.assertEqual(run_fortressgd("init", cwd=root).returncode, 0)
            self._enable_flags(root, nameless=False, dialect=False)
            named_pck = root / "named.pck"
            nameless_pck = root / "nameless.pck"
            named_pck.write_bytes(make_gdpc(["main.tscn", "main.gdc"], contents={"main.gdc": named}))
            nameless_pck.write_bytes(
                make_gdpc(["main.tscn", "main.gdc"], contents={"main.gdc": nameless})
            )
            off_named = run_fortressgd("verify", str(named_pck), cwd=root)
            off_nameless = run_fortressgd("verify", str(nameless_pck), cwd=root)
            self.assertEqual(off_named.returncode, 0, off_named.stdout + off_named.stderr)
            self.assertEqual(off_nameless.returncode, 0, off_nameless.stdout + off_nameless.stderr)
            self._enable_flags(root, nameless=True, dialect=False)
            on_named = run_fortressgd("verify", str(named_pck), cwd=root)
            on_nameless = run_fortressgd("verify", str(nameless_pck), cwd=root)
            named_out = on_named.stdout + on_named.stderr
            nameless_out = on_nameless.stdout + on_nameless.stderr
            self.assertEqual(on_named.returncode, 2, named_out)
            self.assertIn("error:", named_out)
            self.assertIn("main.gdc", named_out)
            self.assertEqual(on_nameless.returncode, 0, nameless_out)
            self.assertIn("ok:", nameless_out)

    def _nameless_encrypted_pack(self, root: Path, body: bytes, *, key: bytes | None) -> Path:
        """dialect = false, nameless on; main.gdc body encrypted with the derived key."""
        pck = root / "game.pck"
        enc = encrypt_fae_directory(body, key, bytes(range(16, 32))) if key else body
        pck.write_bytes(
            make_gdpc(
                ["main.tscn", "main.gdc"],
                contents={"main.gdc": enc},
                file_flags={"main.gdc": PACK_FILE_ENCRYPTED},
            )
        )
        return pck

    def _nameless_project(self, root: Path) -> bytes:
        secret = self._derived_key_project(root)
        self._enable_flags(root, nameless=True, dialect=False)
        return secret

    def test_nameless_encrypted_named_gdc_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = self._nameless_project(root)
            key = dialect_key_for_secret(secret, "4.6.2")
            named = encode_gdsc(["health", "speed"], nameless=False, token_line_count=1)
            pck = self._nameless_encrypted_pack(root, named, key=key)
            self.assertNotIn(b"GDSC", pck.read_bytes())
            proc = run_fortressgd("verify", str(pck), cwd=root)
            combined = proc.stdout + proc.stderr
            self.assertEqual(proc.returncode, 2, combined)
            self.assertIn("main.gdc", combined)
            self.assertIn("debug name tables", combined)

    def test_nameless_encrypted_nameless_gdc_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = self._nameless_project(root)
            key = dialect_key_for_secret(secret, "4.6.2")
            pck = self._nameless_encrypted_pack(root, encode_gdsc(["health"], nameless=True), key=key)
            proc = run_fortressgd("verify", str(pck), cwd=root)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_nameless_encrypted_without_secret_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = self._nameless_project(root)
            key = dialect_key_for_secret(secret, "4.6.2")
            pck = self._nameless_encrypted_pack(root, encode_gdsc(["health"], nameless=True), key=key)
            (root / ".fortressgd.secret").unlink()
            proc = run_fortressgd("verify", str(pck), cwd=root)
            combined = proc.stdout + proc.stderr
            self.assertEqual(proc.returncode, 2, combined)
            self.assertIn("project secret", combined)
            self.assertIn("encrypted .gdc", combined)

    def _compressed_gdsc(self, contents: bytes, frame: bytes | None = None) -> bytes:
        body = frame if frame is not None else b"\x28\xb5\x2f\xfd" + b"\x00" * 8
        return GDSC_MAGIC + struct.pack("<II", TOKENIZER_VERSION, len(contents)) + body

    # ------------------------------------------------------------ encrypt_strings (#19)

    _LITERALS = [
        (VARIANT_STRING, "FortressGD sample project"),
        (VARIANT_STRING_NAME, "on_hit"),
        (VARIANT_NODE_PATH, "../Player:position"),
        (VARIANT_INT, 64),
    ]

    def _strings_gdc(self, key: bytes | None, keep: tuple[str, ...] = ()) -> bytes:
        """main.gdc with _LITERALS, encrypted under ``key`` (None: as text)."""
        kinds = {VARIANT_STRING: KIND_STRING, VARIANT_STRING_NAME: KIND_STRING_NAME, VARIANT_NODE_PATH: KIND_NODE_PATH}
        constants = []
        for vtype, value in self._LITERALS:
            if key is not None and vtype in kinds and value not in keep:
                constants.append((VARIANT_PACKED_BYTE_ARRAY, encrypt_constant(key, kinds[vtype], value)))
            else:
                constants.append((vtype, value))
        return encode_gdsc(["health"], token_line_count=1, constants=constants)

    def _strings_project(self, root: Path, plain: list[str] | None = None) -> tuple[bytes, bytes]:
        secret = self._derived_key_project(root)
        self._enable_flags(root, dialect=False, encrypt_strings=True, plain_strings=plain)
        return secret, dialect_key_for_secret(secret, "4.6.2")

    def test_encrypt_strings_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret, key = self._strings_project(root)
            skey = string_key_for_secret(secret, "4.6.2")
            cases = (
                ("encrypted", self._strings_gdc(skey), 0, None),
                ("plain", self._strings_gdc(None), 2, "main.gdc: 3 string constant(s) as plain text"),
                ("one plain", self._strings_gdc(skey, keep=("on_hit",)), 2, "main.gdc: 1 string constant(s) as plain text"),
                (
                    "other key",
                    self._strings_gdc(string_key_for_secret(secret, "4.6.2", key_epoch=1)),
                    2,
                    "main.gdc: 3 encrypted string constant(s) that do not decrypt with this build's string key",
                ),
                ("pack key", self._strings_gdc(key), 2, "do not decrypt with this build's string key"),
            )
            for name, body, code, message in cases:
                with self.subTest(case=name):
                    pck = self._nameless_encrypted_pack(root, body, key=key)
                    proc = run_fortressgd("verify", str(pck), cwd=root)
                    combined = proc.stdout + proc.stderr
                    self.assertEqual(proc.returncode, code, combined)
                    if message:
                        self.assertIn("string literals not encrypted in packed .gdc (encrypt_strings)", combined)
                        self.assertIn(message, combined)
                    # Counts only: a leaked literal must not reach a CI log.
                    for _vtype, value in self._LITERALS:
                        if isinstance(value, str):
                            self.assertNotIn(value, combined)
                    self.assertNotIn(skey.hex(), combined)

    def test_encrypt_strings_off_accepts_plain_literals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = self._derived_key_project(root)
            self._enable_flags(root, dialect=False)
            key = dialect_key_for_secret(secret, "4.6.2")
            pck = self._nameless_encrypted_pack(root, self._strings_gdc(None), key=key)
            proc = run_fortressgd("verify", str(pck), cwd=root)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_encrypt_strings_plain_strings_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret, key = self._strings_project(root, plain=["on_hit"])
            skey = string_key_for_secret(secret, "4.6.2")
            pck = self._nameless_encrypted_pack(root, self._strings_gdc(skey, keep=("on_hit",)), key=key)
            proc = run_fortressgd("verify", str(pck), cwd=root)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            # The allowlist matches whole texts only.
            pck = self._nameless_encrypted_pack(
                root, self._strings_gdc(skey, keep=("on_hit", "../Player:position")), key=key
            )
            proc = run_fortressgd("verify", str(pck), cwd=root)
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertIn("1 string constant(s) as plain text", proc.stdout + proc.stderr)

    def test_encrypt_strings_without_secret_exits_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._strings_project(root)
            pck = root / "game.pck"
            pck.write_bytes(make_gdpc(["main.tscn", "main.gdc"], contents={"main.gdc": self._strings_gdc(None)}))
            (root / ".fortressgd.secret").unlink()
            proc = run_fortressgd("verify", str(pck), cwd=root)
            combined = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0, combined)
            self.assertIn("secret", combined)

    @unittest.skipIf(_HAVE_ZSTD, "zstd available; compressed .gdc decodes instead")
    def test_encrypt_strings_compressed_gdc_message(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._strings_project(root)
            pck = root / "game.pck"
            pck.write_bytes(
                make_gdpc(["main.tscn", "main.gdc"], contents={"main.gdc": self._compressed_gdsc(b"\x00" * 32)})
            )
            proc = run_fortressgd("verify", str(pck), cwd=root)
            combined = proc.stdout + proc.stderr
            self.assertEqual(proc.returncode, 2, combined)
            self.assertIn("encrypt_strings verify needs", combined)
            self.assertIn("Binary tokens", combined)
            self.assertIn("main.gdc", combined)

    @unittest.skipIf(_HAVE_ZSTD, "zstd available; compressed .gdc decodes instead")
    def test_nameless_compressed_gdc_message(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_godot_stub(root)
            self.assertEqual(run_fortressgd("init", cwd=root).returncode, 0)
            self._enable_flags(root, nameless=True, dialect=False)
            blob = self._compressed_gdsc(b"\x00" * 32)
            pck = root / "game.pck"
            pck.write_bytes(make_gdpc(["main.tscn", "main.gdc"], contents={"main.gdc": blob}))
            proc = run_fortressgd("verify", str(pck), cwd=root)
            combined = proc.stdout + proc.stderr
            self.assertEqual(proc.returncode, 2, combined)
            self.assertIn("Binary tokens", combined)
            self.assertIn("Python 3.14", combined)
            self.assertIn("main.gdc", combined)

    @unittest.skipUnless(_HAVE_ZSTD, "needs compression.zstd (Python 3.14+)")
    def test_nameless_compressed_gdc_decodes(self) -> None:
        from compression import zstd  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_godot_stub(root)
            self.assertEqual(run_fortressgd("init", cwd=root).returncode, 0)
            self._enable_flags(root, nameless=True, dialect=False)
            for name, nameless, expected in (("named", False, 2), ("nameless", True, 0)):
                contents = encode_gdsc(["health"], nameless=nameless, token_line_count=1)[12:]
                blob = self._compressed_gdsc(contents, zstd.compress(contents))
                pck = root / (name + ".pck")
                pck.write_bytes(make_gdpc(["main.tscn", "main.gdc"], contents={"main.gdc": blob}))
                proc = run_fortressgd("verify", str(pck), cwd=root)
                self.assertEqual(proc.returncode, expected, name + ": " + proc.stdout + proc.stderr)

    def test_sign_packs_encrypted_dialect_index_range(self) -> None:
        secret = bytes(range(1, 33))
        magic, perm, key = dialect_params_for_secret(secret, "4.6.2")
        body = b"B" * 37
        pck = encode_dialect_index(
            ["main.tscn", "main.gdc"], magic=magic, perm=perm, flags=PACK_DIR_ENCRYPTED,
            aes_key=key, contents={"main.gdc": body},
        )
        exe = embed_exe_dialect(pck, magic)
        for data in (pck, exe):
            listing = read_dialect_listing(data, magic=magic, perm=perm, aes_key=key)
            index = listing.index_bytes(data)
            # Engine formula (0005-pack-signatures.patch): dir_abs + 4 + 16 + 8 + 16 + padded(length).
            length = struct.unpack_from("<Q", data, listing.dir_abs + 4 + 16)[0]
            engine_end = listing.dir_abs + 4 + 16 + 8 + 16 + length + (16 - length % 16) % 16
            self.assertEqual(listing.dir_end, engine_end)
            self.assertEqual(index, data[listing.dir_abs : engine_end])
            # The range ends at the end of the encrypted blob, not at EOF / the bodies.
            self.assertLess(listing.dir_end, len(data))
            self.assertNotIn(body, index)
            self.assertNotIn(b"GDPC", index[-12:])

    def test_sign_packs_encrypted_stock_index_range(self) -> None:
        key = bytes(range(32))
        data = make_gdpc(["main.tscn", "main.gdc"], flags=PACK_DIR_ENCRYPTED, aes_key=key, contents={"main.gdc": b"C" * 21})
        from fortressgd.core.pack_dialect import STOCK_INDEX_PERM, STOCK_PACK_MAGIC, read_dialect_listing_at

        listing = read_dialect_listing_at(data, 0, magic=STOCK_PACK_MAGIC, perm=STOCK_INDEX_PERM, aes_key=key)
        self.assertEqual(listing.dir_end, listing.file_base)
        self.assertEqual(listing.index_bytes(data), data[listing.dir_abs : listing.file_base])

    def test_sign_packs_valid_missing_and_wrong(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = self._dialect_project(root)
            self._enable_flags(root, sign_packs=True, dialect=True)
            magic, perm, key = dialect_params_for_secret(secret, "4.6.2")
            unsigned = root / "unsigned.pck"
            unsigned.write_bytes(
                encode_dialect_index(
                    ["main.tscn", "main.gdc"],
                    magic=magic,
                    perm=perm,
                    flags=PACK_DIR_ENCRYPTED,
                    aes_key=key,
                    contents={
                        "main.gdc": encrypt_fae_directory(
                            encode_gdsc(["x"], nameless=True), key, bytes(range(16, 32))
                        )
                    },
                    file_flags={"main.gdc": PACK_FILE_ENCRYPTED},
                )
            )
            from fortressgd.core.pack_dialect import read_dialect_listing

            data = unsigned.read_bytes()
            listing = read_dialect_listing(
                data, magic=magic, perm=perm, aes_key=key, source=str(unsigned)
            )
            index = listing.index_bytes(data)
            good_sig = sign_index(index, secret, "4.6.2")
            pubkey = public_key_for_secret(secret, "4.6.2")
            self.assertTrue(verify_index(index, good_sig, pubkey))
            # #20: the signature covers the directory bytes alone, which is what the
            # template's verifier (0005) checks; no fixed prefix names the tool.
            from fortressgd.core import ed25519

            self.assertTrue(ed25519.verify(pubkey, index, good_sig))
            other = bytes((b + 3) % 256 for b in secret)
            self.assertFalse(verify_index(index, sign_index(index, other, "4.6.2"), pubkey))
            signed = root / "signed.pck"
            signed.write_bytes(apply_signature(data, good_sig, listing.pck_start, listing.version))
            wrong = root / "wrong.pck"
            wrong.write_bytes(
                apply_signature(
                    data, sign_index(index, other, "4.6.2"), listing.pck_start, listing.version
                )
            )
            ok = run_fortressgd("verify", str(signed), cwd=root)
            missing = run_fortressgd("verify", str(unsigned), cwd=root)
            bad = run_fortressgd("verify", str(wrong), cwd=root)
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            self.assertIn("ok:", ok.stdout + ok.stderr)
            self.assertEqual(missing.returncode, 2, missing.stdout + missing.stderr)
            self.assertIn("signature", (missing.stdout + missing.stderr).lower())
            self.assertEqual(bad.returncode, 2, bad.stdout + bad.stderr)

    def test_sign_packs_off_accepts_unsigned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_godot_stub(root)
            self.assertEqual(run_fortressgd("init", cwd=root).returncode, 0)
            self._enable_flags(root, sign_packs=False, dialect=False)
            pck = root / "plain.pck"
            pck.write_bytes(make_gdpc(["main.tscn"]))
            proc = run_fortressgd("verify", str(pck), cwd=root)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
