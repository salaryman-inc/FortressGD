"""Patch series layout and git apply --check against Godot stable tags."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from fortressgd.core.errors import ToolError
from fortressgd.core.patches import git_apply_check, git_apply_series, patch_files, require_series
from tests.support import PKG, ROOT, run_fortressgd, seed_mini_godot_tree, write_godot_stub

KEYDOT_ANCHOR = "Can't open encrypted pack directory."

# Godot error macros that compile (some of) their arguments in as text, and how
# many leading arguments each stringifies.
_STRINGIFYING_MACROS = {
    "ERR_FAIL_COND": 1, "ERR_FAIL_COND_V": 1, "ERR_FAIL_COND_MSG": 1, "ERR_FAIL_COND_V_MSG": 1,
    "ERR_CONTINUE": 1, "ERR_CONTINUE_MSG": 1, "ERR_BREAK": 1, "ERR_BREAK_MSG": 1,
    "CRASH_COND": 1, "CRASH_COND_MSG": 1, "DEV_ASSERT": 1,
    "ERR_FAIL_NULL": 1, "ERR_FAIL_NULL_V": 1, "ERR_FAIL_NULL_MSG": 1, "ERR_FAIL_NULL_V_MSG": 1,
    "ERR_FAIL_INDEX": 2, "ERR_FAIL_INDEX_V": 2, "ERR_FAIL_INDEX_MSG": 2, "ERR_FAIL_INDEX_V_MSG": 2,
    "ERR_FAIL_UNSIGNED_INDEX": 2, "ERR_FAIL_UNSIGNED_INDEX_V": 2, "CRASH_BAD_INDEX": 2,
}


# Sources compiled into templates; a patch may also touch build scripts.
_COMPILED_SUFFIXES = (".c", ".cc", ".cpp", ".h", ".hpp", ".inc", ".m", ".mm")


def _added_code_lines(patch: Path) -> list[tuple[int, str]]:
    """(line number, code) for each line a patch adds to a C, C++ or Objective-C
    source, comments removed."""
    out = []
    in_block = False
    compiled = False
    for number, line in enumerate(patch.read_text(encoding="utf-8").splitlines(), 1):
        if line.startswith("+++"):
            compiled = line.endswith(_COMPILED_SUFFIXES)
            continue
        if not compiled or not line.startswith("+"):
            continue
        code = line[1:]
        stripped = code.strip()
        if in_block:
            if "*/" in stripped:
                in_block = False
            continue
        if stripped.startswith("/*"):
            in_block = "*/" not in stripped
            continue
        if stripped.startswith(("//", "*")):
            continue
        out.append((number, code.split("//", 1)[0]))
    return out


def _lines_under(source: str, define: str) -> str:
    """The lines inside `#ifdef <define>` blocks (their #else branches excluded)."""
    out: list[str] = []
    stack: list[bool] = []
    for line in source.splitlines():
        stripped = line.strip()
        if stripped.startswith(("#ifdef ", "#ifndef ", "#if ")):
            stack.append(stripped == "#ifdef " + define)
            continue
        if stripped.startswith("#else") and stack:
            stack[-1] = False
            continue
        if stripped.startswith("#endif") and stack:
            stack.pop()
            continue
        if stack and stack[-1]:
            out.append(line)
    return "\n".join(out)


def _stringified_macro_args(code: str) -> list[str]:
    """The source text of every argument an error macro on this line stringifies."""
    import re

    found = []
    for m in re.finditer(r"\b([A-Z_]+)\(", code):
        count = _STRINGIFYING_MACROS.get(m.group(1))
        if not count:
            continue
        args, depth, current = [], 0, ""
        for ch in code[m.end():]:
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif ch == "," and depth == 0:
                args.append(current)
                current = ""
                continue
            current += ch
        args.append(current)
        found.extend(args[:count])
    return found


class PatchTests(unittest.TestCase):
    def test_series_lists_key_derive_then_pack_hooks(self) -> None:
        for tag in ("4.6.2", "4.7.2"):
            tag_dir = PKG / "patches" / tag
            names = require_series(tag_dir)
            self.assertEqual(names[0], "0001-key-derive.patch")
            self.assertEqual(names[1], "0002-pack-hooks.patch")
            self.assertEqual(names[2], "0003-nameless-bytecode.patch")
            self.assertEqual(names[3], "0004-opcode-map.patch")
            self.assertEqual(names[4], "0005-pack-signatures.patch")
            self.assertEqual(names[5], "0006-signed-file-md5.patch")
            self.assertEqual(names[6], "0007-string-table.patch")
            patch = tag_dir / "0001-key-derive.patch"
            text = patch.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("diff --git"), msg=tag)
            self.assertIn("fortressgd_derive_key", text)
            self.assertIn("+++ b/core/fortressgd_kdf.cpp", text)
            self.assertIn("FGD-KDF-1", text)
            hooks = (tag_dir / "0002-pack-hooks.patch").read_text(encoding="utf-8")
            self.assertTrue(hooks.startswith("diff --git"), msg=tag)
            self.assertIn("FGD_PACK_MAGIC", hooks)
            self.assertIn("FGD_INDEX_PERM", hooks)
            self.assertIn("FORTRESSGD_DIALECT", hooks)
            self.assertIn("file_access_pack.cpp", hooks)
            self.assertIn("pck_packer.cpp", hooks)
            self.assertIn("editor_export_platform.cpp", hooks)
            nameless = (tag_dir / "0003-nameless-bytecode.patch").read_text(encoding="utf-8")
            self.assertTrue(nameless.startswith("diff --git"), msg=tag)
            self.assertIn("FORTRESSGD_NAMELESS", nameless)
            self.assertIn("FGDN", nameless)
            self.assertIn("gdscript_tokenizer_buffer.cpp", nameless)
            opmap = (tag_dir / "0004-opcode-map.patch").read_text(encoding="utf-8")
            self.assertTrue(opmap.startswith("diff --git"), msg=tag)
            self.assertIn("FORTRESSGD_OPCODE_MAP", opmap)
            self.assertIn("FGD_OPCODE_MAP", opmap)
            self.assertIn("FGD_OPCODE_UNMAP", opmap)
            self.assertIn("gdscript_byte_codegen.h", opmap)
            self.assertIn("gdscript_vm.cpp", opmap)
            sig = (tag_dir / "0005-pack-signatures.patch").read_text(encoding="utf-8")
            self.assertTrue(sig.startswith("diff --git"), msg=tag)
            self.assertIn("FORTRESSGD_SIGN_PACKS", sig)
            self.assertIn("fortressgd_ed25519", sig)
            self.assertIn("FGD_PACK_PUBKEY", sig)
            # sign_packs reaches one file only, through a per-build header, so a
            # precompiled tree serves signing and non-signing templates (§18.4).
            self.assertEqual(sig.count('#include "core/fortressgd_variant.h"'), 1)
            strings = (tag_dir / "0007-string-table.patch").read_text(encoding="utf-8")
            self.assertTrue(strings.startswith("diff --git"), msg=tag)
            self.assertIn("FORTRESSGD_STRINGS", strings)
            self.assertIn("FORTRESSGD_STRINGS_EXPORT", strings)
            self.assertIn("fgd_string_key", strings)
            self.assertIn("gdscript_tokenizer_buffer.cpp", strings)
            for other in names:
                if other != "0005-pack-signatures.patch":
                    text = (tag_dir / other).read_text(encoding="utf-8")
                    self.assertNotIn("fortressgd_variant.h", text, msg=other)

    def test_patches_compile_in_no_fixed_strings(self) -> None:
        # #20: whatever a patch adds to Godot ends up in every template, the same in
        # each. A string literal there names the tool or the option it serves, and a
        # condition-stringifying macro (ERR_FAIL_COND and kin) compiles the
        # condition's source text in. Messages go through fortressgd_msg(), which
        # decodes them from the per-build generated code (fgd_message).
        for tag in ("4.6.2", "4.7.2"):
            for patch in patch_files(PKG / "patches" / tag):
                for number, code in _added_code_lines(patch):
                    where = "{0}/{1} line {2}: {3}".format(tag, patch.name, number, code.strip())
                    if code.lstrip().startswith("#include"):
                        continue
                    self.assertNotRegex(code, r'"|R"\(', "string literal in " + where)
                    # A string spelled out as characters, as the v1 signature prefix was.
                    self.assertNotRegex(code, r"('.',\s*){3}'.'", "character string in " + where)
                    for args in _stringified_macro_args(code):
                        self.assertNotRegex(args, r"(?i)fgd|fortress", "stringified condition in " + where)

    def test_each_tag_pins_its_upstream_commit(self) -> None:
        from fortressgd.core.patches import upstream_commit
        from fortressgd.core.version import SUPPORTED_GODOT

        for tag in SUPPORTED_GODOT:
            with self.subTest(tag=tag):
                self.assertRegex(upstream_commit(PKG / "patches" / tag), r"\A[0-9a-f]{40}\Z")

    def test_upstream_tags_still_name_the_pinned_commits(self) -> None:
        """A moved upstream tag fails CI instead of silently changing the engine (#25)."""
        from fortressgd.core.patches import upstream_commit
        from fortressgd.core.version import SUPPORTED_GODOT

        for tag in SUPPORTED_GODOT:
            ref = "refs/tags/{0}-stable".format(tag)
            proc = subprocess.run(
                ["git", "ls-remote", "https://github.com/godotengine/godot.git", ref, ref + "^{}"],
                capture_output=True, text=True, timeout=120, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            rows = dict(line.split("\t")[::-1] for line in proc.stdout.splitlines() if "\t" in line)
            got = rows.get(ref + "^{}", rows.get(ref))
            with self.subTest(tag=tag):
                self.assertEqual(got, upstream_commit(PKG / "patches" / tag))

    def test_pin_format_matches_in_python_and_the_entrypoint(self) -> None:
        """upstream_commit and the entrypoint's pinned_commit accept and refuse the same files."""
        import re

        from fortressgd.core.errors import ToolError
        from fortressgd.core.patches import upstream_commit

        entry = (PKG / "docker" / "entrypoint.sh").read_text(encoding="utf-8")
        func = re.search(r"^pinned_commit\(\) \{\n.*?^\}\n", entry, re.S | re.M).group(0)
        sha = "001aa128b1cd80dc4e47e823c360bccf45ed6bad"
        cases = {
            sha + "\n": sha,
            "# comment\n" + sha + "  # 4.6.2-stable\n\n": sha,
            "  " + sha + "\t\n": sha,
            "": None,
            sha.upper() + "\n": None,
            sha[:39] + "\n": None,
            sha + "\n" + sha + "\n": None,
            sha + "0\n": None,
        }
        for text, want in cases.items():
            with self.subTest(text=text), tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / "godot-commit").write_text(text, encoding="utf-8")
                try:
                    got = upstream_commit(Path(tmp))
                except ToolError:
                    got = None
                self.assertEqual(got, want)
                script = 'err() { echo "error: $*" >&2; exit 3; }\n' + func + "pinned_commit\n"
                run = subprocess.run(["sh", "-eu", "-c", script], capture_output=True, text=True,
                                     env={**os.environ, "PATCHES_DIR": tmp, "GODOT_VERSION": "4.6.2-stable"})
                self.assertEqual(run.stdout.strip() if run.returncode == 0 else None, want, run.stderr)

    def test_missing_pin_is_refused(self) -> None:
        from fortressgd.core.errors import ToolError
        from fortressgd.core.patches import upstream_commit

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ToolError):
                upstream_commit(Path(tmp))

    def test_the_pin_is_in_every_id(self) -> None:
        """A new pin renames templates and the editor and rebuilds the build image."""
        import shutil

        from fortressgd.core.templates import (
            build_image_inputs_id,
            editor_patchset_for_tag,
            patchset_for_tag,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "patches"
            shutil.copytree(PKG / "patches", root)
            def ids() -> tuple[str, str, str]:
                pset = patchset_for_tag("4.6.2", root)
                return (pset, editor_patchset_for_tag("4.6.2", root),
                        build_image_inputs_id("4.6.2", "linux", "x86_64", pset, patches_dir=root))

            before = ids()
            (root / "4.6.2" / "godot-commit").write_text("f" * 40 + "\n", encoding="utf-8")
            after = ids()
            for old, new in zip(before, after):
                self.assertNotEqual(old, new)

    def test_entrypoint_checks_the_pinned_commit(self) -> None:
        entry = (PKG / "docker" / "entrypoint.sh").read_text(encoding="utf-8")
        self.assertIn('"$PATCHES_DIR/godot-commit"', entry)
        self.assertIn('[ "$GOT" = "$PIN" ] || err', entry)

    def test_apply_check_on_upstream_tag(self) -> None:
        log_lines = []
        for tag in ("4.6.2", "4.7.2"):
            with tempfile.TemporaryDirectory() as tmp:
                work = seed_mini_godot_tree(tag, Path(tmp))
                pack = work / "core" / "io" / "file_access_pack.cpp"
                files = patch_files(PKG / "patches" / tag)
                git_apply_check(work, files)
                git_apply_series(work, files)
                patched = pack.read_text(encoding="utf-8")
                header = (work / "core" / "io" / "file_access_pack.h").read_text(encoding="utf-8")
                packer = (work / "core" / "io" / "pck_packer.cpp").read_text(encoding="utf-8")
                exporter = (work / "editor" / "export" / "editor_export_platform.cpp").read_text(
                    encoding="utf-8"
                )
                kdf = (work / "core" / "fortressgd_kdf.cpp").read_text(encoding="utf-8")
                self.assertIn("fortressgd_derive_key", patched)
                self.assertNotIn(KEYDOT_ANCHOR, patched)
                self.assertNotIn("memcpy(key.ptrw(), script_encryption_key, 32)", patched)
                self.assertNotIn("key.write[i] = script_encryption_key[i]", patched)
                self.assertIn("fortressgd_wipe", patched)
                # The template decodes the pack key with the per-build generated
                # fgd_derive_key() (generator v2); it never holds the project
                # secret, the salt or the v1 masked shards, and runs no KDF.
                self.assertIn("fgd_derive_key", kdf)
                for gone in (
                    "FGD_KEY_SHARDS", "FGD_KEY_MASKS", "FGD_SHARDS", "FGD_SHARD_MASKS",
                    "FGD_DIALECT_SALT", "hkdf", "secret[",
                ):
                    self.assertNotIn(gone, kdf)
                # #20: the messages come from fgd_message(), not a fixed encoding.
                self.assertIn("fgd_message(p_id, buf);", kdf)
                self.assertNotIn("0xA5", kdf)
                for blob in (header, patched, packer, exporter):
                    self.assertIn("FORTRESSGD_DIALECT", blob)
                self.assertIn("FGD_PACK_MAGIC", header)
                self.assertIn("FGD_INDEX_PERM", patched)
                self.assertIn("FGD_INDEX_PERM", packer)
                self.assertIn("FGD_INDEX_PERM", exporter)
                tok = (work / "modules" / "gdscript" / "gdscript_tokenizer_buffer.cpp").read_text(
                    encoding="utf-8"
                )
                codegen = (work / "modules" / "gdscript" / "gdscript_byte_codegen.h").read_text(
                    encoding="utf-8"
                )
                vm = (work / "modules" / "gdscript" / "gdscript_vm.cpp").read_text(encoding="utf-8")
                self.assertIn("FORTRESSGD_NAMELESS", tok)
                self.assertIn("FGDN", tok)
                fgdn_load = tok.find("FGDN runtime names must be loaded before _binary_to_token")
                binary_to_token = tok.find("Token token = _binary_to_token(b);")
                self.assertGreaterEqual(fgdn_load, 0, msg=tag)
                self.assertGreaterEqual(binary_to_token, 0, msg=tag)
                self.assertLess(fgdn_load, binary_to_token, msg=tag)
                write_fgdn = tok.find("contents.write[tpos + 0] = 'F';")
                append_tokens = tok.find("contents.append_array(token_buffer);")
                self.assertGreaterEqual(write_fgdn, 0, msg=tag)
                self.assertLess(write_fgdn, append_tokens, msg=tag)
                # #73: templates (FORTRESSGD_NAMELESS) get the load side only. The
                # save side is the shared editor's (FORTRESSGD_NAMELESS_EXPORT), and
                # runs only when the export sets FORTRESSGD_NAMELESS.
                load = _lines_under(tok, "FORTRESSGD_NAMELESS")
                save = _lines_under(tok, "FORTRESSGD_NAMELESS_EXPORT")
                self.assertIn("FGDN", load, msg=tag)
                # The binary tokenizer rebuilds indentation from the line and column
                # table, so nameless bytecode moves it into FGDN rather than dropping
                # it: the load side reads it back, the save side writes it.
                self.assertIn("token_columns[token_index] = decode_uint32(b + 8);", load, msg=tag)
                self.assertIn("encode_uint32(token_columns[e.key], &contents.write[fgd_pos + 8]);", save, msg=tag)
                self.assertNotIn("contents.write", load, msg=tag)
                self.assertNotIn("encode_uint32", load, msg=tag)
                self.assertIn("contents.write[tpos + 0] = 'F';", save, msg=tag)
                self.assertIn('#include "core/dialect.gen.h"', save, msg=tag)
                self.assertEqual(tok.count("dialect.gen.h"), save.count("dialect.gen.h"), msg=tag)
                self.assertIn("const bool fgd_nameless = fortressgd_nameless_export();", save, msg=tag)
                self.assertIn("if (fgd_nameless) {", save, msg=tag)
                self.assertIn("if (!fgd_nameless) {", save, msg=tag)
                # Without the define the save side is stock: the three header
                # counts are written from the stock tables in the #else branch.
                self.assertIn("encode_uint32(identifier_map.size(), &contents.write[0]);", tok, msg=tag)
                self.assertIn("encode_uint32(token_lines.size(), &contents.write[8]);", tok, msg=tag)
                # #19: templates (FORTRESSGD_STRINGS) decrypt string constants when
                # they load a script; only the shared editor (FORTRESSGD_STRINGS_EXPORT)
                # encrypts them, and only when the export sets FORTRESSGD_STRINGS.
                str_load = _lines_under(tok, "FORTRESSGD_STRINGS")
                str_save = _lines_under(tok, "FORTRESSGD_STRINGS_EXPORT")
                self.assertIn("fgd_string_key(key);", str_load, msg=tag)
                self.assertIn("aes.decrypt_cfb(", str_load, msg=tag)
                self.assertIn("fortressgd_wipe(key, sizeof(key));", str_load, msg=tag)
                self.assertIn("return ERR_INVALID_DATA;", str_load, msg=tag)
                self.assertIn("err = _fgd_str_decrypt(v);", str_load, msg=tag)
                self.assertNotIn("encrypt_cfb", str_load, msg=tag)
                self.assertNotIn("fortressgd_strings_export", str_load, msg=tag)
                self.assertIn("aes.encrypt_cfb(", str_save, msg=tag)
                self.assertIn("fortressgd_strings_export();", str_save, msg=tag)
                self.assertIn("fortressgd_strings_keep(", str_save, msg=tag)
                self.assertIn("fgd_strings.on ? _fgd_str_encrypt(fgd_strings, fgd_v) : fgd_v", str_save, msg=tag)
                self.assertNotIn("fgd_string_key", str_save, msg=tag)
                # Decrypted when the constant table is read, before any token uses it.
                decrypt_at = tok.index("err = _fgd_str_decrypt(v);")
                self.assertLess(decrypt_at, tok.index("constants.write[i] = v;", decrypt_at), msg=tag)
                # Without the define the save loop is stock.
                self.assertIn("for (const Variant &v : rev_constant_map) {", tok, msg=tag)
                self.assertIn("FGD_OPCODE_MAP", codegen)
                self.assertIn("FGD_OPCODE_UNMAP", vm)
                self.assertIn("FORTRESSGD_SIGN_PACKS", patched)
                # #11: signatures are enforced, cover encrypted directories, and are
                # verified before any index entry is registered.
                sign_start = patched.index("struct FGDPackEntry")
                sign_block = patched[sign_start : patched.index("return true;", sign_start)]
                self.assertIn("FGD_REQUIRE_PACK_SIGNATURE", sign_block, msg=tag)
                self.assertIn("fortressgd_msg(FGD_MSG_SIG_MISSING)", sign_block, msg=tag)
                # #20: the signed message is the directory alone, with no fixed prefix.
                self.assertIn("msg.resize(fgd_n);", sign_block, msg=tag)
                self.assertNotIn("!enc_directory &&", sign_block, msg=tag)
                self.assertIn("fgd_dir_abs + 4 + 16 + 8 + 16", sign_block, msg=tag)
                verify_at = sign_block.index("fortressgd_ed25519_verify(")
                push_at = sign_block.index("fgd_entries.push_back(fgd_entry);")
                register_at = sign_block.index("for (const FGDPackEntry &fgd_e : fgd_entries)")
                self.assertLess(push_at, verify_at, msg=tag)
                self.assertLess(verify_at, register_at, msg=tag)
                self.assertEqual(
                    sign_block.count("PackedData::get_singleton()->add_path("),
                    2,  # the #else (no SIGN_PACKS) branch and the deferred one
                    msg=tag,
                )
                if tag == "4.7.2":
                    # The V4 sparse-bundle salt at offset 40 is read before, and instead
                    # of, the signature.
                    salt_at = patched.index("Vector<uint8_t> salt_data = f->get_buffer(32);")
                    sig_at = patched.index("f->get_buffer(fgd_sig, 64);")
                    self.assertLess(salt_at, sig_at)
                    self.assertIn("fortressgd_msg(FGD_MSG_SIG_SPARSE)", patched)
                self.assertTrue((work / "core" / "fortressgd_ed25519.cpp").is_file())
                # 0006: a -sig template holds each opened file to its signed index MD5.
                pack_cpp = (work / "core" / "io" / "file_access_pack.cpp").read_text(encoding="utf-8")
                self.assertIn("fortressgd_msg(FGD_MSG_SIGNED_MD5)", pack_cpp)
                self.assertIn("memcmp(fgd_md5, pf.md5, 16)", pack_cpp)
                self.assertIn("f = Ref<FileAccess>();", pack_cpp)
                log_lines.append(
                    "{0}: git apply --check+apply ok; derive+wipe; dialect magic/perm; nameless; opcode map; sign; strings".format(tag)
                )
        self._log = "\n".join(log_lines)

    def test_empty_series_templates_build_exits_3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_godot_stub(root)
            series_parent = root / "empty-patches"
            tag_dir = series_parent / "4.6.2"
            tag_dir.mkdir(parents=True)
            (tag_dir / "series").write_text("\n# nothing\n", encoding="utf-8")
            init = run_fortressgd("init", cwd=root)
            self.assertEqual(init.returncode, 0, init.stderr)
            gen = run_fortressgd("secret", "generate", cwd=root)
            self.assertEqual(gen.returncode, 0, gen.stderr)
            proc = run_fortressgd(
                "templates",
                "build",
                "--godot",
                "4.6.2",
                "--platform",
                "linux",
                "--patches-dir",
                str(series_parent),
                cwd=root,
            )
            self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
            combined = proc.stdout + proc.stderr
            self.assertIn("error:", combined)
            self.assertIn("Run:", combined)
            self.assertIn("empty", combined.lower())

    def test_require_series_raises_toolerror(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tag_dir = Path(tmp) / "4.6.2"
            tag_dir.mkdir()
            (tag_dir / "series").write_text("", encoding="utf-8")
            with self.assertRaises(ToolError) as ctx:
                require_series(tag_dir)
            self.assertIn("empty", str(ctx.exception).lower())
            self.assertIn("error:", ctx.exception.format())
            self.assertIn("Run:", ctx.exception.format())


if __name__ == "__main__":
    unittest.main()
