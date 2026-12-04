"""Optional regression tests against pinned stock unpackers (FORTRESSGD_UNPACKER_TESTS=1).

testdata/fixtures/unpackers.lock.json pins each tool DESIGN.md §1 names. A test
runs a tool only after checking the downloaded asset against its pinned sha256.
Absent binaries or inputs skip; the default test run needs none of them.

Every "the tool fails" test has a positive control: the same tool, run the same
way on a vanilla export of the same project, must succeed. Otherwise a tool that
crashed on startup would pass.

Inputs (docs/ci.md):

- FORTRESSGD_KEYDOT, FORTRESSGD_GDRE, FORTRESSGD_PCKEXPLORER: the downloaded
  release asset (the .exe, or the .zip the binary comes in).
- FORTRESSGD_VANILLA_PCK: the sample project exported by the official editor with
  no FortressGD protection.
- FORTRESSGD_PROTECTED_PCK: the derived-key (dialect = false) build's pack.
- FORTRESSGD_DIALECT_PCK: the dialect build's pack.
- FORTRESSGD_NAMELESS_PCK: a build's pack exported with nameless_bytecode = true.
- FORTRESSGD_STRINGS_PCK: a build's pack exported with encrypt_strings = true and
  nameless_bytecode = false, so the decompiler gets as far as it can.
- FORTRESSGD_UNPACKER_PROJECT: the project both were exported from, with its
  secret, so the tests know which paths and scripts the packs hold.

Latest mode (#37, tests/canary.py): FORTRESSGD_UNPACKER_LOCK names a lock file
the canary workflow wrote from the GitHub Releases API, with "mode": "latest"
and the sha256 of each asset as downloaded. The tests then check the assets
against that file instead of the pinned lock. Without the variable nothing
changes: every asset must match unpackers.lock.json. In latest mode only,
FORTRESSGD_UNPACKER_FORCE_POSITIVE=1 skips the checks that an input really is
protected, so the canary can be pointed at the vanilla pack to show that a
recovery opens its issue.

A test that finds a protection broken raises ProtectionFell, an AssertionError,
so it fails like any other assertion; the canary tells it apart from a broken
input or a tool that did not run.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import unittest
import zipfile
from dataclasses import dataclass
from pathlib import Path

from tests.support import ROOT

LOCK_PATH = ROOT / "testdata" / "fixtures" / "unpackers.lock.json"
DESIGN_TOOLS = ("KeyDot", "GDRE Tools", "gdke", "GodotPCKExplorer")
# A string literal in testdata/sample_project/main.gd. Mangling keeps literals.
MARKER = os.environ.get("FORTRESSGD_UNPACKER_MARKER") or "FortressGD sample project"
TIMEOUT = 900
LOCK_OVERRIDE_ENV = "FORTRESSGD_UNPACKER_LOCK"
FORCE_POSITIVE_ENV = "FORTRESSGD_UNPACKER_FORCE_POSITIVE"


class ProtectionFell(AssertionError):
    """A stock tool got past a protection: what the canary reports (#37)."""


def _must_hold(ok: bool, msg: str) -> None:
    if not ok:
        raise ProtectionFell(msg)


def _lock() -> dict:
    return json.loads(LOCK_PATH.read_text(encoding="utf-8"))


def _tool(name: str) -> dict:
    return next(t for t in _lock()["tools"] if t["name"] == name)


def _latest_lock(path: Path) -> dict:
    """The canary's lock (latest mode). Each entry must name a pinned tool and
    keep its environment variable, binary and test, with a sha256 of its own."""
    lock = json.loads(path.read_text(encoding="utf-8"))
    if lock.get("mode") != "latest":
        raise ValueError("{0} is not a latest-mode lock (\"mode\": \"latest\")".format(path))
    pinned = {t["name"]: t for t in _lock()["tools"]}
    for t in lock.get("tools", []):
        pin = pinned.get(t.get("name"))
        if pin is None:
            raise ValueError("{0}: {1!r} is not a tool unpackers.lock.json pins".format(path, t.get("name")))
        for field in ("env", "binary", "test"):
            if t.get(field) != pin[field]:
                raise ValueError("{0}: {1} {2} differs from the pinned lock".format(path, t["name"], field))
        if not re.fullmatch(r"[0-9a-f]{64}", str(t.get("sha256", ""))):
            raise ValueError("{0}: {1} has no sha256".format(path, t["name"]))
    return lock


def _active_tool(name: str) -> tuple[dict, str]:
    """(lock entry, where it came from): the pinned lock, or the latest-mode lock
    FORTRESSGD_UNPACKER_LOCK names."""
    override = os.environ.get(LOCK_OVERRIDE_ENV)
    if not override:
        return _tool(name), "the pinned sha256 in unpackers.lock.json"
    for t in _latest_lock(Path(override))["tools"]:
        if t["name"] == name:
            return t, "the sha256 in the latest-mode lock {0}".format(override)
    raise ValueError("{0} has no entry for {1}".format(override, name))


def _forced() -> bool:
    """FORTRESSGD_UNPACKER_FORCE_POSITIVE=1: skip the "input is protected" checks.
    Refused outside latest mode, so the pinned tests can never run with it."""
    if os.environ.get(FORCE_POSITIVE_ENV, "") in ("", "0"):
        return False
    if os.environ.get(FORCE_POSITIVE_ENV) != "1" or not os.environ.get(LOCK_OVERRIDE_ENV):
        raise ValueError("{0}=1 needs {1} (latest mode)".format(FORCE_POSITIVE_ENV, LOCK_OVERRIDE_ENV))
    return True


class UnpackerLockTests(unittest.TestCase):
    def test_lock_file_pins_every_tool_design_names(self) -> None:
        tools = _lock()["tools"]
        self.assertEqual(sorted(t["name"] for t in tools), sorted(DESIGN_TOOLS))
        design = (ROOT / "DESIGN.md").read_text(encoding="utf-8")
        for name in ("GDRE Tools", "KeyDot", "gdke", "GodotPCKExplorer"):
            self.assertIn(name, design)
        for t in tools:
            with self.subTest(tool=t["name"]):
                self.assertRegex(t["sha256"], r"^[0-9a-f]{64}$")
                self.assertTrue(t["repo"].startswith("https://github.com/"))
                self.assertEqual(
                    t["download"], "{0}/releases/download/{1}/{2}".format(t["repo"], t["tag"], t["asset"])
                )
                self.assertIn(t["platform"], ("linux", "windows"))
                self.assertRegex(t["env"], r"^FORTRESSGD_[A-Z]+$")
                self.assertTrue(t["binary"])
                self.assertTrue(t["godot"])
                if t["test"] != "none":
                    module, cls = t["test"].rsplit(".", 1)
                    self.assertEqual(module, "tests.test_unpackers")
                    self.assertTrue(issubclass(globals()[cls], unittest.TestCase))

    def test_docs_name_every_pin(self) -> None:
        docs = (ROOT / "docs" / "ci.md").read_text(encoding="utf-8")
        self.assertIn("FORTRESSGD_UNPACKER_TESTS", docs)
        for t in _lock()["tools"]:
            with self.subTest(tool=t["name"]):
                for value in (t["name"], t["repo"], t["tag"], t["env"], t["sha256"]):
                    self.assertTrue(value in docs, msg="docs/ci.md does not name " + value)


def _pinned_tool(test: unittest.TestCase, name: str) -> Path:
    """The tool's runnable binary, after the asset passed its pinned sha256 (or, in
    latest mode, the sha256 the canary recorded at download)."""
    if os.environ.get("FORTRESSGD_UNPACKER_TESTS") != "1":
        test.skipTest("FORTRESSGD_UNPACKER_TESTS is not 1")
    tool, source = _active_tool(name)
    asset = os.environ.get(tool["env"])
    if not asset or not Path(asset).is_file():
        test.skipTest("{0} not present ({1})".format(name, tool["env"]))
    actual = hashlib.sha256(Path(asset).read_bytes()).hexdigest()
    test.assertEqual(
        actual, tool["sha256"],
        msg="{0} asset does not match {1}".format(name, source),
    )
    if not asset.endswith(".zip"):
        return Path(asset)
    out = Path(tempfile.mkdtemp(prefix="unpacker-"))
    test.addCleanup(shutil.rmtree, out, ignore_errors=True)
    with zipfile.ZipFile(asset) as zf:
        zf.extractall(out)
    binary = out / tool["binary"]
    test.assertTrue(binary.is_file(), msg="{0} has no {1}".format(asset, tool["binary"]))
    binary.chmod(binary.stat().st_mode | stat.S_IXUSR)
    return binary


def _input(test: unittest.TestCase, env: str) -> Path:
    value = os.environ.get(env)
    if not value or not Path(value).is_file():
        test.skipTest("no {0}".format(env))
    return Path(value)


@dataclass(frozen=True)
class _Project:
    secret: bytes
    godot_tag: str
    key_epoch: int


def _project(test: unittest.TestCase) -> _Project:
    from fortressgd.core.config import key_epoch
    from fortressgd.core.export import load_project_config
    from fortressgd.core.secret import load_secret_hex
    from fortressgd.core.version import concrete_godot_tag

    value = os.environ.get("FORTRESSGD_UNPACKER_PROJECT")
    if not value or not Path(value).is_dir():
        test.skipTest("no FORTRESSGD_UNPACKER_PROJECT")
    root = Path(value)
    cfg = load_project_config(root)
    secret = bytes.fromhex(load_secret_hex(cwd=root))
    return _Project(secret, concrete_godot_tag(str(cfg["godot"])), key_epoch(cfg))


def _open_pack(data: bytes, project: _Project | None):
    """(listing, body key) of a vanilla, derived-key or dialect pack."""
    from fortressgd.core.pack import find_gdpc_offset, read_pack_listing
    from fortressgd.core.pack_dialect import dialect_params_for_secret, read_dialect_listing
    from fortressgd.core.verify import read_stock_listing

    if project is None:
        return read_pack_listing(data), None
    magic, perm, key = dialect_params_for_secret(
        project.secret, project.godot_tag, key_epoch=project.key_epoch
    )
    if find_gdpc_offset(data) is not None:
        listing = read_stock_listing(
            data, secret=project.secret, godot_tag=project.godot_tag, source="pack",
            key_epoch=project.key_epoch,
        )
    else:
        listing = read_dialect_listing(data, magic=magic, perm=perm, aes_key=key)
    return listing, key


def restock(data: bytes, listing, key: bytes | None, godot_tag: str) -> bytes:
    """The pack's files as a plain stock pack: stock magic and field order, no
    encryption, real MD5s. This is what a person holding the build's pack key (a
    runtime dump, out of scope in DESIGN.md §1.3) could hand a stock tool, so it
    isolates what the bytecode itself gives away: the GDRE test of nameless
    bytecode (#73) runs on it."""
    from fortressgd.core.pack import PACK_FILE_ENCRYPTED
    from fortressgd.core.pack_dialect import decrypt_fae_blob
    from tests.gdpc_fixture import make_gdpc

    paths: list[str] = []
    contents: dict[str, bytes] = {}
    for item in listing.files:
        body = listing.blob(data, item)
        if item.flags & PACK_FILE_ENCRYPTED:
            if key is None:
                raise ValueError("encrypted body without a key: " + item.path)
            body = decrypt_fae_blob(body, key)
        paths.append(item.path)
        contents[item.path] = body
    major, minor, patch = (int(p) for p in godot_tag.split(".")[:3])
    return make_gdpc(paths, version=3, major=major, minor=minor, patch=patch, contents=contents, md5=True)


def _bare(path: str) -> str:
    return path[len("res://"):] if path.startswith("res://") else path


def _scripts(listing) -> list[str]:
    """Packed GDScript, as the .gd paths a decompiler would write."""
    return sorted(_bare(i.path)[:-1] for i in listing.files if i.path.endswith(".gdc"))


def _decode(raw: bytes) -> str:
    """Tool output as text. GodotPCKExplorer's console build writes UTF-16LE."""
    if raw.startswith(b"\xff\xfe") or (len(raw) >= 4 and raw.count(b"\x00") * 3 > len(raw)):
        return raw.decode("utf-16-le", errors="replace").lstrip("\ufeff")
    return raw.decode("utf-8", errors="replace")


def _run(cmd: list[str], timeout: int = TIMEOUT) -> str:
    proc = subprocess.run(cmd, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
    return _decode(proc.stdout) + _decode(proc.stderr)


def _without(out: str, boilerplate: str) -> str:
    """`out` minus every line that also appears in `boilerplate`."""
    skip = {line.strip() for line in boilerplate.splitlines() if line.strip()}
    return "\n".join(line for line in out.splitlines() if line.strip() not in skip)


class GdreTests(unittest.TestCase):
    """GDRE Tools (gdsdecomp), Linux, headless."""

    def setUp(self) -> None:
        self.gdre = _pinned_tool(self, "GDRE Tools")

    def _list(self, pack: Path) -> str:
        """--list-files output without GDRE's help text, which it prints after an
        error and whose examples name res://main.gdc."""
        help_text = _run([str(self.gdre), "--headless", "--help"])
        self.assertIn("--list-files", help_text)
        out = _run([str(self.gdre), "--headless", "--list-files={0}".format(pack)])
        return _without(out, help_text)

    def _recover(self, pack: Path) -> tuple[Path, str]:
        out = Path(tempfile.mkdtemp(prefix="gdre-"))
        self.addCleanup(shutil.rmtree, out, ignore_errors=True)
        log = _run([str(self.gdre), "--headless", "--recover={0}".format(pack), "--output={0}".format(out / "p")])
        return out / "p", log

    def _recover_restocked(self, data: bytes, listing, key: bytes | None, godot_tag: str) -> tuple[Path, str]:
        """--recover on the pack's files repacked as a plain stock pack (restock)."""
        tmp = Path(tempfile.mkdtemp(prefix="restock-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        pack = tmp / "restocked.pck"
        pack.write_bytes(restock(data, listing, key, godot_tag))
        return self._recover(pack)

    # Positive controls: GDRE reads and decompiles the same project unprotected.

    def test_control_lists_a_vanilla_pack(self) -> None:
        pack = _input(self, "FORTRESSGD_VANILLA_PCK")
        listing, _ = _open_pack(pack.read_bytes(), None)
        out = self._list(pack)
        for item in listing.files:
            self.assertIn(_bare(item.path), out, msg=out[-4000:])

    def test_control_recovers_vanilla_scripts(self) -> None:
        pack = _input(self, "FORTRESSGD_VANILLA_PCK")
        out, log = self._recover(pack)
        self.assertTrue(_any_text_with(out, "*.gd", MARKER), msg=log[-4000:])

    def test_control_decompiles_restocked_vanilla_bytecode(self) -> None:
        # The control for the nameless test below: restock() itself leaves the
        # bytecode readable.
        pack = _input(self, "FORTRESSGD_VANILLA_PCK")
        project = _project(self)
        data = pack.read_bytes()
        listing, key = _open_pack(data, None)
        out, log = self._recover_restocked(data, listing, key, project.godot_tag)
        self.assertEqual(_recovered(out, listing), _scripts(listing), msg=log[-4000:])
        self.assertTrue(_any_text_with(out, "*.gd", MARKER), msg=log[-4000:])

    # The protected builds.

    def test_cannot_decompile_nameless_bytecode(self) -> None:
        # #73: with the pack layer removed (the build's key in hand), the stock
        # decompiler must still not turn nameless .gdc back into GDScript.
        from tests.nameless_check import check_pack

        pack = _input(self, "FORTRESSGD_NAMELESS_PCK")
        project = _project(self)
        data = pack.read_bytes()
        # Fails unless every packed .gdc really is nameless, so this test cannot
        # pass on a stock export by mistake.
        if not _forced():
            check_pack(
                data, secret=project.secret, godot_tag=project.godot_tag, key_epoch=project.key_epoch,
                expect="nameless", names=[],
            )
        listing, key = _open_pack(data, project)
        out, log = self._recover_restocked(data, listing, key, project.godot_tag)
        _must_hold(_recovered(out, listing) == [], "GDRE decompiled nameless bytecode:\n" + log[-4000:])
        _must_hold(not _any_text_with(out, "*.gd", MARKER), "GDRE recovered script text:\n" + log[-4000:])

    def test_decompiled_bytecode_holds_no_string_literal(self) -> None:
        # #19: with the pack layer removed (the build's key in hand) and the names
        # kept, the stock decompiler still turns the bytecode back into GDScript,
        # but each string literal comes out as a PackedByteArray of ciphertext.
        from tests.strings_check import check_pack

        pack = _input(self, "FORTRESSGD_STRINGS_PCK")
        project = _project(self)
        data = pack.read_bytes()
        # Fails unless every string constant really is encrypted and MARKER is one
        # of them, so this test cannot pass on a stock export by mistake.
        if not _forced():
            check_pack(
                data, secret=project.secret, godot_tag=project.godot_tag, key_epoch=project.key_epoch,
                expect="encrypted", literals=[MARKER],
            )
        listing, key = _open_pack(data, project)
        out, log = self._recover_restocked(data, listing, key, project.godot_tag)
        # The positive half: GDRE did decompile every script.
        self.assertEqual(_recovered(out, listing), _scripts(listing), msg=log[-4000:])
        _must_hold(not _any_text_with(out, "*", MARKER), "GDRE recovered a string literal:\n" + log[-4000:])
        self.assertTrue(_any_text_with(out, "*.gd", "PackedByteArray("), msg=log[-4000:])

    def test_cannot_list_a_dialect_pack(self) -> None:
        from fortressgd.core.pack import find_gdpc_offset

        pack = _input(self, "FORTRESSGD_DIALECT_PCK")
        data = pack.read_bytes()
        if not _forced():
            self.assertIsNone(find_gdpc_offset(data), "FORTRESSGD_DIALECT_PCK is a stock GDPC pack")
        listing, _ = _open_pack(data, _project(self))
        out = self._list(pack)
        for item in listing.files:
            _must_hold(
                _bare(item.path) not in out,
                "GDRE listed the dialect pack ({0}):\n".format(_bare(item.path)) + out[-4000:],
            )

    def test_recovers_nothing_from_the_derived_key_pack(self) -> None:
        pack = _input(self, "FORTRESSGD_PROTECTED_PCK")
        data = pack.read_bytes()
        if not _forced():
            _encrypted_directory(data)
        listing, _ = _open_pack(data, _project(self))
        listed = self._list(pack)
        for item in listing.files:
            _must_hold(
                _bare(item.path) not in listed,
                "GDRE listed the derived-key pack ({0}):\n".format(_bare(item.path)) + listed[-4000:],
            )
        out, log = self._recover(pack)
        _must_hold(not _any_text_with(out, "*", MARKER), "GDRE recovered script text:\n" + log[-4000:])
        _must_hold(_recovered(out, listing) == [], "GDRE recovered scripts:\n" + log[-4000:])


class PckExplorerTests(unittest.TestCase):
    """GodotPCKExplorer native console build, Linux."""

    def setUp(self) -> None:
        self.tool = _pinned_tool(self, "GodotPCKExplorer")

    def _list(self, pack: Path) -> str:
        return _run([str(self.tool), "-l", str(pack)], timeout=300)

    def test_control_lists_a_vanilla_pack(self) -> None:
        pack = _input(self, "FORTRESSGD_VANILLA_PCK")
        listing, _ = _open_pack(pack.read_bytes(), None)
        out = self._list(pack)
        for item in listing.files:
            self.assertIn(_bare(item.path), out, msg=out[-4000:])

    def test_cannot_open_a_dialect_pack(self) -> None:
        pack = _input(self, "FORTRESSGD_DIALECT_PCK")
        listing, _ = _open_pack(pack.read_bytes(), _project(self))
        out = self._list(pack)
        for item in listing.files:
            _must_hold(
                _bare(item.path) not in out,
                "PCK Explorer listed the dialect pack ({0}):\n".format(_bare(item.path)) + out[-4000:],
            )

    def test_cannot_list_the_derived_key_pack(self) -> None:
        pack = _input(self, "FORTRESSGD_PROTECTED_PCK")
        data = pack.read_bytes()
        if not _forced():
            _encrypted_directory(data)
        listing, _ = _open_pack(data, _project(self))
        out = self._list(pack)
        for item in listing.files:
            _must_hold(
                _bare(item.path) not in out,
                "PCK Explorer listed the derived-key pack ({0}):\n".format(_bare(item.path)) + out[-4000:],
            )


class KeyDotTests(unittest.TestCase):
    """KeyDot, Windows: static key extraction from the protected game.exe."""

    def test_keydot_on_protected_exe(self) -> None:
        binary = _pinned_tool(self, "KeyDot")
        target = os.environ.get("FORTRESSGD_PROTECTED_EXE")
        if not target or not Path(target).is_file():
            self.skipTest("no protected exe (FORTRESSGD_PROTECTED_EXE)")
        pack = Path(os.environ.get("FORTRESSGD_PROTECTED_PCK") or Path(target).with_name("game.pck"))
        if not pack.is_file():
            pack = Path(target)
        proc = subprocess.run([str(binary), target], capture_output=True, text=True)
        combined = proc.stdout + proc.stderr
        log = os.environ.get("FORTRESSGD_KEYDOT_LOG")
        if log:
            Path(log).write_text(combined, encoding="utf-8")
        self.assertTrue(combined.strip(), "KeyDot printed nothing; the check below would prove nothing")
        # KeyDot prints a "key" whenever its pattern scan lands somewhere, even when
        # it lands on unrelated bytes (a source path string, for example). What
        # matters is whether any key it prints opens the pack.
        data = pack.read_bytes()
        _encrypted_directory(data)  # fails the test if there is nothing to decrypt
        for key in _candidate_keys(combined):
            _must_hold(
                not _key_opens_pack(data, key),
                "KeyDot recovered the pack key from {0}:\n{1}".format(target, combined),
            )


class UnpackerHelperTests(unittest.TestCase):
    """The helpers the tests above rely on; no binaries needed."""

    def test_key_check_opens_a_pack_with_its_own_key(self) -> None:
        # Control for the KeyDot test: the right key opens the directory, others do not.
        key = hashlib.sha256(b"fortressgd.test.keydot").digest()
        data = _encrypted_test_pack(key)
        self.assertTrue(_key_opens_pack(data, key))
        self.assertFalse(_key_opens_pack(data, bytes(32)))
        self.assertFalse(_key_opens_pack(data, b"core/io/file_access_pack.cpp\x00ope"))

    def test_candidate_keys_reads_keydot_output(self) -> None:
        # What KeyDot 1.0.3 printed for the e2e build: a source path string, not a key.
        landed = b"core/io/file_access_pack.cpp\x00ope"
        out = "Anchor : x\n32-byte (hex)    : {0}\n".format(landed.hex().upper())
        self.assertEqual(_candidate_keys(out), [landed])
        self.assertEqual(_candidate_keys("no key found"), [])

    def test_restock_decrypts_directory_and_bodies(self) -> None:
        from fortressgd.core.pack import PACK_FILE_ENCRYPTED, read_pack_listing
        from fortressgd.core.pack_dialect import (
            STOCK_INDEX_PERM, STOCK_PACK_MAGIC, encrypt_fae_directory, read_dialect_listing,
        )
        from tests.gdpc_fixture import PACK_DIR_ENCRYPTED, make_gdpc

        key = hashlib.sha256(b"fortressgd.test.restock").digest()
        plain = {"res://main.gdc": b"GDSC" + bytes(28), "res://main.tscn": b"[gd_scene]"}
        stored = {
            "res://main.gdc": encrypt_fae_directory(plain["res://main.gdc"], key, bytes(range(16))),
            "res://main.tscn": plain["res://main.tscn"],
        }
        data = make_gdpc(
            list(plain), flags=PACK_DIR_ENCRYPTED, aes_key=key, contents=stored,
            file_flags={"res://main.gdc": PACK_FILE_ENCRYPTED},
        )
        listing = read_dialect_listing(data, magic=STOCK_PACK_MAGIC, perm=STOCK_INDEX_PERM, aes_key=key)
        out = restock(data, listing, key, "4.7.2")
        again = read_pack_listing(out)
        self.assertEqual([i.path for i in again.files], list(plain))
        self.assertEqual(struct.unpack_from("<3I", out, 8), (4, 7, 2))
        for item in again.files:
            self.assertEqual(item.flags, 0)
            body = again.blob(out, item)
            self.assertEqual(body, plain[item.path])
        self.assertEqual(_scripts(listing), ["main.gd"])
        with self.assertRaises(ValueError):
            restock(data, listing, None, "4.7.2")

    def test_decode_reads_utf16_and_utf8_output(self) -> None:
        text = "[12:54:24]\tOpen PCK: main.gdc\n"
        self.assertEqual(_decode(text.encode("utf-16-le")), text)
        self.assertEqual(_decode(b"\xff\xfe" + text.encode("utf-16-le")), text)
        self.assertEqual(_decode(text.encode("utf-8")), text)
        self.assertEqual(_decode(b""), "")

    def test_without_drops_help_lines_only(self) -> None:
        help_text = "Usage:\n  - Example: 'res://main.gdc' matches\n"
        out = "ERROR: Can't open pack!\n  - Example: 'res://main.gdc' matches\nres://main.gdc\n"
        self.assertEqual(_without(out, help_text), "ERROR: Can't open pack!\nres://main.gdc")

    def test_recovered_matches_decompiled_scripts_only(self) -> None:
        from tests.gdpc_fixture import make_gdpc
        from fortressgd.core.pack import read_pack_listing

        listing = read_pack_listing(make_gdpc(["res://a/b.gdc", "res://c.tscn"]))
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            self.assertEqual(_recovered(out, listing), [])
            (out / "a").mkdir()
            (out / "a" / "b.gd").write_text("extends Node\n", encoding="utf-8")
            (out / "c.gd").write_text("x\n", encoding="utf-8")
            self.assertEqual(_recovered(out, listing), ["a/b.gd"])
            self.assertTrue(_any_text_with(out, "*.gd", "extends"))
            self.assertFalse(_any_text_with(out, "*.gd", MARKER))


def _recovered(out: Path, listing) -> list[str]:
    """Packed scripts that came back as .gd files."""
    return [s for s in _scripts(listing) if (out / s).is_file()]


def _any_text_with(root: Path, pattern: str, needle: str) -> bool:
    if not root.is_dir():
        return False
    raw = needle.encode("utf-8")
    return any(p.is_file() and raw in p.read_bytes() for p in root.rglob(pattern))


def _candidate_keys(output: str) -> list[bytes]:
    """Every 32-byte value KeyDot printed as 64 hex digits."""
    return [bytes.fromhex(m) for m in re.findall(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])", output)]


def _encrypted_directory(data: bytes) -> bytes:
    """The FileAccessEncrypted blob of a stock pack's encrypted directory."""
    from fortressgd.core.pack import PACK_DIR_ENCRYPTED, find_gdpc_offset

    offset = find_gdpc_offset(data)
    if offset is None:
        raise AssertionError("no GDPC pack in the protected build")
    version, _maj, _min, _patch, flags = struct.unpack_from("<5I", data, offset + 4)
    if version < 3 or not flags & PACK_DIR_ENCRYPTED:
        raise AssertionError("the protected pack's directory is not encrypted; there is no key to recover")
    dir_offset = struct.unpack_from("<Q", data, offset + 32)[0]
    return data[offset + dir_offset + 4 :]  # after the plaintext u32 file count


def _key_opens_pack(data: bytes, key: bytes) -> bool:
    from fortressgd.core.pack import PackError
    from fortressgd.core.pack_dialect import decrypt_fae_blob

    try:
        decrypt_fae_blob(_encrypted_directory(data), key)  # checks the plaintext md5
    except PackError:
        return False
    return True


def _encrypted_test_pack(key: bytes) -> bytes:
    from fortressgd.core.pack import PACK_DIR_ENCRYPTED
    from fortressgd.core.pack_dialect import STOCK_INDEX_PERM, encode_dialect_index

    # encode_dialect_index refuses the stock magic, so build with another and swap it in.
    pack = encode_dialect_index(
        ["res://a.gd"], magic=0x12345678, perm=STOCK_INDEX_PERM, flags=PACK_DIR_ENCRYPTED,
        aes_key=key, iv=bytes(16), contents={"res://a.gd": b"x"},
    )
    return b"GDPC" + pack[4:]


if __name__ == "__main__":
    unittest.main()
