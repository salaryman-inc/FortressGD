"""The verify byte scan (#20): fingerprints, secret material, stock magics, anchor strings."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from fortressgd.core.artifact_scan import (
    ANCHOR_STRING,
    FINGERPRINT,
    MIN_PATTERN_LEN,
    SECRET_MATERIAL,
    STOCK_MAGIC,
    anchor_strings,
    load_anchors,
    scan_bytes,
)
from fortressgd.core.mangle import derive_mangle_key
from fortressgd.core.pack import PACK_DIR_ENCRYPTED, PACK_FILE_ENCRYPTED
from fortressgd.core.pack_dialect import (
    dialect_key_for_secret,
    dialect_params_for_secret,
    encode_dialect_index,
    encrypt_fae_directory,
)
from fortressgd.core.pack_sign import signing_seed
from fortressgd.core.paths import patches_root
from fortressgd.core.secret import read_secret_file, secret_bytes_from_hex
from fortressgd.core.string_table import string_key_for_secret
from fortressgd.core.version import SUPPORTED_GODOT
from tests.gdpc_fixture import embed_exe, make_gdpc
from tests.support import export_fae, run_fortressgd, write_godot_stub

TAG = "4.6.2"
STOCK_HEADER = b"GDPC" + bytes([3, 0, 0, 0, 4, 0, 0, 0])


def _random(n: int = 4096) -> bytes:
    return os.urandom(n)


class AnchorsFileTests(unittest.TestCase):
    def test_covers_every_supported_tag_and_patterns_are_long_enough(self) -> None:
        anchors = load_anchors()
        self.assertEqual(anchors["schema"], 1)
        self.assertEqual(set(anchors["anchor_strings"]), set(SUPPORTED_GODOT))
        self.assertTrue(anchors["fingerprints"])
        for word in anchors["fingerprints"]:
            self.assertGreaterEqual(len(word.encode("ascii")), MIN_PATTERN_LEN, word)
        for tag in SUPPORTED_GODOT:
            self.assertTrue(anchor_strings(anchors, tag), tag)
            for text in anchor_strings(anchors, tag):
                self.assertGreaterEqual(len(text.encode("utf-8")), MIN_PATTERN_LEN, text)

    def test_the_patch_series_removes_every_anchor_string(self) -> None:
        # The same list drives the check and documents what the patches must remove:
        # each anchor is on a removed line of the tag's series and on no added line.
        anchors = load_anchors()
        for tag in SUPPORTED_GODOT:
            removed: list[str] = []
            added: list[str] = []
            for patch in sorted((patches_root() / tag).glob("*.patch")):
                for line in patch.read_text(encoding="utf-8").splitlines():
                    if line.startswith("-") and not line.startswith("---"):
                        removed.append(line)
                    elif line.startswith("+") and not line.startswith("+++"):
                        added.append(line)
            for text in anchor_strings(anchors, tag):
                with self.subTest(tag=tag, anchor=text):
                    self.assertTrue(any(text in line for line in removed), "no patch removes it")
                    self.assertFalse(any(text in line for line in added), "a patch adds it back")

    def test_anchor_fragments_are_16_byte_pieces_of_every_tags_anchors(self) -> None:
        anchors = load_anchors()
        self.assertTrue(anchors["anchor_fragments"])
        for piece in anchors["anchor_fragments"]:
            self.assertEqual(len(piece.encode("utf-8")), 16, piece)
            for tag in SUPPORTED_GODOT:
                self.assertTrue(any(piece in text for text in anchor_strings(anchors, tag)), (tag, piece))

    def test_unknown_tag_uses_every_tags_anchors(self) -> None:
        anchors = load_anchors()
        union = anchor_strings(anchors, None)
        for tag in SUPPORTED_GODOT:
            for text in anchor_strings(anchors, tag):
                self.assertIn(text, union)
        self.assertEqual(len(union), len(set(union)))


class ScanBytesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = os.urandom(32)

    def _kinds(self, data: bytes, **kwargs) -> list[tuple[str, str]]:
        return [(hit.kind, hit.label) for hit in scan_bytes(data, file="x", **kwargs)]

    def test_clean_bytes_have_no_hits(self) -> None:
        data = _random(1 << 20)
        self.assertEqual(scan_bytes(data, file="x", secret=self.secret, godot_tag=TAG, stock_gdpc=True), [])

    def test_fingerprints_ascii_and_utf16(self) -> None:
        for word in ("fortressgd", "FortressGD", "Fortressgd", "FORTRESSGD"):
            for encoding, suffix in (("ascii", ""), ("utf-16-le", " (UTF-16)")):
                with self.subTest(word=word, encoding=encoding):
                    data = _random() + word.encode(encoding) + _random()
                    hits = scan_bytes(data, file="x")
                    self.assertEqual([(h.kind, h.label, h.offset) for h in hits], [(FINGERPRINT, '"{0}"{1}'.format(word, suffix), 4096)])

    def test_fingerprint_inside_a_longer_name(self) -> None:
        data = _random() + b"res://addons/fortressgd/plugin.cfg" + _random()
        self.assertEqual(self._kinds(data), [(FINGERPRINT, '"fortressgd"')])

    def test_anchor_strings_per_tag(self) -> None:
        due = b"Can't open encrypted pack-referenced file \"%s\" from pack \"%s\" due to error \"%s\"."
        data = _random() + b"Can't open encrypted pack directory." + _random() + due + _random()
        on_462 = self._kinds(data, godot_tag="4.6.2")
        on_472 = self._kinds(data, godot_tag="4.7.2")
        self.assertEqual([k for k, _ in on_472], [ANCHOR_STRING, ANCHOR_STRING])
        self.assertIn("due to error", on_472[1][1])
        # 4.6.2 has no "due to error" anchor, but the string still holds its pieces.
        self.assertEqual(on_462[0], (ANCHOR_STRING, '"Can\'t open encrypted pack directory."'))
        self.assertEqual(on_462[1], (ANCHOR_STRING, 'piece "Can\'t open encry"'))

    def test_anchor_folded_into_16_byte_constants(self) -> None:
        # What generator v4 templates held: the fixed-XOR anchor folded by the
        # optimizer into 16-byte constants, stored apart from each other.
        anchor = b"Can't open encrypted pack directory."
        pieces = [anchor[i : i + 16] for i in range(0, len(anchor), 16)]
        data = _random() + pieces[1] + _random(64) + pieces[0] + _random(64) + pieces[2] + _random()
        self.assertNotIn(anchor, data)
        self.assertEqual(
            self._kinds(data),
            [(ANCHOR_STRING, 'piece "pted pack direct"'), (ANCHOR_STRING, 'piece "Can\'t open encry"')],
        )

    def test_every_form_of_every_secret_material(self) -> None:
        materials = {
            "project secret": self.secret,
            "mangler key": bytes.fromhex(derive_mangle_key(self.secret)),
            "derived AES key": dialect_key_for_secret(self.secret, TAG),
            "string key": string_key_for_secret(self.secret, TAG),
            "pack-signing seed": signing_seed(self.secret, TAG),
        }
        for name, raw in materials.items():
            forms = {
                "raw bytes": raw,
                "hex": raw.hex().encode("ascii"),
                "HEX": raw.hex().upper().encode("ascii"),
                "hex, UTF-16": raw.hex().encode("utf-16-le"),
            }
            for form, planted in forms.items():
                with self.subTest(material=name, form=form):
                    data = _random() + planted + _random()
                    hits = scan_bytes(data, file="x", secret=self.secret, godot_tag=TAG)
                    self.assertEqual(
                        [(h.kind, h.label, h.offset) for h in hits],
                        [(SECRET_MATERIAL, "{0} ({1})".format(name, form), 4096)],
                    )
                    for hit in hits:
                        self.assertNotIn(raw.hex(), hit.label.lower())

    def test_unprotected_build_skips_fingerprints_and_anchors_but_not_secrets(self) -> None:
        data = _random() + b"fortressgd" + b"Can't open encrypted pack directory." + self.secret + _random()
        hits = scan_bytes(data, file="x", protected=False, secret=self.secret, godot_tag=TAG)
        self.assertEqual([(h.kind, h.label) for h in hits], [(SECRET_MATERIAL, "project secret (raw bytes)")])

    def test_secret_material_needs_the_secret(self) -> None:
        data = _random() + self.secret.hex().encode("ascii") + _random()
        self.assertEqual(scan_bytes(data, file="x"), [])

    def test_derived_key_for_the_configured_epoch(self) -> None:
        epoch_key = dialect_key_for_secret(self.secret, TAG, key_epoch=3)
        data = _random() + epoch_key + _random()
        self.assertEqual(scan_bytes(data, file="x", secret=self.secret, godot_tag=TAG), [])
        self.assertEqual(
            self._kinds(data, secret=self.secret, godot_tag=TAG, key_epoch=3),
            [(SECRET_MATERIAL, "derived AES key (raw bytes)")],
        )

    def test_stock_gdpc_header_only_when_asked_and_only_with_its_fields(self) -> None:
        data = _random() + STOCK_HEADER + _random()
        self.assertEqual(scan_bytes(data, file="x"), [])
        self.assertEqual(self._kinds(data, stock_gdpc=True), [(STOCK_MAGIC, "stock GDPC pack header")])
        # The magic without a plausible format and major version is not a header.
        bare = _random() + b"GDPC" + bytes([9, 0, 0, 0, 4, 0, 0, 0]) + _random()
        self.assertEqual(scan_bytes(bare, file="x", stock_gdpc=True), [])

    def test_hits_are_ordered_by_offset_and_report_first_offset(self) -> None:
        data = b"FORTRESSGD" + _random() + b"Can't open encrypted pack directory." + b"FORTRESSGD"
        hits = scan_bytes(data, file="game.pck", godot_tag=TAG)
        self.assertEqual([(h.kind, h.offset) for h in hits], [(FINGERPRINT, 0), (ANCHOR_STRING, 4106)])
        self.assertEqual({h.file for h in hits}, {"game.pck"})


class VerifyScanCliTests(unittest.TestCase):
    def _project(self, root: Path, *, dialect: bool) -> bytes:
        write_godot_stub(root)
        self.assertEqual(run_fortressgd("init", cwd=root).returncode, 0)
        if not dialect:
            toml = root / ".fortressgd.toml"
            toml.write_text(toml.read_text(encoding="utf-8").replace("dialect = true", "dialect = false"), encoding="utf-8")
        self.assertEqual(run_fortressgd("secret", "generate", cwd=root).returncode, 0)
        return secret_bytes_from_hex(read_secret_file(root / ".fortressgd.secret"))

    def _stock_pack(self, secret: bytes, planted: bytes = b"") -> bytes:
        # An encrypted directory and scene, with the planted bytes in a plaintext
        # media body (a narrower Encryption Include Filters is the project's choice).
        key = dialect_key_for_secret(secret, TAG)
        return make_gdpc(
            ["main.tscn", "icon.png"],
            flags=PACK_DIR_ENCRYPTED,
            aes_key=key,
            contents={
                "main.tscn": export_fae(b"[gd_scene format=3]\n", key, secret, TAG),
                "icon.png": b"\x89PNG" + _random(256) + planted + _random(256),
            },
            file_flags={"main.tscn": PACK_FILE_ENCRYPTED},
        )

    def test_clean_derived_key_pack_and_executable_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = self._project(root, dialect=False)
            pck = root / "game.pck"
            pck.write_bytes(self._stock_pack(secret))
            exe = root / "game.x86_64"
            exe.write_bytes(_random(1 << 16))
            proc = run_fortressgd("verify", str(pck), "--executable", str(exe), cwd=root)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_planted_kinds_fail_verify_without_printing_secret_material(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = self._project(root, dialect=False)
            key = dialect_key_for_secret(secret, TAG)
            cases = [
                (b"FortressGD", "fingerprint", '"FortressGD"'),
                (secret.hex().encode("ascii"), "secret-material", "project secret (hex)"),
                (key, "secret-material", "derived AES key (raw bytes)"),
                (b"Can't open encrypted pack directory.", "anchor-string", '"Can\'t open encrypted pack directory."'),
            ]
            for planted, kind, label in cases:
                with self.subTest(kind=kind, label=label):
                    pck = root / "game.pck"
                    pck.write_bytes(self._stock_pack(secret, planted))
                    proc = run_fortressgd("verify", str(pck), cwd=root)
                    combined = proc.stdout + proc.stderr
                    self.assertEqual(proc.returncode, 2, combined)
                    self.assertIn("game.pck at offset 0x", proc.stderr)
                    self.assertIn("{0} ({1}".format(kind, label), proc.stderr)
                    self.assertIn("Run: fortressgd doctor", proc.stderr)
                    for value in (secret.hex(), key.hex()):
                        self.assertNotIn(value, combined.lower())

    def test_executable_with_embedded_pack_is_scanned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = self._project(root, dialect=False)
            exe = root / "game.exe"
            exe.write_bytes(embed_exe(self._stock_pack(secret), prefix=b"MZ" + b"Can't open encrypted pack directory." + _random(512)))
            proc = run_fortressgd("verify", str(exe), cwd=root)
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertIn("game.exe at offset 0x2: anchor-string", proc.stderr)

    def test_separate_executable_is_scanned_and_named(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = self._project(root, dialect=False)
            pck = root / "game.pck"
            pck.write_bytes(self._stock_pack(secret))
            exe = root / "game.x86_64"
            exe.write_bytes(_random(1024) + b"fortressgd.pack.sig.v1" + _random(1024))
            plain = run_fortressgd("verify", str(pck), cwd=root)
            self.assertEqual(plain.returncode, 0, plain.stdout + plain.stderr)
            proc = run_fortressgd("verify", str(pck), "--executable", str(exe), cwd=root)
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertIn('game.x86_64 at offset 0x400: fingerprint ("fortressgd")', proc.stderr)
            self.assertNotIn("game.pck at offset", proc.stderr)

    def test_dialect_pack_with_a_stock_header_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = self._project(root, dialect=True)
            magic, perm, key = dialect_params_for_secret(secret, TAG)
            pack = encode_dialect_index(["main.tscn", "main.gdc"], magic=magic, perm=perm, flags=PACK_DIR_ENCRYPTED, aes_key=key)
            pck = root / "game.pck"
            pck.write_bytes(pack)
            clean = run_fortressgd("verify", str(pck), cwd=root)
            self.assertEqual(clean.returncode, 0, clean.stdout + clean.stderr)
            # A stock header too short to open still gives the build away.
            pck.write_bytes(pack + STOCK_HEADER + bytes(8))
            proc = run_fortressgd("verify", str(pck), cwd=root)
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertIn("stock-magic (stock GDPC pack header)", proc.stderr)

    def test_derived_key_pack_may_have_a_stock_header(self) -> None:
        # dialect = false ships a stock GDPC pack by design.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = self._project(root, dialect=False)
            pck = root / "game.pck"
            pck.write_bytes(self._stock_pack(secret, STOCK_HEADER))
            proc = run_fortressgd("verify", str(pck), cwd=root)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_phase1_unencrypted_export_with_stock_executable_passes(self) -> None:
        # A plain editor export: project files name the plugin, and the stock
        # template still has the KeyDot anchor. Neither is a protected build.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pck = root / "game.pck"
            pck.write_bytes(make_gdpc(["project.binary"], contents={"project.binary": b"res://addons/fortressgd/plugin.cfg"}))
            exe = root / "game.exe"
            exe.write_bytes(_random(512) + b"Can't open encrypted pack directory." + _random(512))
            proc = run_fortressgd("verify", str(pck), "--executable", str(exe), cwd=root)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_unreadable_executable_is_an_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = self._project(root, dialect=False)
            pck = root / "game.pck"
            pck.write_bytes(self._stock_pack(secret))
            proc = run_fortressgd("verify", str(pck), "--executable", str(root / "missing.exe"), cwd=root)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("cannot read", proc.stderr)


if __name__ == "__main__":
    unittest.main()
