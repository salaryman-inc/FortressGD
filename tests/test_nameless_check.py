"""tests/nameless_check.py, the e2e check of packed bytecode (#73), on built packs."""

from __future__ import annotations

import hashlib
import struct
import unittest

from fortressgd.core.gdc import FGDN_MAGIC, GDSC_MAGIC, TOKENIZER_VERSION, encode_gdsc, encode_ident_entry
from fortressgd.core.pack import PACK_DIR_ENCRYPTED, PACK_FILE_ENCRYPTED
from fortressgd.core.pack_dialect import dialect_params_for_secret, encode_dialect_index, encrypt_fae_directory
from tests.gdpc_fixture import make_gdpc
from tests.nameless_check import CheckError, check_pack, fgdn_contents

SECRET = hashlib.sha256(b"fortressgd.test.nameless-check").digest()
TAG = "4.6.2"


def _pack(bodies: dict[str, bytes], *, dialect: bool) -> bytes:
    magic, perm, key = dialect_params_for_secret(SECRET, TAG)
    contents = {path: encrypt_fae_directory(body, key, bytes(16)) for path, body in bodies.items()}
    flags = {path: PACK_FILE_ENCRYPTED for path in bodies}
    if dialect:
        return encode_dialect_index(
            list(bodies), magic=magic, perm=perm, flags=PACK_DIR_ENCRYPTED, aes_key=key,
            contents=contents, file_flags=flags,
        )
    return make_gdpc(list(bodies), flags=PACK_DIR_ENCRYPTED, aes_key=key, contents=contents, file_flags=flags)


def _check(data: bytes, expect: str, names: list[str] | None = None) -> list[str]:
    return check_pack(data, secret=SECRET, godot_tag=TAG, key_epoch=0, expect=expect, names=names or [])


class NamelessCheckTests(unittest.TestCase):
    def test_nameless_and_stock_packs(self) -> None:
        nameless = encode_gdsc(["_ready", "health"], nameless=True, token_line_count=2, token_count=2)
        named = encode_gdsc(["_ready", "health"], token_line_count=2, token_count=2)
        for dialect in (False, True):
            with self.subTest(dialect=dialect):
                pack = _pack({"res://main.gdc": nameless, "res://main.tscn": b"[gd_scene]"}, dialect=dialect)
                self.assertEqual(
                    _check(pack, "nameless", ["_ready"]),
                    ["res://main.gdc: nameless (2 names, 2 line starts in FGDN)"],
                )
                with self.assertRaisesRegex(CheckError, "no stock identifier table"):
                    _check(pack, "stock")
                with self.assertRaisesRegex(CheckError, "FGDN names lack print"):
                    _check(pack, "nameless", ["print"])
                pack = _pack({"res://main.gdc": named}, dialect=dialect)
                self.assertEqual(_check(pack, "stock"), ["res://main.gdc: stock tables (2 identifiers, 2 line starts)"])
                with self.assertRaisesRegex(CheckError, r"stock identifier table \(2\)"):
                    _check(pack, "nameless")

    def test_a_pack_without_bytecode_fails(self) -> None:
        with self.assertRaisesRegex(CheckError, "no .gdc"):
            _check(_pack({"res://main.tscn": b"[gd_scene]"}, dialect=False), "nameless")

    def test_fgdn_after_a_constant_table(self) -> None:
        # Real scripts have constants (here a string, an int and a 64-bit float)
        # between the empty stock tables and FGDN.
        text = "FortressGD sample project".encode("utf-8")
        constants = struct.pack("<II", 4, len(text)) + text + b"\x00" * (-len(text) % 4)
        constants += struct.pack("<Ii", 2, -32) + struct.pack("<Id", 3 | 1 << 16, 0.91)
        fgdn = FGDN_MAGIC + struct.pack("<I", 1) + encode_ident_entry("print") + struct.pack("<4I", 1, 3, 4, 1)
        contents = struct.pack("<IIII", 0, 3, 0, 0) + constants + fgdn
        self.assertEqual(fgdn_contents(contents), (["print"], [(3, 4, 1)]))
        blob = GDSC_MAGIC + struct.pack("<II", TOKENIZER_VERSION, 0) + contents
        self.assertEqual(
            _check(_pack({"res://a.gdc": blob}, dialect=True), "nameless", ["print"]),
            ["res://a.gdc: nameless (1 names, 1 line starts in FGDN)"],
        )
        with self.assertRaisesRegex(CheckError, "cut short"):
            fgdn_contents(contents[:-4])
        with self.assertRaisesRegex(CheckError, "Variant type 17"):
            fgdn_contents(struct.pack("<IIII", 0, 1, 0, 0) + struct.pack("<I", 17) + fgdn)

    def test_fgdn_after_node_paths_and_encrypted_strings(self) -> None:
        # nameless_bytecode with encrypt_strings (#19): String constants are
        # PackedByteArrays, and ^"..." literals are NodePaths.
        from fortressgd.core.gdc import VARIANT_NODE_PATH, VARIANT_PACKED_BYTE_ARRAY, VARIANT_STRING_NAME
        from fortressgd.core.string_table import KIND_STRING, encrypt_constant

        constants = [
            (VARIANT_PACKED_BYTE_ARRAY, encrypt_constant(bytes(32), KIND_STRING, "FortressGD sample project")),
            (VARIANT_NODE_PATH, "../Player:position"),
            (VARIANT_STRING_NAME, "on_hit"),
        ]
        blob = encode_gdsc(["_ready", "health"], nameless=True, token_line_count=2, token_count=2, constants=constants)
        self.assertEqual(
            _check(_pack({"res://main.gdc": blob}, dialect=False), "nameless", ["health"]),
            ["res://main.gdc: nameless (2 names, 2 line starts in FGDN)"],
        )


if __name__ == "__main__":
    unittest.main()
