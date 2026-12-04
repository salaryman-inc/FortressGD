"""Encrypted string constants (#19): fortressgd/core/string_table.py, the GDSC
constant table codec in gdc.py, and tests/strings_check.py on built packs."""

from __future__ import annotations

import hashlib
import struct
import unittest

from fortressgd.core.aes_cfb import aes256_cfb128
from fortressgd.core.gdc import (
    GDSC_MAGIC,
    TOKENIZER_VERSION,
    VARIANT_BOOL,
    VARIANT_FLOAT,
    VARIANT_INT,
    VARIANT_NIL,
    VARIANT_NODE_PATH,
    VARIANT_PACKED_BYTE_ARRAY,
    VARIANT_STRING,
    VARIANT_STRING_NAME,
    decode_constant,
    encode_constant,
    encode_gdsc,
    gdsc_constants,
)
from fortressgd.core.pack import PACK_DIR_ENCRYPTED, PACK_FILE_ENCRYPTED
from fortressgd.core.pack_dialect import dialect_key_for_secret, encrypt_fae_directory
from fortressgd.core.string_table import (
    HEADER_LEN,
    KIND_NODE_PATH,
    KIND_STRING,
    KIND_STRING_NAME,
    STRINGS_ENV,
    StringTableError,
    check_gdsc_strings,
    constant_iv,
    decrypt_constant,
    encrypt_constant,
    format_strings_env,
    parse_strings_env,
    string_key_for_secret,
)
from tests.gdpc_fixture import make_gdpc
from tests.strings_check import CheckError, check_pack

SECRET = hashlib.sha256(b"fortressgd.test.string-table").digest()
KEY = string_key_for_secret(SECRET, "4.6.2")
TEXTS = ["FortressGD sample project", "", "on_hit", "été ☃ \U0001f600", "x" * 1000]


class KeyTests(unittest.TestCase):
    def test_key_is_per_secret_tag_and_epoch_and_not_the_pack_key(self) -> None:
        self.assertEqual(len(KEY), 32)
        self.assertEqual(KEY, string_key_for_secret(SECRET, "4.6.2"))
        others = [
            string_key_for_secret(SECRET, "4.7.2"),
            string_key_for_secret(SECRET, "4.6.2", key_epoch=1),
            string_key_for_secret(bytes(32), "4.6.2"),
            dialect_key_for_secret(SECRET, "4.6.2"),
        ]
        for other in others:
            self.assertNotEqual(KEY, other)
        with self.assertRaises(ValueError):
            string_key_for_secret(b"short", "4.6.2")


class ConstantTests(unittest.TestCase):
    def test_round_trip_every_kind(self) -> None:
        for kind in (KIND_STRING, KIND_STRING_NAME, KIND_NODE_PATH):
            for text in TEXTS:
                blob = encrypt_constant(KEY, kind, text)
                raw = text.encode("utf-8")
                self.assertEqual(len(blob), HEADER_LEN + len(raw))
                self.assertEqual(blob[0], kind)
                self.assertEqual(decrypt_constant(KEY, blob), (kind, text))
                if len(raw) >= 4:
                    self.assertNotIn(raw, blob)

    def test_layout_is_aes_cfb_with_a_text_derived_iv(self) -> None:
        # The template (0007-string-table.patch) computes exactly this:
        # iv = SHA-256(key || kind || utf8)[:16], then AES-256-CFB128 of the text.
        text = "FortressGD sample project".encode("utf-8")
        blob = encrypt_constant(KEY, KIND_STRING, text.decode())
        iv = hashlib.sha256(KEY + bytes([KIND_STRING]) + text).digest()[:16]
        self.assertEqual(blob[1:HEADER_LEN], iv)
        self.assertEqual(constant_iv(KEY, KIND_STRING, text), iv)
        padded = text + b"\0" * (-len(text) % 16)
        self.assertEqual(blob[HEADER_LEN:], aes256_cfb128(KEY, iv, padded, encrypt=True)[: len(text)])

    def test_equal_texts_encrypt_equally_and_kinds_differ(self) -> None:
        # Deterministic, so the editor writes the same bytes on every export; the
        # kind is part of the IV, so a String and a StringName of one text differ.
        a = encrypt_constant(KEY, KIND_STRING, "on_hit")
        self.assertEqual(a, encrypt_constant(KEY, KIND_STRING, "on_hit"))
        self.assertNotEqual(a[1:], encrypt_constant(KEY, KIND_STRING_NAME, "on_hit")[1:])

    def test_wrong_key_or_damage_is_refused(self) -> None:
        blob = encrypt_constant(KEY, KIND_STRING, "FortressGD sample project")
        other = string_key_for_secret(SECRET, "4.6.2", key_epoch=1)
        with self.assertRaises(StringTableError):
            decrypt_constant(other, blob)
        for i in range(len(blob)):
            damaged = bytearray(blob)
            damaged[i] ^= 0x40
            with self.subTest(byte=i), self.assertRaises(StringTableError):
                decrypt_constant(KEY, bytes(damaged))
        for bad in (b"", blob[:HEADER_LEN - 1], b"\x00" + blob[1:], b"\x04" + blob[1:]):
            with self.assertRaises(StringTableError):
                decrypt_constant(KEY, bad)

    def test_rejects_bad_arguments(self) -> None:
        with self.assertRaises(ValueError):
            encrypt_constant(KEY, 4, "x")
        with self.assertRaises(ValueError):
            encrypt_constant(KEY[:16], KIND_STRING, "x")


class EnvTests(unittest.TestCase):
    def test_format_and_parse(self) -> None:
        self.assertEqual(STRINGS_ENV, "FORTRESSGD_STRINGS")
        value = format_strings_env(KEY)
        self.assertEqual(value, "1:" + KEY.hex())
        self.assertEqual(parse_strings_env(value), (KEY, []))
        plain = ["on_hit", "a,b:c", "été"]
        value = format_strings_env(KEY, plain)
        self.assertEqual(value, "1:{0}:{1}".format(KEY.hex(), ",".join(t.encode().hex() for t in plain)))
        self.assertEqual(parse_strings_env(value), (KEY, [t.encode("utf-8") for t in plain]))
        self.assertIsNone(parse_strings_env(None))
        self.assertIsNone(parse_strings_env(""))

    def test_malformed_values_raise(self) -> None:
        # The same values tests/test_shared_editor.py feeds the editor header,
        # which exits 2 on each of them.
        from tests.test_shared_editor import STRINGS_MALFORMED

        for value in STRINGS_MALFORMED:
            with self.subTest(value=value), self.assertRaises(ValueError):
                parse_strings_env(value)

    def test_format_rejects_bad_input(self) -> None:
        with self.assertRaises(ValueError):
            format_strings_env(KEY[:31])
        for plain in ([""], [1], ["ok", None]):
            with self.subTest(plain=plain), self.assertRaises(ValueError):
                format_strings_env(KEY, plain)  # type: ignore[arg-type]


class GdscConstantTests(unittest.TestCase):
    CONSTANTS = [
        (VARIANT_NIL, None),
        (VARIANT_BOOL, True),
        (VARIANT_INT, -32),
        (VARIANT_INT, 1 << 40),
        (VARIANT_FLOAT, 0.25),
        (VARIANT_STRING, "FortressGD sample project"),
        (VARIANT_STRING_NAME, "on_hit"),
        (VARIANT_NODE_PATH, "../Player:position"),
        (VARIANT_NODE_PATH, "/root/Main"),
        (VARIANT_NODE_PATH, "."),
        (VARIANT_PACKED_BYTE_ARRAY, b"\x01\x02\x03"),
    ]

    def test_round_trip(self) -> None:
        for named in (False, True):
            blob = encode_gdsc(["health"], nameless=named, token_line_count=1, constants=self.CONSTANTS)
            self.assertEqual(gdsc_constants(blob), self.CONSTANTS)

    def test_node_path_layout(self) -> None:
        # marshalls.cpp: name count | 0x80000000, subname count, flags (1 = absolute),
        # then each name and subname as a padded UTF-8 string.
        data = encode_constant(VARIANT_NODE_PATH, "/a/b:c")
        self.assertEqual(struct.unpack_from("<IIII", data), (VARIANT_NODE_PATH, 2 | 0x80000000, 1, 1))
        self.assertEqual(decode_constant(data, 0), (VARIANT_NODE_PATH, "/a/b:c", len(data)))
        # The old flag 2 (a property stored apart) counts as one more subname.
        old = struct.pack("<IIII", VARIANT_NODE_PATH, 1 | 0x80000000, 0, 2)
        old += struct.pack("<I", 1) + b"a\0\0\0" + struct.pack("<I", 1) + b"p\0\0\0"
        self.assertEqual(decode_constant(old, 0)[1], "a:p")

    def test_rejects_what_it_does_not_understand(self) -> None:
        with self.assertRaisesRegex(ValueError, "Variant type 17"):
            decode_constant(struct.pack("<I", 17), 0)
        with self.assertRaises(ValueError):
            decode_constant(encode_constant(VARIANT_STRING, "abcdef")[:-4], 0)
        with self.assertRaises(ValueError):
            gdsc_constants(GDSC_MAGIC + struct.pack("<II", TOKENIZER_VERSION, 0) + struct.pack("<IIII", 0, 1, 0, 0))

    def test_check_gdsc_strings_counts(self) -> None:
        enc = [
            (VARIANT_PACKED_BYTE_ARRAY, encrypt_constant(KEY, KIND_STRING, "secret text")),
            (VARIANT_PACKED_BYTE_ARRAY, encrypt_constant(bytes(32), KIND_STRING, "other build")),
            (VARIANT_STRING_NAME, "on_hit"),
            (VARIANT_STRING, "plain text"),
            (VARIANT_INT, 3),
        ]
        counts = check_gdsc_strings(encode_gdsc([], constants=enc), KEY, ["on_hit"])
        self.assertEqual((counts.plain, counts.kept, counts.encrypted, counts.bad, counts.leaked), (2, 1, 1, 1, 1))


def _pack(constants: list[tuple[int, object]]) -> bytes:
    """A derived-key (dialect = false) pack with one main.gdc."""
    key = dialect_key_for_secret(SECRET, "4.6.2")
    body = encode_gdsc(["_ready"], nameless=True, token_line_count=1, constants=constants)
    return make_gdpc(
        ["res://main.gdc", "res://main.tscn"],
        flags=PACK_DIR_ENCRYPTED,
        aes_key=key,
        contents={"res://main.gdc": encrypt_fae_directory(body, key, bytes(16)), "res://main.tscn": b"[gd_scene]"},
        file_flags={"res://main.gdc": PACK_FILE_ENCRYPTED},
    )


class StringsCheckTests(unittest.TestCase):
    """tests/strings_check.py, which e2e runs on the packs it exports."""

    LITERAL = "FortressGD sample project"

    def _check(self, data: bytes, expect: str, literals: list[str], plain: list[str] | None = None) -> list[str]:
        return check_pack(
            data, secret=SECRET, godot_tag="4.6.2", key_epoch=0, expect=expect, literals=literals, plain_strings=plain
        )

    def test_encrypted_pack(self) -> None:
        data = _pack(
            [
                (VARIANT_PACKED_BYTE_ARRAY, encrypt_constant(KEY, KIND_STRING, self.LITERAL)),
                (VARIANT_PACKED_BYTE_ARRAY, encrypt_constant(KEY, KIND_NODE_PATH, "../Player:position")),
                (VARIANT_INT, 64),
            ]
        )
        self.assertEqual(
            self._check(data, "encrypted", [self.LITERAL, "../Player:position"]),
            ["res://main.gdc: 2 encrypted string constant(s), 0 kept plain"],
        )
        with self.assertRaisesRegex(CheckError, "encrypted string constant"):
            self._check(data, "plain", [])
        with self.assertRaisesRegex(CheckError, "--literal #1 is not a string constant"):
            self._check(data, "encrypted", ["missing"])

    def test_plain_pack(self) -> None:
        data = _pack([(VARIANT_STRING, self.LITERAL), (VARIANT_STRING_NAME, "on_hit")])
        self.assertEqual(
            self._check(data, "plain", [self.LITERAL]), ["res://main.gdc: 2 string constant(s) as text"]
        )
        with self.assertRaisesRegex(CheckError, "2 string constant"):
            self._check(data, "encrypted", [])
        # plain_strings: listed literals may stay text; the others may not.
        with self.assertRaisesRegex(CheckError, "1 string constant"):
            self._check(data, "encrypted", [], plain=["on_hit"])
        self.assertEqual(
            self._check(data, "encrypted", ["on_hit"], plain=["on_hit", self.LITERAL]),
            ["res://main.gdc: 0 encrypted string constant(s), 2 kept plain"],
        )

    def test_other_build_key_fails(self) -> None:
        other = string_key_for_secret(SECRET, "4.6.2", key_epoch=1)
        data = _pack([(VARIANT_PACKED_BYTE_ARRAY, encrypt_constant(other, KIND_STRING, self.LITERAL))])
        with self.assertRaisesRegex(CheckError, "does not decrypt"):
            self._check(data, "encrypted", [])

    def test_literal_elsewhere_in_the_bytecode_fails(self) -> None:
        # The constant decrypts, but its text also sits in the bytecode as plain
        # bytes, here inside a literal plain_strings keeps.
        data = _pack(
            [
                (VARIANT_PACKED_BYTE_ARRAY, encrypt_constant(KEY, KIND_STRING, "speed_boost")),
                (VARIANT_STRING, "say speed_boost now"),
            ]
        )
        self._check(data, "encrypted", ["say speed_boost now"], plain=["say speed_boost now"])
        with self.assertRaisesRegex(CheckError, "--literal #1 is in a decrypted .gdc as plain text"):
            self._check(data, "encrypted", ["speed_boost"], plain=["say speed_boost now"])

    def test_pack_without_bytecode_fails(self) -> None:
        data = make_gdpc(["res://main.tscn"], contents={"res://main.tscn": b"[gd_scene]"})
        with self.assertRaisesRegex(CheckError, "no .gdc"):
            self._check(data, "encrypted", [])


if __name__ == "__main__":
    unittest.main()
