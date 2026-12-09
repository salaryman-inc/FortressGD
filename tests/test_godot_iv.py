"""core/godot_iv.py against Godot's own code, and verify's random-IV check."""

from __future__ import annotations

import os
import unittest

from fortressgd.core.godot_iv import file_iv, fold_seed
from fortressgd.core.kdf import FGD_IV_SEED_INFO, SALT_LEN, pack_iv_seed
from fortressgd.core.pack import PACK_DIR_ENCRYPTED, PACK_FILE_ENCRYPTED, read_pack_listing_at
from fortressgd.core.pack_dialect import (
    STOCK_INDEX_PERM,
    STOCK_PACK_MAGIC,
    encrypt_fae_directory,
    read_dialect_listing_at,
)
from fortressgd.core.secret import SECRET_BYTES
from fortressgd.core.verify import random_iv_path
from tests.gdpc_fixture import make_gdpc
from tests.test_kdf import independent_hkdf_sha256

# (seed, plaintext, IV) printed by a C++ program that folds the seed over the
# plaintext as EditorExportPlatform::_encrypt_and_store_data does, then draws 16
# bytes with Godot 4.7.2's thirdparty/misc/pcg.cpp (pcg32_srandom_r with
# PCG_DEFAULT_INC_64, pcg32_random_r % 256), i.e. RandomPCG(seed).rand() % 256.
# 4.6.2's pcg.cpp, RandomPCG constructor and IV code are the same.
GODOT_VECTORS = (
    (1, b"hello", "593941cb94d6ac16fdcf1a47af6d8d1b"),
    (9223372036854775807, b"[gd_scene]", "31e0d66a2aa063d885955d1d04ec9e4b"),
    (123456789, b"x", "2f937dd302dffbb39c1e0ef28bf1fd44"),
    (42, b"", "b9a4c0c308140aa7c1671b87c585e963"),
    (5, "ÿþ-high-bytes".encode("utf-8"), "dc9deb93d567800cec2e103a50ca87ca"),
)


class GodotIvTests(unittest.TestCase):
    def test_matches_godot_pcg(self) -> None:
        for seed, plaintext, iv_hex in GODOT_VECTORS:
            with self.subTest(seed=seed, plaintext=plaintext):
                self.assertEqual(file_iv(seed, plaintext).hex(), iv_hex)

    def test_fold_is_uint64_djb2_xor(self) -> None:
        self.assertEqual(fold_seed(7, b""), 7)
        self.assertEqual(fold_seed(7, b"\x01"), (7 * 33) ^ 1)
        self.assertEqual(fold_seed((1 << 64) - 1, b"\x00"), ((1 << 64) - 1) * 33 % (1 << 64))

    def test_same_file_same_iv_and_changed_file_new_iv(self) -> None:
        self.assertEqual(file_iv(99, b"scene"), file_iv(99, b"scene"))
        self.assertNotEqual(file_iv(99, b"scene"), file_iv(99, b"scene!"))
        self.assertNotEqual(file_iv(99, b"scene"), file_iv(100, b"scene"))

    def test_seed_zero_is_refused(self) -> None:
        # Godot draws a random IV for seed 0; there is nothing to recompute.
        with self.assertRaises(ValueError):
            file_iv(0, b"x")


class PackIvSeedTests(unittest.TestCase):
    def test_is_63_bits_of_hkdf_and_never_zero(self) -> None:
        self.assertEqual(FGD_IV_SEED_INFO, b"fortressgd.pack.ivseed.v1")
        for _ in range(20):
            secret, salt = os.urandom(SECRET_BYTES), os.urandom(SALT_LEN)
            okm = independent_hkdf_sha256(secret, salt, b"fortressgd.pack.ivseed.v1", 8)
            expected = int.from_bytes(okm, "little") & ((1 << 63) - 1) or 1
            seed = pack_iv_seed(secret, salt)
            self.assertEqual(seed, expected)
            self.assertTrue(0 < seed < 1 << 63)

    def test_depends_on_secret_and_salt(self) -> None:
        secret, salt = bytes(range(SECRET_BYTES)), bytes(SALT_LEN)
        self.assertNotEqual(pack_iv_seed(secret, salt), pack_iv_seed(secret, b"\x01" * SALT_LEN))
        self.assertNotEqual(pack_iv_seed(secret, salt), pack_iv_seed(bytes(SECRET_BYTES), salt))


class RandomIvPathTests(unittest.TestCase):
    KEY = bytes(range(32))
    SEED = 0x1234_5678_9ABC_DEF0

    def _listing(self, bodies: dict[str, bytes], ivs: dict[str, bytes], plain: tuple[str, ...] = ()):
        contents, flags = {}, {}
        for path, body in bodies.items():
            if path in plain:
                contents[path] = body
            else:
                contents[path] = encrypt_fae_directory(body, self.KEY, ivs[path])
                flags[path] = PACK_FILE_ENCRYPTED
        data = make_gdpc(list(bodies), flags=PACK_DIR_ENCRYPTED, aes_key=self.KEY, contents=contents, file_flags=flags)
        listing = read_dialect_listing_at(
            data, 0, magic=STOCK_PACK_MAGIC, perm=STOCK_INDEX_PERM, aes_key=self.KEY
        )
        return data, listing

    def test_seeded_ivs_pass(self) -> None:
        bodies = {"main.gdc": b"GDSC" + bytes(40), "project.binary": b"ECFG" + bytes(8)}
        ivs = {path: file_iv(self.SEED, body) for path, body in bodies.items()}
        data, listing = self._listing(bodies, ivs)
        self.assertIsNone(random_iv_path(data, listing, self.KEY, self.SEED))

    def test_random_iv_names_the_checked_file(self) -> None:
        bodies = {"main.gdc": b"GDSC" + bytes(40), "project.binary": b"ECFG" + bytes(8)}
        ivs = {path: os.urandom(16) for path in bodies}
        data, listing = self._listing(bodies, ivs)
        self.assertEqual(random_iv_path(data, listing, self.KEY, self.SEED), "project.binary")
        # Another build's seed does not match either.
        ivs = {path: file_iv(self.SEED + 1, body) for path, body in bodies.items()}
        data, listing = self._listing(bodies, ivs)
        self.assertEqual(random_iv_path(data, listing, self.KEY, self.SEED), "project.binary")

    def test_without_project_binary_checks_the_smallest_body(self) -> None:
        bodies = {"big.tscn": b"[gd_scene]" + bytes(500), "small.gdc": b"GDSC" + bytes(4)}
        ivs = {"big.tscn": os.urandom(16), "small.gdc": file_iv(self.SEED, bodies["small.gdc"])}
        data, listing = self._listing(bodies, ivs)
        self.assertIsNone(random_iv_path(data, listing, self.KEY, self.SEED))
        ivs["small.gdc"] = os.urandom(16)
        data, listing = self._listing(bodies, ivs)
        self.assertEqual(random_iv_path(data, listing, self.KEY, self.SEED), "small.gdc")

    def test_nothing_encrypted_passes(self) -> None:
        data = make_gdpc(["main.tscn"], contents={"main.tscn": b"[gd_scene]"})
        listing = read_pack_listing_at(data, 0)
        self.assertIsNone(random_iv_path(data, listing, None, self.SEED))


class PackDiffTests(unittest.TestCase):
    """tests/pack_diff.py, which e2e runs on two exports of the sample project."""

    def _pack(self, secret: bytes, bodies: dict[str, bytes], iv) -> bytes:
        from fortressgd.core.pack_dialect import dialect_key_for_secret

        key = dialect_key_for_secret(secret, "4.6.2")
        contents = {path: encrypt_fae_directory(body, key, iv(body)) for path, body in bodies.items()}
        flags = dict.fromkeys(bodies, PACK_FILE_ENCRYPTED)
        return make_gdpc(list(bodies), flags=PACK_DIR_ENCRYPTED, aes_key=key, contents=contents, file_flags=flags)

    def test_names_random_ivs_and_changed_files(self) -> None:
        from tests.pack_diff import diff_packs

        secret = bytes(range(SECRET_BYTES))
        bodies = {"main.gdc": b"GDSC" + bytes(40), "main.tscn": b"[gd_scene]"}

        def seeded(body: bytes) -> bytes:
            return file_iv(77, body)

        first = self._pack(secret, bodies, seeded)
        self.assertEqual(diff_packs(first, self._pack(secret, bodies, seeded), secret=secret, godot_tag="4.6.2", key_epoch=0), [])
        lines = diff_packs(
            first, self._pack(secret, bodies, lambda body: os.urandom(16)),
            secret=secret, godot_tag="4.6.2", key_epoch=0,
        )
        self.assertEqual(lines, [
            "main.gdc: same contents, different stored bytes (random IV?)",
            "main.tscn: same contents, different stored bytes (random IV?)",
        ])
        changed = dict(bodies, **{"main.tscn": b"[gd_scene format=3]"})
        lines = diff_packs(first, self._pack(secret, changed, seeded), secret=secret, godot_tag="4.6.2", key_epoch=0)
        self.assertEqual(lines, ["main.tscn: contents differ (10 and 19 bytes)"])


if __name__ == "__main__":
    unittest.main()
