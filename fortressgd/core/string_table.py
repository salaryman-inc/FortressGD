"""Encrypted string constants in GDScript bytecode (#19, DESIGN.md §8.4).

With ``[production].encrypt_strings = true``, the shared export editor stores
every String, StringName and NodePath constant of a script's bytecode encrypted,
and the template decrypts it when it loads the script
(``0007-string-table.patch``). Each constant is replaced, in its place in the
GDSC constant table, by a PackedByteArray:

    kind (1 byte: 1 String, 2 StringName, 3 NodePath)
    iv   (16 bytes: SHA-256(key || kind || text)[:16])
    text (UTF-8, AES-256-CFB128 under key with that iv)

No GDScript literal is a PackedByteArray, so the template knows which constants
to decrypt without a marker. The IV doubles as a check: the template recomputes
it from the decrypted text and refuses the script if it differs, so a template
with another build's key fails to load the script instead of running it with
garbage strings.

The key is ``HKDF-SHA256(secret, salt, "fortressgd.strings.aes.v1", 32)`` with the
same per-build salt as the pack key (FGD-KDF-1, so ``key_epoch`` changes it too).
The template decodes it with the generated ``fgd_string_key()`` (§18.3); the
export side passes it to the shared editor in ``FORTRESSGD_STRINGS`` for one
export (§18.5). Nothing here prints or stores it.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Iterable, Sequence

from fortressgd.core.aes_cfb import aes256_cfb128
from fortressgd.core.kdf import hkdf_sha256
from fortressgd.core.secret import SECRET_BYTES

STRING_KEY_INFO = b"fortressgd.strings.aes.v1"
STRING_KEY_LEN = 32

# Set by `fortressgd export` for one export (patches/common/fortressgd_editor_dialect.h):
#   FORTRESSGD_STRINGS=1:<key, 64 lowercase hex>[:<hex utf-8>,<hex utf-8>...]
STRINGS_ENV = "FORTRESSGD_STRINGS"
STRINGS_ENV_VERSION = "1"

KIND_STRING = 1
KIND_STRING_NAME = 2
KIND_NODE_PATH = 3
KIND_NAMES = {KIND_STRING: "String", KIND_STRING_NAME: "StringName", KIND_NODE_PATH: "NodePath"}
IV_LEN = 16
HEADER_LEN = 1 + IV_LEN


class StringTableError(ValueError):
    """An encrypted constant that does not decrypt and check under the key."""


def string_key_for_secret(
    secret: bytes, godot_tag: str, dialect_seed: bytes | None = None, key_epoch: int = 0
) -> bytes:
    """The string key for this secret, Godot tag and key epoch."""
    from fortressgd.generator.dialect import derive_dialect_salt

    if len(secret) != SECRET_BYTES:
        raise ValueError("secret must be {0} bytes".format(SECRET_BYTES))
    salt = derive_dialect_salt(secret, godot_tag, dialect_seed, key_epoch)
    return hkdf_sha256(secret, salt, STRING_KEY_INFO, STRING_KEY_LEN)


def _cfb(key: bytes, iv: bytes, data: bytes, *, encrypt: bool) -> bytes:
    """AES-256-CFB128 over any length: CFB is a stream mode, so padding the input
    with zeros to a whole block and cutting the output back gives the same bytes
    as mbedtls' byte-wise CFB."""
    pad = -len(data) % 16
    return aes256_cfb128(key, iv, data + b"\0" * pad, encrypt=encrypt)[: len(data)]


def constant_iv(key: bytes, kind: int, text: bytes) -> bytes:
    return hashlib.sha256(key + bytes([kind]) + text).digest()[:IV_LEN]


def encrypt_constant(key: bytes, kind: int, text: str) -> bytes:
    """The PackedByteArray bytes the shared editor stores for one constant."""
    if kind not in KIND_NAMES:
        raise ValueError("unknown string constant kind {0}".format(kind))
    if len(key) != STRING_KEY_LEN:
        raise ValueError("string key must be 32 bytes")
    raw = text.encode("utf-8")
    iv = constant_iv(key, kind, raw)
    return bytes([kind]) + iv + _cfb(key, iv, raw, encrypt=True)


def decrypt_constant(key: bytes, blob: bytes) -> tuple[int, str]:
    """(kind, text) of an encrypted constant. Raises StringTableError when it does
    not check under ``key``, as the template refuses such a script."""
    if len(blob) < HEADER_LEN or blob[0] not in KIND_NAMES:
        raise StringTableError("not an encrypted string constant")
    kind, iv = blob[0], blob[1:HEADER_LEN]
    raw = _cfb(key, iv, blob[HEADER_LEN:], encrypt=False)
    if constant_iv(key, kind, raw) != iv:
        raise StringTableError("encrypted string constant does not decrypt with this build's string key")
    try:
        return kind, raw.decode("utf-8")
    except UnicodeDecodeError as exc:  # pragma: no cover - the check above already failed
        raise StringTableError("encrypted string constant is not UTF-8") from exc


def validate_plain_strings(values: Iterable[object]) -> list[str]:
    """[production].plain_strings: non-empty strings. Raises ValueError otherwise."""
    out = []
    for value in values:
        if not isinstance(value, str) or not value:
            raise ValueError("production.plain_strings must be an array of non-empty strings")
        out.append(value)
    return out


def format_strings_env(key: bytes, plain_strings: Sequence[str] = ()) -> str:
    """FORTRESSGD_STRINGS for one export: the key, then each text that stays plain."""
    if len(key) != STRING_KEY_LEN:
        raise ValueError("string key must be 32 bytes")
    value = "{0}:{1}".format(STRINGS_ENV_VERSION, key.hex())
    keep = [s.encode("utf-8").hex() for s in validate_plain_strings(plain_strings)]
    if keep:
        value += ":" + ",".join(keep)
    return value


@dataclass(frozen=True)
class GdscStrings:
    """What one .gdc's constant table holds, as far as encrypt_strings is concerned."""

    plain: int  # String, StringName or NodePath constants stored as text
    kept: int  # of those, the ones [production].plain_strings lists
    encrypted: int  # encrypted constants that decrypt and check under the key
    bad: int  # encrypted constants that do not (another build's key, or damage)

    @property
    def leaked(self) -> int:
        return self.plain - self.kept


def check_gdsc_strings(blob: bytes, string_key: bytes, plain_strings: Sequence[str] = ()) -> GdscStrings:
    """Count a GDSC blob's string constants: plain, allowlisted, encrypted, bad.

    Raises CompressedGdscError for compressed tokens without a zstd decoder, and
    ValueError for bytecode it cannot parse, so a caller fails closed."""
    from fortressgd.core.gdc import STRING_VARIANTS, VARIANT_PACKED_BYTE_ARRAY, gdsc_constants

    keep = set(plain_strings)
    plain = kept = encrypted = bad = 0
    for vtype, value in gdsc_constants(blob):
        if vtype in STRING_VARIANTS:
            plain += 1
            if value in keep:
                kept += 1
        elif vtype == VARIANT_PACKED_BYTE_ARRAY:
            assert isinstance(value, bytes)
            try:
                decrypt_constant(string_key, value)
            except StringTableError:
                bad += 1
            else:
                encrypted += 1
    return GdscStrings(plain=plain, kept=kept, encrypted=encrypted, bad=bad)


_HEX_DIGITS = frozenset("0123456789abcdef")


def _strict_hex(text: str) -> bytes:
    if not text or len(text) % 2 or not set(text) <= _HEX_DIGITS:
        raise ValueError("malformed {0}".format(STRINGS_ENV))
    return bytes.fromhex(text)


def parse_strings_env(value: str | None) -> tuple[bytes, list[bytes]] | None:
    """FORTRESSGD_STRINGS as the shared editor reads it: None when unset or empty,
    else (key, UTF-8 texts kept plain). Raises ValueError where the editor exits 2."""
    if not value:
        return None
    version, sep, rest = value.partition(":")
    if version != STRINGS_ENV_VERSION or not sep:
        raise ValueError("malformed {0}".format(STRINGS_ENV))
    key_hex, sep, keep_text = rest.partition(":")
    if len(key_hex) != 2 * STRING_KEY_LEN:
        raise ValueError("malformed {0}".format(STRINGS_ENV))
    key = _strict_hex(key_hex)
    keep = [_strict_hex(item) for item in keep_text.split(",")] if sep else []
    return key, keep
