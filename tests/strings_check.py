"""Check the string constants in an exported pack's bytecode: encrypted or plain (#19).

    python -m tests.strings_check --project DIR --expect encrypted PACK [--literal TEXT ...]
    python -m tests.strings_check --project DIR --expect plain PACK [--literal TEXT ...]

The pack is opened with the project's secret, Godot tag and key_epoch (a stock
GDPC pack with the derived key, or the project's dialect), and every packed .gdc
is decrypted. With --expect encrypted no String, StringName or NodePath constant
may be stored as text, other than those [production].plain_strings lists; every
encrypted constant must decrypt and check under the build's string key; each
--literal must be one of the decrypted constants, and its UTF-8 bytes must be in
no decrypted .gdc. With --expect plain, what an export without encrypt_strings
gets from the same shared editor, there is no encrypted constant and each
--literal is stored as text. Output gives counts only. e2e runs this on the packs
it exports; `verify` checks the same constants without --literal.
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

from fortressgd.core.gdc import STRING_VARIANTS, VARIANT_PACKED_BYTE_ARRAY, gdsc_constants, gdsc_contents
from fortressgd.core.string_table import StringTableError, decrypt_constant, string_key_for_secret


class CheckError(Exception):
    pass


def check_pack(
    data: bytes,
    *,
    secret: bytes,
    godot_tag: str,
    key_epoch: int,
    expect: str,
    literals: list[str],
    plain_strings: list[str] | None = None,
) -> list[str]:
    """One line per packed .gdc; raises CheckError on the first that does not match."""
    from fortressgd.core.pack import PACK_FILE_ENCRYPTED, find_gdpc_offset
    from fortressgd.core.pack_dialect import decrypt_fae_blob, dialect_params_for_secret, read_dialect_listing
    from fortressgd.core.verify import read_stock_listing

    magic, perm, key = dialect_params_for_secret(secret, godot_tag, key_epoch=key_epoch)
    string_key = string_key_for_secret(secret, godot_tag, key_epoch=key_epoch)
    if find_gdpc_offset(data) is not None:
        listing = read_stock_listing(data, secret=secret, godot_tag=godot_tag, source="pack", key_epoch=key_epoch)
    else:
        listing = read_dialect_listing(data, magic=magic, perm=perm, aes_key=key)
    keep = set(plain_strings or [])
    lines: list[str] = []
    texts: set[str] = set()
    bodies: list[bytes] = []
    for item in listing.files:
        if not item.path.endswith(".gdc"):
            continue
        blob = listing.blob(data, item)
        if item.flags & PACK_FILE_ENCRYPTED:
            blob = decrypt_fae_blob(blob, key)
        try:
            constants = gdsc_constants(blob)
            bodies.extend((blob, gdsc_contents(blob)))
        except (ValueError, struct.error) as exc:
            raise CheckError("{0}: {1}".format(item.path, exc)) from exc
        plain = [value for vtype, value in constants if vtype in STRING_VARIANTS]
        encrypted = [value for vtype, value in constants if vtype == VARIANT_PACKED_BYTE_ARRAY]
        texts.update(str(value) for value in plain)
        if expect == "plain":
            if encrypted:
                raise CheckError("{0}: {1} encrypted string constant(s)".format(item.path, len(encrypted)))
            lines.append("{0}: {1} string constant(s) as text".format(item.path, len(plain)))
            continue
        leaked = [value for value in plain if value not in keep]
        if leaked:
            raise CheckError("{0}: {1} string constant(s) as plain text".format(item.path, len(leaked)))
        for value in encrypted:
            assert isinstance(value, bytes)
            try:
                texts.add(decrypt_constant(string_key, value)[1])
            except StringTableError as exc:
                raise CheckError("{0}: {1}".format(item.path, exc)) from exc
        lines.append(
            "{0}: {1} encrypted string constant(s), {2} kept plain".format(item.path, len(encrypted), len(plain))
        )
    if not lines:
        raise CheckError("the pack holds no .gdc")
    for n, literal in enumerate(literals, 1):
        if literal not in texts:
            raise CheckError("--literal #{0} is not a string constant of any packed .gdc".format(n))
        if expect == "encrypted" and literal not in keep:
            raw = literal.encode("utf-8")
            if any(raw in body for body in bodies):
                raise CheckError("--literal #{0} is in a decrypted .gdc as plain text".format(n))
    return lines


def main(argv: list[str] | None = None) -> int:
    from fortressgd.core.config import key_epoch
    from fortressgd.core.export import load_project_config
    from fortressgd.core.secret import load_secret_hex
    from fortressgd.core.templates import concrete_godot_tag

    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--project", required=True, type=Path)
    parser.add_argument("--expect", required=True, choices=("encrypted", "plain"))
    parser.add_argument("--literal", action="append", default=[], help="a string literal of the project's scripts")
    parser.add_argument("pack", type=Path)
    args = parser.parse_args(argv)
    cfg = load_project_config(args.project)
    secret = bytes.fromhex(load_secret_hex(cwd=args.project))
    production = cfg.get("production") or {}
    try:
        lines = check_pack(
            args.pack.read_bytes(),
            secret=secret,
            godot_tag=concrete_godot_tag(str(cfg["godot"])),
            key_epoch=key_epoch(cfg),
            expect=args.expect,
            literals=args.literal,
            plain_strings=list(production.get("plain_strings") or []),
        )
    except CheckError as exc:
        print("error: {0}: {1}".format(args.pack, exc), file=sys.stderr)
        return 1
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
