"""Check the bytecode in an exported pack: nameless or stock (#73).

    python -m tests.nameless_check --project DIR --expect nameless PACK [--name NAME ...]
    python -m tests.nameless_check --project DIR --expect stock PACK

The pack is opened with the project's secret, Godot tag and key_epoch (a stock
GDPC pack with the derived key, or the project's dialect), and every packed .gdc is
decrypted. With --expect nameless each one must have empty stock identifier and
line tables and an FGDN block right after them whose names and line starts decode,
and every --name must be among the names of at least one script. With --expect
stock each one must still have its stock identifier table, which is what an export
without nameless_bytecode gets from the same shared editor. e2e runs this on the
packs it exports; `verify` checks only the stock tables.
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

from fortressgd.core.gdc import (
    FGDN_MAGIC,
    VARIANT_NODE_PATH,
    VARIANT_PACKED_BYTE_ARRAY,
    decode_constant,
    decode_ident_entry,
    find_gdsc,
    gdsc_debug_name_counts,
)


class CheckError(Exception):
    pass


def _skip_variant(data: bytes, i: int) -> int:
    """Index after the Variant encoded at i (encode_variant, no objects).

    Only the types a GDScript constant table holds in practice; anything else
    raises, so the check never reads past a value it does not understand."""
    header = struct.unpack_from("<I", data, i)[0]
    vtype = header & 0xFF
    flag64 = bool(header & (1 << 16))
    i += 4
    if vtype == 0:  # NIL
        return i
    if vtype in (1, 2, 3):  # BOOL, INT, FLOAT
        return i + (8 if flag64 and vtype != 1 else 4)
    if vtype in (4, 21):  # STRING, STRING_NAME
        n = struct.unpack_from("<I", data, i)[0]
        return i + 4 + n + (-n % 4)
    if vtype in (VARIANT_NODE_PATH, VARIANT_PACKED_BYTE_ARRAY):
        # ^"..." literals, and string constants encrypt_strings encrypted (#19).
        return decode_constant(data, i - 4)[2]
    sizes = {5: 8, 6: 8, 7: 16, 8: 16, 9: 12, 10: 12, 12: 16, 13: 16, 20: 16}  # vectors, rects, colors
    if vtype in sizes:
        return i + sizes[vtype] * (2 if flag64 and vtype != 20 else 1)
    raise CheckError("constant of Variant type {0} is not supported by this check".format(vtype))


def fgdn_contents(contents: bytes) -> tuple[list[str], list[tuple[int, int, int]]]:
    """(names, line starts) from the FGDN block of nameless GDSC contents."""
    ident_count, const_count, line_count, _token_count = struct.unpack_from("<IIII", contents, 0)
    if ident_count or line_count:
        raise CheckError("stock identifier table ({0}) or line table ({1}) is not empty".format(ident_count, line_count))
    i = 16
    for _ in range(const_count):
        i = _skip_variant(contents, i)
    if contents[i : i + 4] != FGDN_MAGIC:
        raise CheckError("no FGDN block after the stock tables")
    count = struct.unpack_from("<I", contents, i + 4)[0]
    i += 8
    names = []
    for _ in range(count):
        name, i = decode_ident_entry(contents, i)
        names.append(name)
    starts_count = struct.unpack_from("<I", contents, i)[0]
    i += 4
    if i + 12 * starts_count > len(contents):
        raise CheckError("FGDN line table is cut short")
    starts = [struct.unpack_from("<III", contents, i + 12 * k) for k in range(starts_count)]
    return names, starts


def _contents(blob: bytes) -> bytes:
    gdsc = find_gdsc(blob)
    if gdsc is None:
        raise CheckError("not GDScript bytecode")
    if struct.unpack_from("<I", gdsc, 8)[0] != 0:
        raise CheckError("Compressed binary tokens; export with Binary tokens for this check")
    return gdsc[12:]


def check_pack(data: bytes, *, secret: bytes, godot_tag: str, key_epoch: int, expect: str, names: list[str]) -> list[str]:
    """One line per packed .gdc; raises CheckError on the first that does not match."""
    from fortressgd.core.pack import PACK_FILE_ENCRYPTED, find_gdpc_offset
    from fortressgd.core.pack_dialect import decrypt_fae_blob, dialect_params_for_secret, read_dialect_listing
    from fortressgd.core.verify import read_stock_listing

    magic, perm, key = dialect_params_for_secret(secret, godot_tag, key_epoch=key_epoch)
    if find_gdpc_offset(data) is not None:
        listing = read_stock_listing(data, secret=secret, godot_tag=godot_tag, source="pack", key_epoch=key_epoch)
    else:
        listing = read_dialect_listing(data, magic=magic, perm=perm, aes_key=key)
    lines: list[str] = []
    seen: set[str] = set()
    for item in listing.files:
        if not item.path.endswith(".gdc"):
            continue
        blob = listing.blob(data, item)
        if item.flags & PACK_FILE_ENCRYPTED:
            blob = decrypt_fae_blob(blob, key)
        try:
            contents = _contents(blob)
            if expect == "stock":
                counts = gdsc_debug_name_counts(blob)
                if not counts or counts[0] == 0:
                    raise CheckError("no stock identifier table")
                lines.append("{0}: stock tables ({1} identifiers, {2} line starts)".format(item.path, *counts))
            else:
                found, starts = fgdn_contents(contents)
                seen.update(found)
                lines.append("{0}: nameless ({1} names, {2} line starts in FGDN)".format(item.path, len(found), len(starts)))
        except (CheckError, ValueError, struct.error) as exc:
            raise CheckError("{0}: {1}".format(item.path, exc)) from exc
    if not lines:
        raise CheckError("the pack holds no .gdc")
    missing = [n for n in names if n not in seen]
    if missing:
        raise CheckError("FGDN names lack {0}".format(", ".join(missing)))
    return lines


def main(argv: list[str] | None = None) -> int:
    from fortressgd.core.config import key_epoch
    from fortressgd.core.export import load_project_config
    from fortressgd.core.secret import load_secret_hex
    from fortressgd.core.templates import concrete_godot_tag

    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--project", required=True, type=Path)
    parser.add_argument("--expect", required=True, choices=("nameless", "stock"))
    parser.add_argument("--name", action="append", default=[], help="a name FGDN must hold (nameless only)")
    parser.add_argument("pack", type=Path)
    args = parser.parse_args(argv)
    cfg = load_project_config(args.project)
    secret = bytes.fromhex(load_secret_hex(cwd=args.project))
    try:
        lines = check_pack(
            args.pack.read_bytes(),
            secret=secret,
            godot_tag=concrete_godot_tag(str(cfg["godot"])),
            key_epoch=key_epoch(cfg),
            expect=args.expect,
            names=args.name,
        )
    except CheckError as exc:
        print("error: {0}: {1}".format(args.pack, exc), file=sys.stderr)
        return 1
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
