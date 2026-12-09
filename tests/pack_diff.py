"""Compare two exports of the same project, file by file (DESIGN.md §5.2, IV seed).

    python -m tests.pack_diff --project DIR FIRST SECOND

Both packs are opened with the project's secret, Godot tag and key_epoch (a stock
GDPC pack with the derived key, or the project's dialect). Exit 0 when they hold the
same files with the same stored bytes, the encrypted directory included. Otherwise
each packed file whose stored bytes differ is named, and whether its plaintext
differs too: same plaintext under different ciphertext means the export drew
random IVs, which makes a delta updater such as Steam's SteamPipe send the file
again. e2e exports the sample project twice and runs this on the two packs.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


def diff_packs(first: bytes, second: bytes, *, secret: bytes, godot_tag: str, key_epoch: int) -> list[str]:
    """One line per difference; empty when the packs are byte-identical."""
    from fortressgd.core.pack import PACK_FILE_ENCRYPTED, find_gdpc_offset
    from fortressgd.core.pack_dialect import decrypt_fae_blob, dialect_params_for_secret, read_dialect_listing
    from fortressgd.core.verify import read_stock_listing

    magic, perm, key = dialect_params_for_secret(secret, godot_tag, key_epoch=key_epoch)

    def listing(data: bytes):
        if find_gdpc_offset(data) is not None:
            return read_stock_listing(data, secret=secret, godot_tag=godot_tag, source="pack", key_epoch=key_epoch)
        return read_dialect_listing(data, magic=magic, perm=perm, aes_key=key)

    a, b = listing(first), listing(second)
    files_a = {item.path: item for item in a.files}
    files_b = {item.path: item for item in b.files}
    lines: list[str] = []
    for path in sorted(set(files_a) ^ set(files_b)):
        lines.append("{0}: only in the {1} pack".format(path, "first" if path in files_a else "second"))
    for path in sorted(set(files_a) & set(files_b)):
        item_a, item_b = files_a[path], files_b[path]
        blob_a, blob_b = a.blob(first, item_a), b.blob(second, item_b)
        if blob_a == blob_b:
            continue
        plain_a = decrypt_fae_blob(blob_a, key) if item_a.flags & PACK_FILE_ENCRYPTED else blob_a
        plain_b = decrypt_fae_blob(blob_b, key) if item_b.flags & PACK_FILE_ENCRYPTED else blob_b
        if plain_a == plain_b:
            lines.append("{0}: same contents, different stored bytes (random IV?)".format(path))
        else:
            lines.append("{0}: contents differ ({1} and {2} bytes)".format(path, len(plain_a), len(plain_b)))
    if [i.path for i in a.files] != [i.path for i in b.files] and not lines:
        lines.append("the packs list the same files in a different order")
    if not lines and a.index_bytes(first) != b.index_bytes(second):
        lines.append("the pack directories differ")
    if not lines and first != second:
        lines.append("the packs differ outside their files and directory")
    return lines


def main(argv: list[str] | None = None) -> int:
    from fortressgd.core.config import key_epoch
    from fortressgd.core.export import load_project_config
    from fortressgd.core.secret import load_secret_hex
    from fortressgd.core.templates import concrete_godot_tag

    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--project", required=True, type=Path)
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    args = parser.parse_args(argv)
    cfg = load_project_config(args.project)
    lines = diff_packs(
        args.first.read_bytes(),
        args.second.read_bytes(),
        secret=bytes.fromhex(load_secret_hex(cwd=args.project)),
        godot_tag=concrete_godot_tag(str(cfg["godot"])),
        key_epoch=key_epoch(cfg),
    )
    if lines:
        print("error: {0} and {1} differ:".format(args.first, args.second), file=sys.stderr)
        for line in lines:
            print("  " + line, file=sys.stderr)
        return 1
    print("ok: {0} and {1} are byte-identical".format(args.first, args.second))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
