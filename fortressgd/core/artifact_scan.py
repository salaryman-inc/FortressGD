"""Byte scan of shipped artifacts (#20): material that must never be in a pack or executable.

Four kinds, each a reason `fortressgd verify` fails:

- fingerprint: a string that names FortressGD, so an attacker can go straight to
  the matching code in this repository instead of analysing the build.
- secret-material: the project secret or a key derived from it (mangler key, pack
  AES key, string key, pack-signing seed), raw or as hex text. Same needles as
  leakscan.
- stock-magic: a stock GDPC pack header in a dialect build, matched with the
  format and major-version fields after it, so random ciphertext does not match.
  An executable with an embedded stock pack is caught too. There is no GDSC
  check: nameless bytecode keeps the stock GDSC magic (0003 drops only the name
  tables), and unencrypted bytecode is already a leak in verify (§10 item 5a).
- anchor-string: a stock Godot string KeyDot-class scanners use to find the key,
  or a 16-byte piece of one (anchor_fragments): an optimizer that folds a decoded
  string back into constants stores it in 16-byte pieces.

Patterns for the first and last kind live in anchors.json. Hits report the kind,
a label and the offset, never the matched value of secret material.

Fingerprints and anchor strings are checked only on protected builds (dialect, or
an encrypted pack directory). An unencrypted Phase 1 pack is readable anyway, its
project files name the editor plugin, and its executable is a stock template that
still has the anchor strings.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

FINGERPRINT = "fingerprint"
SECRET_MATERIAL = "secret-material"
STOCK_MAGIC = "stock-magic"
ANCHOR_STRING = "anchor-string"

# Shortest pattern anchors.json may list. A 4-byte pattern occurs by chance about
# once per 4 GiB of ciphertext; 8 bytes make a chance match negligible.
MIN_PATTERN_LEN = 8

# Stock pack header: "GDPC", u32 pack format 2..4, u32 Godot major 4 (core/pack.py).
_STOCK_GDPC = [b"GDPC" + bytes([fmt, 0, 0, 0, 4, 0, 0, 0]) for fmt in (2, 3, 4)]


@dataclass(frozen=True)
class ScanHit:
    file: str
    kind: str
    label: str
    offset: int


def anchors_path() -> Path:
    return Path(__file__).resolve().parent / "anchors.json"


def load_anchors(path: Path | None = None) -> dict:
    return json.loads((anchors_path() if path is None else Path(path)).read_text(encoding="utf-8"))


def anchor_strings(anchors: dict, godot_tag: str | None) -> list[str]:
    """The anchor strings for godot_tag, or for every tag when it is unknown."""
    by_tag = anchors.get("anchor_strings") or {}
    if godot_tag:
        return list(by_tag.get(godot_tag, []))
    seen: list[str] = []
    for values in by_tag.values():
        for value in values:
            if value not in seen:
                seen.append(value)
    return seen


def _needles(
    anchors: dict,
    *,
    protected: bool,
    secret: bytes | None,
    godot_tag: str | None,
    key_epoch: int,
    stock_gdpc: bool,
) -> dict[bytes, tuple[str, str]]:
    """needle bytes -> (kind, label). The first entry wins for a duplicate needle."""
    needles: dict[bytes, tuple[str, str]] = {}

    def add(needle: bytes, kind: str, label: str) -> None:
        needles.setdefault(needle, (kind, label))

    if protected:
        for word in anchors.get("fingerprints") or []:
            add(word.encode("ascii"), FINGERPRINT, '"{0}"'.format(word))
            add(word.encode("utf-16-le"), FINGERPRINT, '"{0}" (UTF-16)'.format(word))
        for text in anchor_strings(anchors, godot_tag):
            add(text.encode("utf-8"), ANCHOR_STRING, '"{0}"'.format(text))
        for piece in anchors.get("anchor_fragments") or []:
            add(piece.encode("utf-8"), ANCHOR_STRING, 'piece "{0}"'.format(piece))
    if secret is not None:
        from fortressgd.core.leakscan import secret_needles

        for label, needle in secret_needles(secret, godot_tag, key_epoch=key_epoch):
            add(needle, SECRET_MATERIAL, label)
    if stock_gdpc:
        for needle in _STOCK_GDPC:
            add(needle, STOCK_MAGIC, "stock GDPC pack header")
    return needles


def scan_bytes(
    data: bytes,
    *,
    file: str,
    protected: bool = True,
    secret: bytes | None = None,
    godot_tag: str | None = None,
    key_epoch: int = 0,
    stock_gdpc: bool = False,
    anchors: dict | None = None,
) -> list[ScanHit]:
    """
    The first offset of every pattern found in data, in one pass.

    protected: look for fingerprints and anchor strings (see the module docstring).
    secret: when given, also look for secret material (with godot_tag, the pack AES
    key and signing seed too). stock_gdpc: also look for a stock pack header, for
    dialect builds, which must not contain one.
    """
    needles = _needles(
        load_anchors() if anchors is None else anchors,
        protected=protected,
        secret=secret,
        godot_tag=godot_tag,
        key_epoch=key_epoch,
        stock_gdpc=stock_gdpc,
    )
    if not needles:
        return []
    # One alternation of plain literals, longest first, so the regex engine keeps
    # its fast path: one pass costs far less than one bytes.find per needle. The
    # matched bytes name the needle.
    ordered = sorted(needles, key=len, reverse=True)
    combined = re.compile(b"|".join(re.escape(n) for n in ordered))
    first: dict[tuple[str, str], int] = {}
    labels = set(needles.values())
    for match in combined.finditer(data):
        found = needles[match.group(0)]
        if found not in first:
            first[found] = match.start()
            if len(first) == len(labels):
                break
    return [
        ScanHit(file=file, kind=kind, label=label, offset=offset)
        for (kind, label), offset in sorted(first.items(), key=lambda item: item[1])
    ]


def format_hits(hits: Sequence[ScanHit]) -> list[str]:
    return [
        "  {0} at offset {1:#x}: {2} ({3})".format(hit.file, hit.offset, hit.kind, hit.label) for hit in hits
    ]
