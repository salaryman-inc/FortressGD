"""Artifact writer for the stub `godot` binaries used by export tests.

`fortressgd export` runs Godot with the output path as the last argument and the
project root as cwd. The stub calls `write_artifact(sys.argv)` to leave a pack there
that `verify` can read, like a real export would:

- dialect = false: stock GDPC with an encrypted directory (export always sets
  encrypt_directory), keyed with the derived AES key.
- dialect = true: what the shared FortressGD export editor writes. It takes the
  magic and index field order from FORTRESSGD_PACK_PARAMS, which `fortressgd
  export` sets, and writes a stock pack when the variable is unset.
- FGD_STUB_BAKED_DIALECT=1: a patched editor built for this project, which
  ignores FORTRESSGD_PACK_PARAMS and uses the project's own values.
- FGD_STUB_IGNORE_PARAMS=1: an official editor, which ignores the variable and
  writes a stock pack. It also ignores FORTRESSGD_NAMELESS.

Encrypted bodies get the IV Godot gives them: derived from the exported preset's
`seed` and the plaintext when the seed is not 0 (core/godot_iv.py), random when it
is 0 or unset, Godot's default. FGD_STUB_RANDOM_IV=1 plays an exporter that ignores
the seed.

With FGD_STUB_GDSC=1, each packed .gdc gets a real GDScript token buffer,
encrypted with the pack key as Godot encrypts it. It is nameless when
FORTRESSGD_NAMELESS=1, as the shared editor writes it (#73), unless the stub
plays an editor that ignores that variable: FGD_STUB_IGNORE_PARAMS=1, or
FGD_STUB_IGNORE_NAMELESS=1 for a shared editor built before #73.

Its constant table holds STUB_CONSTANTS, the sample script's literals. With
FORTRESSGD_STRINGS set, as `fortressgd export` sets it for encrypt_strings (#19),
the String, StringName and NodePath ones are encrypted with the key it carries,
except those it lists to keep plain, as the shared editor stores them. A malformed
value exits 2 like the editor. FGD_STUB_IGNORE_PARAMS=1, or
FGD_STUB_IGNORE_STRINGS=1 for a shared editor built before #19, ignores it.

Environment switches (set by the test before running `fortressgd export`):

- FGD_STUB_FILES: comma-separated packed paths (default "main.tscn,main.gdc").
  A listed shader (.gdshader, .gdshaderinc) that exists in the project is packed
  with its contents on disk at export time, encrypted with the pack key, as Godot
  packs shader text under the "*" encryption filter export sets.
- FGD_STUB_RESOURCES=1: a listed text scene or resource (.tscn, .tres,
  project.godot) that exists in the project is packed with its contents on disk
  at export time, encrypted with the pack key, so a scene rewrite (#34) shows in
  the pack. With FGD_STUB_STALE_DIR, contents come from that folder instead (a
  stale converted scene Godot packed from its cache).
- FGD_STUB_SIBLING=1: write a pack-less executable at the output path and the
  pack next to it as <stem>.pck (non-embedded Linux/Windows export).
- FGD_STUB_NO_ARTIFACT=1: write nothing.
- FGD_STUB_EXE_TEXT: with FGD_STUB_SIBLING=1 or FGD_STUB_MACOS=1, text to put in
  the executable (a planted fingerprint or anchor string).
- Run with --script (the GDExtension name collector, #85), the stub writes the
  collector's JSON instead of an artifact: FGD_STUB_GDEXT_NAMES is its "names"
  (JSON, default {}) and FGD_STUB_GDEXT_FAILED its "failed" (JSON object of
  res:// path -> reason, default {}). FGD_STUB_GDEXT_SILENT=1 writes nothing and
  exits 1. FGD_STUB_GDEXT_LOG names a file to write the collector's argv and
  environment variable names to.
- FGD_STUB_MACOS=1: write a macOS app bundle as Godot's macOS exporter does, a
  .zip holding Game.app or, for an output path ending in .app, the folder:
  Contents/Info.plist, Contents/MacOS/Game and Contents/Resources/Game.pck. It
  records the codesign/codesign option it was given in Contents/codesign.txt.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from fortressgd.core.config import key_epoch, load_path
from fortressgd.core.errors import UserError
from fortressgd.core.export import find_preset, parse_export_presets
from fortressgd.core.gdc import (
    NAMELESS_ENV,
    STRING_VARIANTS,
    VARIANT_FLOAT,
    VARIANT_INT,
    VARIANT_NODE_PATH,
    VARIANT_PACKED_BYTE_ARRAY,
    VARIANT_STRING,
    VARIANT_STRING_NAME,
    encode_gdsc,
)
from fortressgd.core.godot_iv import file_iv
from fortressgd.core.pack import PACK_DIR_ENCRYPTED, PACK_FILE_ENCRYPTED
from fortressgd.core.pack_dialect import (
    PACK_PARAMS_ENV,
    dialect_key_for_secret,
    dialect_params_for_secret,
    encode_dialect_index,
    encrypt_fae_directory,
    parse_pack_params,
)
from fortressgd.generator.dialect import STOCK_PACK_MAGIC
from fortressgd.core.secret import read_secret_file, secret_bytes_from_hex
from fortressgd.core.string_table import STRINGS_ENV, encrypt_constant, parse_strings_env
from fortressgd.core.templates import concrete_godot_tag
from tests.gdpc_fixture import make_gdpc

# The literals of a script like testdata/sample_project/main.gd, one of each kind.
STUB_CONSTANTS = [
    (VARIANT_STRING, "FortressGD sample project"),
    (VARIANT_STRING_NAME, "on_hit"),
    (VARIANT_NODE_PATH, "../Player:position"),
    (VARIANT_INT, 64),
    (VARIANT_FLOAT, 0.25),
]
_KINDS = {VARIANT_STRING: 1, VARIANT_STRING_NAME: 2, VARIANT_NODE_PATH: 3}


def _parse_strings_env(value: str) -> tuple[bytes, set[str]]:
    """FORTRESSGD_STRINGS the way the editor header parses it; exit 2 if malformed."""
    try:
        parsed = parse_strings_env(value)
    except ValueError:
        sys.stderr.write("FortressGD: FORTRESSGD_STRINGS is malformed; refusing to write bytecode.\n")
        raise SystemExit(2)
    assert parsed is not None
    key, keep = parsed
    return key, {text.decode("utf-8") for text in keep}


def stub_constants() -> list[tuple[int, object]]:
    """STUB_CONSTANTS as the editor stores them for this export's environment."""
    value = os.environ.get(STRINGS_ENV, "")
    if (
        not value
        or os.environ.get("FGD_STUB_IGNORE_PARAMS") == "1"
        or os.environ.get("FGD_STUB_IGNORE_STRINGS") == "1"
    ):
        return list(STUB_CONSTANTS)
    key, keep = _parse_strings_env(value)
    out: list[tuple[int, object]] = []
    for vtype, text in STUB_CONSTANTS:
        if vtype in STRING_VARIANTS and text not in keep:
            assert isinstance(text, str)
            out.append((VARIANT_PACKED_BYTE_ARRAY, encrypt_constant(key, _KINDS[vtype], text)))
        else:
            out.append((vtype, text))
    return out


def _output_path(argv: list[str]) -> Path | None:
    if len(argv) < 2 or argv[-1].startswith("-"):
        return None
    # The last arg is the preset name when no output path was given.
    previous = argv[-2]
    if previous in ("--export-release", "--export-pack", "--export-debug"):
        return None
    return Path(argv[-1])


def preset_seed(root: Path, preset_name: str | None) -> int:
    """The `seed` Godot reads for the exported preset; 0 when it is unset."""
    presets = root / "export_presets.cfg"
    if preset_name is None or not presets.is_file():
        return 0
    try:
        preset = find_preset(parse_export_presets(presets.read_text(encoding="utf-8")), preset_name)
    except UserError:
        return 0
    return int(str(preset.get("seed") or "0"))


def build_pack(root: Path, files: list[str], seed: int = 0) -> bytes:
    shaders = [
        f for f in files if f.lower().endswith((".gdshader", ".gdshaderinc")) and (root / f).is_file()
    ]
    cfg = load_path(root / ".fortressgd.toml")
    tag = concrete_godot_tag(str(cfg["godot"]))
    secret = secret_bytes_from_hex(read_secret_file(root / ".fortressgd.secret"))
    epoch = key_epoch(cfg)
    # Like Godot: encrypt with GODOT_SCRIPT_ENCRYPTION_KEY, which fortressgd export sets.
    env_key = os.environ.get("GODOT_SCRIPT_ENCRYPTION_KEY", "")
    key = bytes.fromhex(env_key) if env_key else dialect_key_for_secret(secret, tag, key_epoch=epoch)
    if os.environ.get("FGD_STUB_RANDOM_IV") == "1":
        seed = 0

    def encrypt(body: bytes) -> bytes:
        # EditorExportPlatform::_encrypt_and_store_data: a seeded IV, or a random one.
        iv = file_iv(seed, body) if seed else os.urandom(16)
        return encrypt_fae_directory(body, key, iv)

    contents = {f: encrypt((root / f).read_bytes()) for f in shaders}
    file_flags = {f: PACK_FILE_ENCRYPTED for f in shaders}
    if os.environ.get("FGD_STUB_RESOURCES") == "1":
        stale = os.environ.get("FGD_STUB_STALE_DIR", "")
        source = Path(stale) if stale else root
        for f in files:
            if f.lower().endswith((".tscn", ".tres")) or f == "project.godot":
                if (source / f).is_file():
                    contents[f] = encrypt((source / f).read_bytes())
                    file_flags[f] = PACK_FILE_ENCRYPTED
    if os.environ.get("FGD_STUB_GDSC") == "1":
        nameless = (
            os.environ.get(NAMELESS_ENV) == "1"
            and os.environ.get("FGD_STUB_IGNORE_PARAMS") != "1"
            and os.environ.get("FGD_STUB_IGNORE_NAMELESS") != "1"
        )
        constants = stub_constants()
        for f in files:
            if f.lower().endswith(".gdc"):
                body = encode_gdsc(
                    ["health", "attack"],
                    nameless=nameless,
                    token_line_count=2,
                    token_count=2,
                    constants=constants,
                )
                contents[f] = encrypt(body)
                file_flags[f] = PACK_FILE_ENCRYPTED
    if (cfg.get("production") or {}).get("dialect", False):
        if os.environ.get("FGD_STUB_BAKED_DIALECT") == "1":
            magic, perm, _derived = dialect_params_for_secret(secret, tag, key_epoch=epoch)
        elif os.environ.get("FGD_STUB_IGNORE_PARAMS") == "1":
            magic, perm = STOCK_PACK_MAGIC, ()
        else:
            magic, perm = parse_pack_params(os.environ.get(PACK_PARAMS_ENV))
        if magic != STOCK_PACK_MAGIC:
            return encode_dialect_index(
                files, magic=magic, perm=perm, flags=PACK_DIR_ENCRYPTED, aes_key=key,
                contents=contents, file_flags=file_flags,
            )
    return make_gdpc(files, flags=PACK_DIR_ENCRYPTED, aes_key=key, contents=contents, file_flags=file_flags)


def answer_collector(argv: list[str]) -> None:
    """Play gdextension_names.gd: argv is godot ... --script <gd> -- <out> <res://x>..."""
    import json

    log = os.environ.get("FGD_STUB_GDEXT_LOG")
    if log:
        Path(log).write_text(json.dumps({"argv": argv, "env": sorted(os.environ)}), encoding="utf-8")
    if os.environ.get("FGD_STUB_GDEXT_SILENT") == "1":
        raise SystemExit(1)
    out = Path(argv[argv.index("--") + 1])
    out.write_text(
        json.dumps(
            {
                "format": 1,
                "names": json.loads(os.environ.get("FGD_STUB_GDEXT_NAMES", "{}")),
                "failed": json.loads(os.environ.get("FGD_STUB_GDEXT_FAILED", "{}")),
            }
        ),
        encoding="utf-8",
    )


def write_artifact(argv: list[str]) -> None:
    if "--script" in argv:
        answer_collector(argv)
        return
    if os.environ.get("FGD_STUB_NO_ARTIFACT") == "1":
        return
    out = _output_path(argv)
    if out is None:
        return
    root = Path.cwd()
    if not out.is_absolute():
        out = root / out
    if not out.parent.is_dir():
        # Real Godot does not create the output folder; fail the way it does.
        sys.stderr.write("ERROR: Prepare Template: The given export path doesn't exist.\n")
        raise SystemExit(1)
    files = [f for f in os.environ.get("FGD_STUB_FILES", "main.tscn,main.gdc").split(",") if f]
    pack = build_pack(root, files, preset_seed(root, argv[-2] if len(argv) >= 2 else None))
    if os.environ.get("FGD_STUB_MACOS") == "1":
        _write_macos_bundle(out, pack, root)
    elif os.environ.get("FGD_STUB_SIBLING") == "1":
        planted = os.environ.get("FGD_STUB_EXE_TEXT", "").encode("utf-8")
        out.write_bytes(b"\x7fELF stub executable without an embedded pack " + planted)
        out.with_suffix(".pck").write_bytes(pack)
    else:
        out.write_bytes(pack)


MACOS_PLIST = b"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
<key>CFBundleExecutable</key>
<string>Game</string>
</dict>
</plist>
"""


def _codesign_option(root: Path) -> str:
    """The codesign/codesign value in the presets Godot was given, or "" if unset."""
    presets = root / "export_presets.cfg"
    for line in presets.read_text(encoding="utf-8").splitlines() if presets.is_file() else []:
        if line.startswith("codesign/codesign="):
            return line.split("=", 1)[1].strip()
    return ""


def _write_macos_bundle(out: Path, pack: bytes, root: Path) -> None:
    import zipfile

    planted = os.environ.get("FGD_STUB_EXE_TEXT", "").encode("utf-8")
    files = {
        "Contents/Info.plist": MACOS_PLIST,
        "Contents/MacOS/Game": b"\xcf\xfa\xed\xfe stub universal executable " + planted,
        "Contents/Resources/Game.pck": pack,
        "Contents/Resources/icon.icns": b"icns",
        "Contents/codesign.txt": _codesign_option(root).encode("utf-8"),
    }
    if out.suffix.lower() == ".app":
        for rel, data in files.items():
            dest = out / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        (out / "Contents/MacOS/Game").chmod(0o755)
        return
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel, data in files.items():
            info = zipfile.ZipInfo("Game.app/" + rel, date_time=(2026, 1, 2, 3, 4, 6))
            info.create_system = 3
            mode = 0o755 if rel.startswith("Contents/MacOS/") else 0o644
            info.external_attr = (0o100000 | mode) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, data)
