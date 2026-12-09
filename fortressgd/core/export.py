"""Production export: official encrypt-PCK, or dialect --export-pack (DESIGN.md §8.3)."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any

from fortressgd.core.config import key_epoch, load_path
from fortressgd.core.errors import NEXT_DOCTOR, NEXT_EXPORT, NEXT_INIT, UserError
from fortressgd.core.gdc import NAMELESS_ENV
from fortressgd.core.ini import upsert_ini_key  # noqa: F401  (also re-exported for callers)
from fortressgd.core.kdf import aes_key_hex, pack_iv_seed, secret_hash
from fortressgd.core.gdextension_names import (
    ExtensionNames,
    collect_extension_names,
    extension_warning,
    project_extensions,
)
from fortressgd.core.macos_bundle import MacBundle
from fortressgd.core.scene_rewrite import mangle_with_scenes
from fortressgd.core.mangle import (
    binary_resource_paths,
    collect_resource_reference_names,
    collect_scan_only_names,
    derive_mangle_key,
    iter_gdscript_files,
    iter_scan_only_gdscript_files,
    mangle_scripts,
    prepare_map_dir,
    source_map_json,
    source_map_path,
)
from fortressgd.core.project import (
    CONFIG_NAME,
    PLUGIN_NOT_ENABLED,
    check_dotnet_project,
    plugin_enabled,
    require_godot_root,
)
from fortressgd.core.secret import load_secret_hex, secret_bytes_from_hex
from fortressgd.core.string_table import STRINGS_ENV, format_strings_env, string_key_for_secret
from fortressgd.core.templates import (
    concrete_godot_tag,
    editor_build_command,
    editor_cache_home,
    find_cached_editor,
    find_cached_template,
    missing_template_error,
    patchset_for_tag,
    resolve_cache_dir_from_config,
    template_arch,
    templates_build_command,
)
from fortressgd.generator.dialect import derive_dialect_salt

PRESETS_NAME = "export_presets.cfg"
CREDENTIALS_NAME = Path(".godot") / "export_credentials.cfg"


def find_godot_bin(environ: dict[str, str] | None = None) -> str:
    env = os.environ if environ is None else environ
    for key in ("FORTRESSGD_GODOT", "GODOT", "GODOT_BIN"):
        raw = env.get(key)
        if raw:
            return raw
    path_env = env.get("PATH")
    for name in ("godot", "godot4"):
        found = shutil.which(name, path=path_env)
        if found:
            return found
    raise UserError(
        "godot editor not found on PATH (set GODOT or FORTRESSGD_GODOT)",
        NEXT_EXPORT,
    )


def describe_exit(returncode: int) -> str:
    """Say how a child process ended: "exit code 1" or "killed by SIGSEGV"."""
    if returncode < 0:
        try:
            name = signal.Signals(-returncode).name
        except ValueError:
            name = "signal {0}".format(-returncode)
        return "killed by {0}".format(name)
    return "exit code {0}".format(returncode)


def find_dialect_editor(
    godot_tag: str,
    *,
    environ: dict[str, str] | None = None,
    cache_dir: str | Path | None = None,
    needed_for: str = "dialect = true",
) -> str:
    """The shared export editor, which writes dialect packs and nameless bytecode
    (DESIGN.md §18.5), in this order:

    1. FORTRESSGD_EDITOR, an explicit path;
    2. the cached shared editor from `fortressgd templates build --editor`, on Linux,
       which is the only platform it is built for;
    3. the usual Godot lookup (FORTRESSGD_GODOT, GODOT, PATH), for a patched editor
       built by hand.

    `export_preset` checks afterwards that the pack really is in the dialect, and
    that its bytecode is nameless when nameless_bytecode is on, so an official
    editor found in step 3 fails the export instead of shipping a stock pack or
    stock bytecode. `needed_for` names the setting in the error when none is found.
    """
    env = os.environ if environ is None else environ
    explicit = env.get("FORTRESSGD_EDITOR")
    if explicit:
        return explicit
    if sys.platform.startswith("linux"):
        cached = find_cached_editor(godot=godot_tag, cache_dir=cache_dir)
        if cached is not None:
            return str(cached)
    try:
        return find_godot_bin(env)
    except UserError:
        raise UserError(
            "no FortressGD export editor for Godot {0}; {1} needs one".format(godot_tag, needed_for),
            editor_build_command(godot_tag),
        ) from None


def _require_dialect_pack(artifact: Path, magic: int, binary: str, godot_tag: str) -> None:
    """Fail when the editor wrote a stock pack instead of the project's dialect."""
    from fortressgd.core.pack_dialect import find_dialect_offset

    if artifact.suffix.lower() == ".zip":
        return
    for candidate in (artifact, artifact.with_suffix(".pck")):
        if candidate.is_file() and find_dialect_offset(candidate.read_bytes(), magic) is not None:
            return
    raise UserError(
        "{0} did not write a dialect pack; with dialect = true, export needs the "
        "FortressGD export editor, which reads FORTRESSGD_PACK_PARAMS".format(Path(binary).name),
        editor_build_command(godot_tag),
    )


def _require_nameless_bytecode(
    pack_file: Path,
    *,
    use_dialect: bool,
    secret: bytes,
    godot_tag: str,
    key_epoch: int,
    binary: str,
) -> None:
    """Fail when the editor wrote .gdc with the stock identifier and line tables
    although nameless_bytecode is on: it was not the FortressGD export editor, or
    one built before #73, which ignores FORTRESSGD_NAMELESS. Runs whatever
    verify_on_export says, like the dialect check."""
    from fortressgd.core.pack_dialect import dialect_params_for_secret, read_dialect_listing
    from fortressgd.core.verify import named_gdc_paths, read_stock_listing

    data = pack_file.read_bytes()
    magic, perm, aes_key = dialect_params_for_secret(secret, godot_tag, key_epoch=key_epoch)
    if use_dialect:
        listing = read_dialect_listing(data, magic=magic, perm=perm, aes_key=aes_key, source=str(pack_file))
    else:
        listing = read_stock_listing(
            data, secret=secret, godot_tag=godot_tag, source=str(pack_file), key_epoch=key_epoch
        )
    named = named_gdc_paths(data, listing, aes_key)
    if named:
        raise UserError(
            "{0} wrote {1} with stock identifier and line tables; nameless_bytecode = true "
            "needs the FortressGD export editor, which reads {2}".format(
                Path(binary).name, ", ".join(named), NAMELESS_ENV
            ),
            editor_build_command(godot_tag),
        )


def _require_encrypted_strings(
    pack_file: Path,
    *,
    use_dialect: bool,
    secret: bytes,
    godot_tag: str,
    key_epoch: int,
    binary: str,
    plain_strings: list[str],
) -> None:
    """Fail when a packed .gdc still holds a string literal as text although
    encrypt_strings is on: the editor was not the FortressGD export editor, or one
    built before #19, which ignores FORTRESSGD_STRINGS. Also fails on a constant
    that does not decrypt with the string key the template will hold. Runs
    whatever verify_on_export says, like the nameless check. The error gives
    counts, never a literal."""
    from fortressgd.core.pack_dialect import dialect_params_for_secret, read_dialect_listing
    from fortressgd.core.verify import read_stock_listing, string_literal_problems

    data = pack_file.read_bytes()
    magic, perm, aes_key = dialect_params_for_secret(secret, godot_tag, key_epoch=key_epoch)
    if use_dialect:
        listing = read_dialect_listing(data, magic=magic, perm=perm, aes_key=aes_key, source=str(pack_file))
    else:
        listing = read_stock_listing(
            data, secret=secret, godot_tag=godot_tag, source=str(pack_file), key_epoch=key_epoch
        )
    string_key = string_key_for_secret(secret, godot_tag, key_epoch=key_epoch)
    problems = string_literal_problems(data, listing, aes_key, string_key, plain_strings)
    if problems:
        raise UserError(
            "{0} wrote string literals that are not encrypted ({1}); encrypt_strings = true "
            "needs the FortressGD export editor, which reads {2}".format(
                Path(binary).name, "; ".join(problems), STRINGS_ENV
            ),
            editor_build_command(godot_tag),
        )


def parse_export_presets(text: str) -> list[dict[str, Any]]:
    """Parse Godot export_presets.cfg into a list of presets (index order)."""
    sections: dict[str, dict[str, str]] = {}
    current = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith(";"):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            current = stripped[1:-1].strip()
            sections[current] = {}
            continue
        if "=" not in stripped or not current:
            continue
        key, _, rest = stripped.partition("=")
        sections[current][key.strip()] = _unquote(rest.strip())

    presets: list[dict[str, Any]] = []
    index = 0
    while True:
        name = "preset.{0}".format(index)
        if name not in sections:
            break
        data = dict(sections[name])
        data["_index"] = str(index)
        data["_options"] = dict(sections.get(name + ".options") or {})
        presets.append(data)
        index += 1
    return presets


def find_preset(presets: list[dict[str, Any]], name: str) -> dict[str, Any]:
    for preset in presets:
        if preset.get("name") == name:
            return preset
    raise UserError(
        "export preset not found: {0}".format(name),
        NEXT_EXPORT,
    )


def fgd_platform_for_preset(preset: dict[str, Any]) -> str:
    platform = str(preset.get("platform") or "")
    lower = platform.lower()
    if "windows" in lower:
        return "windows"
    if "linux" in lower or "x11" in lower:
        return "linux"
    if "macos" in lower or "mac os" in lower or lower == "osx":
        return "macos"
    raise UserError(
        "platform {0!r} is not protected (windows, linux and macos only)".format(platform),
        NEXT_EXPORT,
    )


# Godot encrypts a file body only when its path matches the preset's
# encryption_include_filters (EditorExportPlatform::_encrypt_and_store_data). An
# empty filter encrypts no body at all, only the directory, which leaves scripts,
# scenes and resources readable without the key. `fortressgd export` therefore
# encrypts every body unless the preset names its own filter.
DEFAULT_ENCRYPTION_INCLUDE = "*"

# Always encrypted, whatever the preset's filter: project.binary holds the
# project settings, among them the fortressgd_production feature tag and the
# plugin's path under editor_plugins, which name the tool (#20).
ALWAYS_ENCRYPTED = ("project.binary",)


def encryption_include_for_preset(preset: dict[str, Any]) -> str:
    """The preset's own include filter plus ALWAYS_ENCRYPTED, or "*" when it has none."""
    from fortressgd.core.filters import glob_match

    current = str(preset.get("encryption_include_filters") or "")
    parts = [part.strip() for part in current.split(",") if part.strip()]
    if not parts:
        return DEFAULT_ENCRYPTION_INCLUDE
    missing = [path for path in ALWAYS_ENCRYPTED if not any(glob_match(path, part) for part in parts)]
    return ", ".join([current.strip()] + missing) if missing else current


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1].replace('\\"', '"')
    return value


def _quote_ini(value: str) -> str:
    return '"' + value.replace('"', '\\"') + '"'


def load_project_config(project_root: Path) -> dict[str, Any]:
    toml_path = project_root / CONFIG_NAME
    if not toml_path.is_file():
        raise UserError("missing {0}".format(CONFIG_NAME), NEXT_DOCTOR)
    return load_path(toml_path)


def _production_dialect(cfg: dict[str, Any]) -> bool:
    production = cfg.get("production") or {}
    return bool(production.get("dialect", False))


def _production_rewrite_scenes(cfg: dict[str, Any]) -> bool:
    production = cfg.get("production") or {}
    return bool(production.get("rewrite_scenes", False))


def _require_scene_names_renamed(
    pack_file: Path,
    *,
    use_dialect: bool,
    secret: bytes,
    godot_tag: str,
    key_epoch: int,
    renamed: list[str],
) -> None:
    """Fail when a packed scene, resource or project.binary still holds a name the
    mangler renamed (rewrite_scenes, #34): Godot packed a stale converted scene,
    or the rewrite missed a reference. With verify_on_export off; otherwise
    verify_with_config runs the same check."""
    from fortressgd.core.pack_dialect import dialect_params_for_secret, read_dialect_listing
    from fortressgd.core.verify import read_stock_listing, scene_name_problems

    data = pack_file.read_bytes()
    magic, perm, aes_key = dialect_params_for_secret(secret, godot_tag, key_epoch=key_epoch)
    if use_dialect:
        listing = read_dialect_listing(data, magic=magic, perm=perm, aes_key=aes_key, source=str(pack_file))
    else:
        listing = read_stock_listing(
            data, secret=secret, godot_tag=godot_tag, source=str(pack_file), key_epoch=key_epoch
        )
    problems = scene_name_problems(data, listing, aes_key, renamed)
    if problems:
        raise UserError(
            "rewrite_scenes: renamed names are still in packed scenes or resources "
            "(the game would break): {0}".format("; ".join(problems)),
            NEXT_EXPORT,
        )


def _production_mangle(cfg: dict[str, Any]) -> bool:
    production = cfg.get("production") or {}
    return bool(production.get("mangle_scripts", False))


def _production_nameless(cfg: dict[str, Any]) -> bool:
    production = cfg.get("production") or {}
    return bool(production.get("nameless_bytecode", False))


def _production_encrypt_strings(cfg: dict[str, Any]) -> bool:
    production = cfg.get("production") or {}
    return bool(production.get("encrypt_strings", False))


def _production_plain_strings(cfg: dict[str, Any]) -> list[str]:
    production = cfg.get("production") or {}
    return [s for s in production.get("plain_strings") or [] if isinstance(s, str)]


def _production_minify_shaders(cfg: dict[str, Any]) -> bool:
    production = cfg.get("production") or {}
    return bool(production.get("minify_shaders", False))


def minified_shader_files(root: Path) -> dict[Path, tuple[bytes, bytes]]:
    """{path: (original bytes, minified bytes)} for every project shader the
    minifier changes. Reads only; the caller writes and restores. Fails on the
    first shader that is not UTF-8 or has unbalanced comments, before any write."""
    from fortressgd.core.shader_minify import ShaderMinifyError, iter_shader_files, minify_shader

    out: dict[Path, tuple[bytes, bytes]] = {}
    for path in iter_shader_files(root):
        rel = path.resolve().relative_to(root.resolve()).as_posix()
        original = path.read_bytes()
        try:
            text = original.decode("utf-8")
            minified = minify_shader(text).encode("utf-8")
        except UnicodeDecodeError:
            raise UserError("cannot minify shader {0}: not UTF-8".format(rel), NEXT_EXPORT)
        except ShaderMinifyError as exc:
            raise UserError("cannot minify shader {0}: {1}".format(rel, exc), NEXT_EXPORT)
        if minified != original:
            out[path] = (original, minified)
    return out


def _text_lf(raw: bytes, rel: str) -> str:
    """UTF-8 text with \r\n and \r turned into \n, as Path.read_text gives it."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise UserError("cannot read {0}: not UTF-8".format(rel), NEXT_EXPORT)
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _restore_files(backups: dict[Path, bytes]) -> list[str]:
    """Write every backup back, even after one fails; returns the ones that failed."""
    failed: list[str] = []
    for path, data in backups.items():
        try:
            path.write_bytes(data)
        except OSError as exc:
            failed.append("{0} ({1})".format(path, exc.strerror or exc))
    return failed


def _production_sign_packs(cfg: dict[str, Any]) -> bool:
    production = cfg.get("production") or {}
    return bool(production.get("sign_packs", False))


def write_export_source_map(
    project_root: Path,
    export_path: Path,
    secret_hash_value: str,
    mapping: dict[str, str],
) -> Path:
    """Write the source map under ``<project>/.fortressgd/maps/`` (DESIGN.md §9)."""
    prepare_map_dir(project_root)
    dest = source_map_path(project_root, export_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(source_map_json(secret_hash_value, mapping), encoding="utf-8")
    return dest


def _sign_exported_pack(
    pack_file: Path, *, use_dialect: bool, secret: bytes, godot_tag: str, key_epoch: int = 0
) -> None:
    """Write the Ed25519 index signature into the pack header's reserved area."""
    import struct

    from fortressgd.core.pack import PACK_DIR_ENCRYPTED, PACK_FORMAT_V4, PACK_SPARSE_BUNDLE
    from fortressgd.core.pack_dialect import dialect_params_for_secret, read_dialect_listing
    from fortressgd.core.pack_sign import apply_signature, sign_index
    from fortressgd.core.verify import read_stock_listing

    packed = pack_file.read_bytes()
    if use_dialect:
        magic, perm, aes_key = dialect_params_for_secret(secret, godot_tag, key_epoch=key_epoch)
        listing = read_dialect_listing(packed, magic=magic, perm=perm, aes_key=aes_key, source=str(pack_file))
    else:
        listing = read_stock_listing(
            packed, secret=secret, godot_tag=godot_tag, source=str(pack_file), key_epoch=key_epoch
        )
    flags = struct.unpack_from("<I", packed, listing.pck_start + 20)[0]
    if listing.version == PACK_FORMAT_V4 and flags & PACK_DIR_ENCRYPTED and flags & PACK_SPARSE_BUNDLE:
        # Godot 4.7 stores the sparse-bundle salt where the signature goes.
        raise UserError(
            "sign_packs does not support encrypted sparse bundles ({0}); "
            "set sign_packs = false or export a regular pack".format(pack_file.name),
            NEXT_EXPORT,
        )
    signature = sign_index(listing.index_bytes(packed), secret, godot_tag)
    pack_file.write_bytes(apply_signature(packed, signature, listing.pck_start, listing.version))


def _production_verify_on_export(cfg: dict) -> bool:
    """[production].verify_on_export; absent means true (DESIGN.md §6, README)."""
    production = cfg.get("production") or {}
    return bool(production.get("verify_on_export", True))


def verify_target(artifact: Path, *, use_dialect: bool, secret: bytes, godot_tag: str) -> Path:
    """
    The pack file to sign and verify: the artifact when it holds a pack (a .pck, or
    an executable with an embedded pack), else the sibling <stem>.pck that a
    non-embedded Windows / Linux export writes next to the executable.
    """
    from fortressgd.core.pack import find_gdpc_offset
    from fortressgd.core.pack_dialect import dialect_params_for_secret, find_dialect_offset

    if artifact.suffix.lower() == ".zip":
        raise UserError(
            "verify_on_export does not support .zip exports yet; "
            "set verify_on_export = false or export a .pck",
            NEXT_EXPORT,
        )
    if artifact.is_file():
        data = artifact.read_bytes()
        if find_gdpc_offset(data) is not None:
            return artifact
        if use_dialect:
            magic = dialect_params_for_secret(secret, godot_tag)[0]
            if find_dialect_offset(data, magic) is not None:
                return artifact
    sibling = artifact.with_suffix(".pck")
    if sibling != artifact and sibling.is_file():
        return sibling
    raise UserError(
        "export produced no pack to sign or verify in {0} or {1}".format(artifact, sibling),
        NEXT_EXPORT,
    )


def _pack_output_path(export_path: str) -> str:
    """--export-pack wants a .pck/.zip path; keep those, otherwise swap the suffix."""
    if not export_path:
        return export_path
    lower = export_path.lower()
    if lower.endswith(".pck") or lower.endswith(".zip"):
        return export_path
    return str(Path(export_path).with_suffix(".pck"))


# Godot's macOS exporter writes these on any host; .dmg and .pkg need a Mac's
# hdiutil and productbuild, and are not checked or signed here.
MACOS_EXPORT_SUFFIXES = (".zip", ".app")


def _imports_etc2_astc(project_root: Path) -> bool:
    """rendering/textures/vram_compression/import_etc2_astc is on in project.godot."""
    section = ""
    try:
        lines = (project_root / "project.godot").read_text(encoding="utf-8").splitlines()
    except OSError:
        return False
    for raw in lines:
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
        elif section == "rendering" and line.replace(" ", "") == "textures/vram_compression/import_etc2_astc=true":
            return True
    return False


def _check_macos_preset(preset: dict[str, Any], sign_packs: bool, project_root: Path | None = None) -> bool:
    """Refuse a macOS preset FortressGD cannot protect. Returns True when the app's
    code signing must be off for this export (sign_packs)."""
    options = preset.get("_options") or {}
    export_path = str(preset.get("export_path") or "")
    if Path(export_path).suffix.lower() not in MACOS_EXPORT_SUFFIXES:
        raise UserError(
            'macOS preset "{0}" exports to {1}; FortressGD exports macOS apps as .zip or .app '
            "(make a .dmg or .pkg from the checked app afterwards)".format(preset.get("name"), export_path),
            NEXT_EXPORT,
        )
    arch = str(options.get("binary_format/architecture") or "universal")
    if arch != "universal":
        raise UserError(
            'macOS preset "{0}" exports {1} only; FortressGD macOS templates are universal (x86_64 and '
            "arm64): set Binary Format → Architecture to universal".format(preset.get("name"), arch),
            NEXT_EXPORT,
        )
    codesign_on = str(options.get("codesign/codesign", "1")).strip() != "0"
    if project_root is not None and not _imports_etc2_astc(project_root):
        # Godot refuses the export without it; say so before it runs.
        raise UserError(
            "a universal macOS export needs ETC2/ASTC textures: set Project Settings → Rendering → "
            "Textures → VRAM Compression → Import ETC2 ASTC (rendering/textures/vram_compression/"
            "import_etc2_astc=true in project.godot)",
            NEXT_EXPORT,
        )
    notarize_on = str(options.get("notarization/notarization", "0")).strip() != "0"
    if sign_packs and notarize_on:
        raise UserError(
            'macOS preset "{0}" notarizes the app, but with sign_packs FortressGD writes the pack '
            "signature after Godot's export, which would break the notarized code signature; set "
            "Notarization to Disabled, then sign and notarize the exported app".format(preset.get("name")),
            NEXT_EXPORT,
        )
    return sign_packs and codesign_on


def export_preset(
    *,
    preset_name: str,
    cwd: Path | None = None,
    secret_file: str | None = None,
    environ: dict[str, str] | None = None,
    godot_bin: str | None = None,
) -> dict[str, Any]:
    """
    dialect=false: official Godot --export-release with GODOT_SCRIPT_ENCRYPTION_KEY = FGD-KDF-1.
    dialect=true: FortressGD-patched headless editor --export-pack (DESIGN.md §8.3).
    nameless_bytecode=true: the FortressGD editor in both cases, with FORTRESSGD_NAMELESS=1
    (DESIGN.md §8.4); dialect=false keeps --export-release and stock packs.
    encrypt_strings=true: the FortressGD editor too, with the string key in
    FORTRESSGD_STRINGS for that one run (#19).

    Does not persist aes_key or the raw secret. Restores export_presets.cfg.
    Does not reimplement the Godot packer in Python.
    """
    env = os.environ if environ is None else environ
    root = require_godot_root(cwd if cwd is not None else Path.cwd())
    if not plugin_enabled(root):
        # The §6.3 forced excludes run in the plugin's export hook, inside Godot.
        # Without it the pack would carry addons/fortressgd/ and leftover sources.
        raise UserError(PLUGIN_NOT_ENABLED, NEXT_INIT)
    cfg = load_project_config(root)
    # Before the secret, the presets or the templates: a .NET game exported with
    # these templates would not run its C# (#44).
    dotnet_warning = check_dotnet_project(root, cfg)
    godot_ver = concrete_godot_tag(str(cfg["godot"]))
    use_dialect = _production_dialect(cfg)
    hex_secret = load_secret_hex(secret_file=secret_file, environ=env, cwd=root)
    secret = secret_bytes_from_hex(hex_secret)
    secrethash = secret_hash(secret)
    epoch = key_epoch(cfg)
    salt = derive_dialect_salt(secret, godot_ver, key_epoch=epoch)
    derived_hex = aes_key_hex(secret, salt)
    if derived_hex == hex_secret:
        raise UserError("derived AES key must not equal the project secret", NEXT_EXPORT)

    presets_path = root / PRESETS_NAME
    if not presets_path.is_file():
        raise UserError("missing {0}".format(PRESETS_NAME), NEXT_EXPORT)
    # Restored byte for byte after the export: the text read here has its line
    # ends normalized, and writing it back would change a CRLF file.
    presets_bytes = presets_path.read_bytes()
    original = presets_path.read_text(encoding="utf-8")
    presets = parse_export_presets(original)
    preset = find_preset(presets, preset_name)
    if not str(preset.get("export_path") or "").strip():
        # Without an output path Godot picks none, the source map would land outside
        # the project, and there is no artifact to sign or verify. Fail before
        # anything is touched.
        raise UserError(
            'export preset "{0}" has no export path; set Export Path in Project → Export'.format(
                preset_name
            ),
            NEXT_EXPORT,
        )
    platform = fgd_platform_for_preset(preset)
    if platform == "macos":
        from fortressgd.core.macos import macos_supported, macos_tags
        from fortressgd.core.patches import patch_dir_for_tag
        from fortressgd.core.paths import patches_root

        if not macos_supported(patch_dir_for_tag(godot_ver, patches_root())):
            raise UserError(
                "macOS exports are supported for Godot {0} only; this project uses {1}".format(
                    ", ".join(macos_tags()), godot_ver
                ),
                NEXT_DOCTOR,
            )
    macos_codesign_off = platform == "macos" and _check_macos_preset(preset, _production_sign_packs(cfg), root)
    pset = patchset_for_tag(godot_ver)
    cache = resolve_cache_dir_from_config(cfg)
    sign_packs = _production_sign_packs(cfg)
    template = find_cached_template(
        godot=godot_ver,
        platform=platform,
        arch=template_arch(platform),
        patchset=pset,
        secrethash=secrethash,
        cache_dir=cache,
        require_signature=sign_packs,
        key_epoch=epoch,
    )
    if template is None:
        unsigned = sign_packs and find_cached_template(
            godot=godot_ver,
            platform=platform,
            arch=template_arch(platform),
            patchset=pset,
            secrethash=secrethash,
            cache_dir=cache,
            key_epoch=epoch,
        )
        if unsigned:
            raise UserError(
                "sign_packs is true, but the cached template was built without the signature "
                "requirement ({0}); a template that does not require signatures loads unsigned "
                "or tampered packs".format(Path(unsigned).name),
                templates_build_command(godot_ver, platform),
            )
        raise missing_template_error(godot_ver, secrethash, platform, epoch)

    index = preset["_index"]
    options_section = "preset.{0}.options".format(index)
    modified = original
    modified = upsert_ini_key(
        modified, options_section, "custom_template/release", _quote_ini(str(template))
    )
    modified = upsert_ini_key(modified, "preset.{0}".format(index), "encrypt_pck", "true")
    modified = upsert_ini_key(modified, "preset.{0}".format(index), "encrypt_directory", "true")
    modified = upsert_ini_key(
        modified,
        "preset.{0}".format(index),
        "encryption_include_filters",
        _quote_ini(encryption_include_for_preset(preset)),
    )
    # A non-zero seed makes Godot derive each file's IV from the seed and the file,
    # so an unchanged file encrypts to the same bytes in every export. With 0, its
    # default, every file gets a random IV and every update re-sends the whole pack
    # (Steam's SteamPipe, any delta patcher). DESIGN.md §5.2.
    modified = upsert_ini_key(modified, "preset.{0}".format(index), "seed", str(pack_iv_seed(secret, salt)))
    if macos_codesign_off:
        # sign_packs writes the index signature into the pack after Godot's run,
        # which would break the code signature Godot gave the app.
        modified = upsert_ini_key(modified, options_section, "codesign/codesign", "0")
    if derived_hex in modified or hex_secret in modified:
        raise UserError("refusing to write secret or aes_key into export_presets.cfg", NEXT_EXPORT)

    cred_path = root / CREDENTIALS_NAME
    cred_existed = cred_path.is_file()
    cred_backup = cred_path.read_bytes() if cred_existed else None

    # Only the shared FortressGD editor writes dialect packs, nameless bytecode
    # (#73) or encrypted string constants (#19). With dialect = false it reads and
    # writes stock packs, so neither bytecode option needs the dialect.
    nameless_on = _production_nameless(cfg)
    strings_on = _production_encrypt_strings(cfg)
    shared_editor = use_dialect or nameless_on or strings_on
    if godot_bin:
        binary = godot_bin
    elif shared_editor:
        if use_dialect:
            needed_for = "dialect = true"
        elif nameless_on:
            needed_for = "nameless_bytecode = true"
        else:
            needed_for = "encrypt_strings = true"
        binary = find_dialect_editor(godot_ver, environ=env, cache_dir=cache, needed_for=needed_for)
    else:
        binary = find_godot_bin(env)
    export_path = preset.get("export_path") or ""
    if use_dialect and platform != "macos":
        out_path = _pack_output_path(export_path)
        cmd = [binary, "--headless", "--path", str(root), "--export-pack", preset_name]
    else:
        out_path = export_path
        cmd = [binary, "--headless", "--path", str(root), "--export-release", preset_name]
    output_file: Path | None = None
    if out_path:
        output_file = Path(out_path) if Path(out_path).is_absolute() else root / out_path
        cmd.append(str(output_file))

    from fortressgd.core.pack_dialect import PACK_PARAMS_ENV, dialect_params_for_secret, format_pack_params

    child_env = dict(env)
    child_env["GODOT_SCRIPT_ENCRYPTION_KEY"] = derived_hex
    child_env.pop("FORTRESSGD_SECRET", None)
    child_env.pop(PACK_PARAMS_ENV, None)
    # Never inherited from the caller's environment: only a project that opted in
    # gets nameless bytecode.
    child_env.pop(NAMELESS_ENV, None)
    if nameless_on:
        child_env[NAMELESS_ENV] = "1"
    # The string key, likewise only for a project that opted in, and only in the
    # editor's environment for this one run (DESIGN.md §18.5).
    child_env.pop(STRINGS_ENV, None)
    plain_strings = _production_plain_strings(cfg)
    if strings_on:
        child_env[STRINGS_ENV] = format_strings_env(
            string_key_for_secret(secret, godot_ver, key_epoch=epoch), plain_strings
        )
    dialect_magic = 0
    if use_dialect:
        # The shared editor's magic and index field order, for this export only
        # (DESIGN.md §18.5). The key is GODOT_SCRIPT_ENCRYPTION_KEY, as above.
        dialect_magic, dialect_perm, _key = dialect_params_for_secret(secret, godot_ver, key_epoch=epoch)
        child_env[PACK_PARAMS_ENV] = format_pack_params(dialect_magic, dialect_perm)
    if shared_editor:
        # Its own Godot cache, so it never shares editor_doc_cache-<major.minor>.res
        # with another build of the same Godot version (DESIGN.md §18.5). Godot reads
        # XDG_CACHE_HOME on Linux, the only platform the shared editor is built for.
        child_env["XDG_CACHE_HOME"] = str(editor_cache_home(binary, cache))

    mangle_on = _production_mangle(cfg)
    rewrite_scenes = _production_rewrite_scenes(cfg)
    if rewrite_scenes and not mangle_on:
        raise UserError(
            "[production].rewrite_scenes needs mangle_scripts = true: it renames the names "
            "scenes reference, which only the mangler does",
            NEXT_DOCTOR,
        )
    if (
        rewrite_scenes
        and mangle_on
        and platform != "macos"
        and str(out_path or export_path).lower().endswith(".zip")
    ):
        # The scene check reads the packed scenes; refuse before Godot runs.
        raise UserError("rewrite_scenes does not support .zip exports yet; export a .pck", NEXT_EXPORT)
    # Shaders ship as text; with minify_shaders they ship without comments or
    # spacing (#32). Rewritten on disk for Godot's run and restored after it, as
    # the mangled scripts are. Read and checked here, before the mangler writes
    # anything, so a bad shader leaves every file as it was.
    minify_on = _production_minify_shaders(cfg)
    shader_rewrites = minified_shader_files(root) if minify_on else {}
    # Every project file changed for Godot's run: {path: (original bytes, bytes
    # Godot sees)}. Nothing is written before the try below, and its finally
    # puts back the original bytes of each file it wrote.
    rewrites: dict[Path, tuple[bytes, bytes]] = {}
    warnings: list[str] = []
    if dotnet_warning:
        warnings.append(dotnet_warning[len("warning: "):])
    if macos_codesign_off:
        warnings.append(
            "sign_packs: the macOS app is exported without a code signature (codesign/codesign = 0 "
            "for this export), as signing the pack afterwards would break Godot's; sign the app "
            "after the export (codesign or rcodesign) before you notarize or ship it"
        )
    identifier_map: dict[str, str] = {}
    extension_names = ExtensionNames()
    if mangle_on:
        raw_sources = {
            p.resolve().relative_to(root).as_posix(): p.read_bytes() for p in iter_gdscript_files(root)
        }
        # The mangler reads text with \n line ends, as read_text would give it.
        sources = {rel: _text_lf(raw, rel) for rel, raw in raw_sources.items()}
        addon_names = collect_scan_only_names(
            addon.read_text(encoding="utf-8") for addon in iter_scan_only_gdscript_files(root)
        )
        # #85: the names the project's GDExtensions register are kept, as engine
        # names are. The editor that exports lists them, from the project as it is
        # (nothing is rewritten yet), with no secret or key in its environment.
        extensions = project_extensions(root)
        if extensions:
            # Built from the caller's environment, not child_env, so no key added
            # for Godot's export run can reach it; only the shared editor's cache.
            collect_env = dict(env)
            if "XDG_CACHE_HOME" in child_env:
                collect_env["XDG_CACHE_HOME"] = child_env["XDG_CACHE_HOME"]
            extension_names = collect_extension_names(root, binary, collect_env, extensions)
            addon_names |= set(extension_names.names)
            if extension_names.failed:
                warnings.append(extension_warning(extension_names.failed))
        if rewrite_scenes:
            # #34: names scenes reference are renamed too where the reference can be
            # followed, and the scenes, resources and project.godot are rewritten to
            # match (core/scene_rewrite.py). Planned before anything is written.
            mangled_sources, identifier_map, resource_rewrites = mangle_with_scenes(
                root, sources, mangle_key=derive_mangle_key(secret), exclude=addon_names
            )
            for rel, (before, after) in resource_rewrites.items():
                rewrites[root / rel] = (before, after)
        else:
            mangled_sources, identifier_map = mangle_scripts(
                sources,
                mangle_key=derive_mangle_key(secret),
                rename=True,
                exclude=collect_resource_reference_names(root) | addon_names,
            )
            warnings.extend(
                "cannot scan binary resource {0} for mangled names".format(rel)
                for rel in binary_resource_paths(root)
            )
        for rel, text in mangled_sources.items():
            if text != sources[rel]:
                rewrites[root / rel] = (raw_sources[rel], text.encode("utf-8"))
        child_env["FORTRESSGD_CLI_EXPORT"] = "1"
    if minify_on:
        rewrites.update(shader_rewrites)
        child_env["FORTRESSGD_CLI_EXPORT"] = "1"

    if output_file is not None:
        # Godot's headless export fails with "The given export path doesn't exist"
        # when the output folder is missing; it never creates it.
        try:
            output_file.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise UserError(
                "cannot create the output folder {0}: {1}".format(output_file.parent, exc.strerror or exc),
                NEXT_EXPORT,
            )

    backups: dict[Path, bytes] = {}
    try:
        # The presets go first, so they are also restored first: they hold the
        # derived key until then.
        for path, (before, during) in [(presets_path, (presets_bytes, modified.encode("utf-8")))] + list(
            rewrites.items()
        ):
            backups[path] = before
            path.write_bytes(during)
        proc = subprocess.run(cmd, cwd=str(root), env=child_env, capture_output=True, text=True)
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()
            raise UserError(
                "godot export failed ({0}): {1}".format(describe_exit(proc.returncode), detail),
                NEXT_EXPORT,
            )
    finally:
        unrestored = _restore_files(backups)
        if cred_existed and cred_backup is not None:
            cred_path.parent.mkdir(parents=True, exist_ok=True)
            cred_path.write_bytes(cred_backup)
        elif cred_path.is_file() and not cred_existed:
            try:
                cred_path.unlink()
            except OSError:
                pass
        if unrestored:
            raise UserError(
                "could not restore {0} after the export; restore them from version control".format(
                    ", ".join(unrestored)
                ),
                NEXT_EXPORT,
            )

    restored = presets_path.read_text(encoding="utf-8")
    if derived_hex in restored or hex_secret in restored:
        raise UserError("export_presets.cfg contained secret or aes_key after export", NEXT_EXPORT)

    map_file = ""
    artifact = Path(out_path or export_path)
    if artifact and not artifact.is_absolute():
        artifact = root / artifact
    sibling = artifact.with_suffix(".pck")
    if platform == "macos":
        exported = artifact.is_dir() if artifact.suffix.lower() == ".app" else artifact.is_file()
    else:
        exported = artifact.is_file() or sibling.is_file()
    if (out_path or export_path) and not exported:
        # The plugin deletes the artifact when it cannot filter or mangle the
        # export (Godot 4 gives it no way to fail the run), so Godot exits 0.
        detail = (proc.stderr or proc.stdout or "").strip()
        where = str(artifact) if sibling == artifact or platform == "macos" else "{0} or {1}".format(artifact, sibling)
        raise UserError(
            "godot export produced no artifact at {0}: {1}".format(
                where, detail or "no output from Godot"
            ),
            NEXT_EXPORT,
        )
    # A macOS export is an app bundle; its pack and executable are checked, signed
    # and verified like a separate .pck and its executable (DESIGN.md §18.9).
    bundle = None
    if platform == "macos":
        import zipfile

        try:
            bundle = MacBundle(artifact)
        except (UserError, OSError, zipfile.BadZipFile) as exc:
            detail = (proc.stderr or proc.stdout or "").strip()
            raise UserError(
                "godot export did not produce a usable macOS app at {0}: {1}{2}".format(
                    artifact, exc, "\nGodot said:\n" + detail[-2000:] if detail else ""
                ),
                NEXT_EXPORT,
            ) from None
    zip_export = bundle is None and artifact.suffix.lower() == ".zip"

    def pack_target() -> Path:
        if bundle is not None:
            return bundle.pack
        return verify_target(artifact, use_dialect=use_dialect, secret=secret, godot_tag=godot_ver)

    try:
        if use_dialect:
            _require_dialect_pack(bundle.pack if bundle else artifact, dialect_magic, binary, godot_ver)
        if nameless_on:
            if zip_export:
                raise UserError(
                    "nameless_bytecode does not support .zip exports yet; export a .pck", NEXT_EXPORT
                )
            _require_nameless_bytecode(
                pack_target(),
                use_dialect=use_dialect,
                secret=secret,
                godot_tag=godot_ver,
                key_epoch=epoch,
                binary=binary,
            )
        if strings_on:
            if zip_export:
                raise UserError(
                    "encrypt_strings does not support .zip exports yet; export a .pck", NEXT_EXPORT
                )
            _require_encrypted_strings(
                pack_target(),
                use_dialect=use_dialect,
                secret=secret,
                godot_tag=godot_ver,
                key_epoch=epoch,
                binary=binary,
                plain_strings=plain_strings,
            )
        if rewrite_scenes and mangle_on and not _production_verify_on_export(cfg):
            # With verify_on_export, verify_with_config below runs the same check.
            _require_scene_names_renamed(
                pack_target(),
                use_dialect=use_dialect,
                secret=secret,
                godot_tag=godot_ver,
                key_epoch=epoch,
                renamed=sorted(identifier_map),
            )
        mangle_summary = ""
        if mangle_on:
            from fortressgd.core.mangle_report import analyze_project, summary_line

            written = write_export_source_map(root, artifact, secrethash, identifier_map)
            map_file = str(written)
            mangle_summary = summary_line(
                analyze_project(root, rewrite_scenes=rewrite_scenes, extension_names=extension_names.names)
            )

        if sign_packs:
            if zip_export:
                raise UserError(
                    "sign_packs does not support .zip exports yet; export a .pck", NEXT_EXPORT
                )
            _sign_exported_pack(
                pack_target(),
                use_dialect=use_dialect,
                secret=secret,
                godot_tag=godot_ver,
                key_epoch=epoch,
            )
            if bundle is not None:
                bundle.write_back()

        verify_line = ""
        if _production_verify_on_export(cfg):
            from fortressgd.core.verify import format_verify_ok, verify_with_config

            # The executable next to a separate .pck is scanned too: it is the template,
            # and must name neither the tool nor the KeyDot anchors (#20). An embedded
            # pack's executable is the target itself, scanned whole. A macOS bundle is
            # verified as written, its pack and executable taken from it again.
            target = artifact if bundle is not None else pack_target()
            executable = (
                artifact
                if bundle is None and artifact != target and artifact.is_file() and artifact.suffix.lower() != ".pck"
                else None
            )
            verify_line = format_verify_ok(
                verify_with_config(target, cfg, secret, executable=executable, identifier_map=identifier_map)
            )
    finally:
        if bundle is not None:
            bundle.close()

    return {
        "preset": preset_name,
        "platform": platform,
        "godot": godot_ver,
        "secret_hash": secrethash,
        "key_epoch": epoch,
        "template": str(template),
        "export_path": out_path or export_path,
        "dialect": "1" if use_dialect else "0",
        "nameless_bytecode": "1" if nameless_on else "0",
        "encrypt_strings": "1" if strings_on else "0",
        "export_mode": "export-pack" if use_dialect and platform != "macos" else "export-release",
        "mangle_scripts": "1" if mangle_on else "0",
        "rewrite_scenes": "1" if rewrite_scenes and mangle_on else "0",
        "minify_shaders": "1" if minify_on else "0",
        "shaders_minified": len(shader_rewrites),
        "source_map": map_file,
        "mangle_summary": mangle_summary,
        "verify": verify_line,
        "warnings": warnings,
    }
