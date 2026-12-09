"""Verify: stock GDPC leak-check, dialect parse, byte scan, nameless bytecode,
encrypted string constants, pack signatures, deterministic file IVs."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Iterable, Sequence

from fortressgd.core.artifact_scan import ScanHit, format_hits, scan_bytes
from fortressgd.core.config import key_epoch
from fortressgd.core.errors import NEXT_DOCTOR, NEXT_SECRET, NEXT_VERIFY, VerifyError
from fortressgd.core.filters import (
    SHADER_MARKER,
    Leak,
    find_leaks,
    glob_match,
    is_shader_path,
    shader_has_comments,
    sidecar_pdb_leaks,
    sidecar_source_map_leaks,
)
from fortressgd.core.gdc import CompressedGdscError, has_debug_name_tables
from fortressgd.core.godot_iv import IV_LEN, file_iv
from fortressgd.core.kdf import pack_iv_seed
from fortressgd.core.pack import (
    PACK_DIR_ENCRYPTED,
    PACK_FILE_ENCRYPTED,
    PackError,
    PackListing,
    find_gdpc_offset,
    list_packed_paths,
    read_pack_listing_at,
)
from fortressgd.core.pack_dialect import (
    STOCK_INDEX_PERM,
    STOCK_PACK_MAGIC,
    decrypt_fae_blob,
    dialect_key_for_secret,
    dialect_params_for_secret,
    read_dialect_listing,
    read_dialect_listing_at,
)
from fortressgd.core.pack_sign import (
    SIG_LEN,
    public_key_for_secret,
    read_reserved_signature,
    verify_index,
)
from fortressgd.core.string_table import check_gdsc_strings, string_key_for_secret
from fortressgd.generator.dialect import derive_dialect_salt


# magic, version, major, minor, patch (u32 each), then pack flags.
_HEADER_FLAGS_OFFSET = 20


@dataclass(frozen=True)
class VerifyResult:
    artifact: Path
    paths: list[str]
    leaks: list[Leak]
    dialect: bool = False
    stock_failed: bool = False
    scan_hits: list[ScanHit] = field(default_factory=list)


def verify_artifact(
    path: Path,
    include: Sequence[str] | None = None,
    *,
    exclude: Sequence[str] | None = None,
    dialect: bool = False,
    secret: bytes | None = None,
    godot_tag: str | None = None,
    nameless_bytecode: bool = False,
    sign_packs: bool = False,
    key_epoch: int = 0,
    executable: Path | None = None,
    encrypt_strings: bool = False,
    plain_strings: Sequence[str] = (),
    renamed_names: Iterable[str] | None = None,
) -> VerifyResult:
    """
    List packed paths and report §6.3 leaks.

    dialect=False: stock GDPC listing (Phase 1).
    dialect=True: FortressGD dialect + derived key must succeed; stock GDPC must fail.
    nameless_bytecode: fail if packed .gdc still has debug name tables.
    encrypt_strings: fail if a packed .gdc holds a String, StringName or NodePath
    constant as text (other than plain_strings), or an encrypted one that does not
    decrypt with the build's string key.
    renamed_names (rewrite_scenes): fail if a packed scene, resource or
    project.binary still holds one of these original names.
    sign_packs: require a valid Ed25519 signature over the pack index.
    With the secret, an encrypted file body must carry the IV Godot derives from
    the preset seed `fortressgd export` sets, not a random one (random_iv_path).
    executable: also byte-scan this file (the game executable) like the artifact.

    The artifact, and the executable when given, are scanned for secret material
    (when the secret is known); in a protected build (dialect, or an encrypted
    directory) for FortressGD fingerprints and KeyDot anchor strings too; and in a
    dialect build for a stock GDPC header.
    """
    artifact = Path(path)
    if artifact.is_dir():
        raise PackError("{0} is a directory, expected a .pck or .exe".format(artifact), NEXT_VERIFY)
    try:
        data = artifact.read_bytes()
    except OSError as exc:
        raise PackError("cannot read {0}: {1}".format(artifact, exc)) from exc
    if not data:
        raise PackError("empty file: {0}".format(artifact))

    listing: PackListing
    packed: list[str]
    stock_failed = False
    if dialect:
        if secret is None or not godot_tag:
            raise PackError(
                "dialect verify requires the project secret and godot tag",
                NEXT_VERIFY,
            )
        magic, perm, aes_key = dialect_params_for_secret(secret, godot_tag, key_epoch=key_epoch)
        listing = read_dialect_listing(
            data, magic=magic, perm=perm, aes_key=aes_key, source=str(artifact)
        )
        packed = [item.path for item in listing.files]
        try:
            list_packed_paths(data, source=str(artifact))
        except PackError:
            stock_failed = True
        if not stock_failed:
            raise VerifyError(
                "stock GDPC parser opened {0} (dialect pack must not be readable as GDPC)".format(
                    artifact.name
                ),
                NEXT_DOCTOR,
            )
    else:
        listing = read_stock_listing(
            data, secret=secret, godot_tag=godot_tag, source=str(artifact), key_epoch=key_epoch
        )
        packed = [item.path for item in listing.files]

    leaks = find_leaks(packed, include=include, exclude=exclude) + sidecar_pdb_leaks(artifact)
    leaks += sidecar_source_map_leaks(artifact)
    body_key = (
        dialect_key_for_secret(secret, godot_tag, key_epoch=key_epoch)
        if secret is not None and godot_tag
        else None
    )
    leaks += _shader_source_leaks(data, listing, include, body_key)
    leaks += _plaintext_body_leaks(listing, include)
    scan = dict(
        protected=dialect or listing.dir_encrypted,
        secret=secret,
        godot_tag=godot_tag,
        key_epoch=key_epoch,
        stock_gdpc=dialect,
    )
    scan_hits = scan_bytes(data, file=artifact.name, **scan)
    if executable is not None:
        exe = Path(executable)
        try:
            exe_data = exe.read_bytes()
        except OSError as exc:
            raise PackError("cannot read {0}: {1}".format(exe, exc), NEXT_VERIFY) from exc
        scan_hits += scan_bytes(exe_data, file=exe.name, **scan)
    result = VerifyResult(
        artifact=artifact,
        paths=packed,
        leaks=leaks,
        dialect=dialect,
        stock_failed=stock_failed,
        scan_hits=scan_hits,
    )
    if result.leaks or result.scan_hits:
        return result

    if secret is not None and godot_tag:
        seed = pack_iv_seed(secret, derive_dialect_salt(secret, godot_tag, key_epoch=key_epoch))
        random_iv = random_iv_path(data, listing, body_key, seed)
        if random_iv is not None:
            raise VerifyError(
                "random IVs on encrypted files in {0} (checked {1}): every export then "
                "changes every encrypted byte, and a Steam or other delta update sends "
                "the whole pack again. Export with this version of fortressgd export, "
                "which sets the preset's IV seed".format(artifact.name, random_iv),
                NEXT_DOCTOR,
            )

    if nameless_bytecode:
        named = named_gdc_paths(data, listing, body_key)
        if named:
            lines = ["debug name tables in packed .gdc (nameless_bytecode) in {0}".format(artifact.name)]
            for gdc_path in named:
                lines.append("  {0}".format(gdc_path))
            raise VerifyError("\n".join(lines), NEXT_DOCTOR)

    if encrypt_strings:
        if secret is None or not godot_tag:
            raise PackError(
                "encrypt_strings verify requires the project secret and godot tag",
                NEXT_VERIFY,
            )
        problems = string_literal_problems(
            data,
            listing,
            body_key,
            string_key_for_secret(secret, godot_tag, key_epoch=key_epoch),
            plain_strings,
        )
        if problems:
            lines = ["string literals not encrypted in packed .gdc (encrypt_strings) in {0}".format(artifact.name)]
            lines.extend("  " + line for line in problems)
            raise VerifyError("\n".join(lines), NEXT_DOCTOR)

    if renamed_names is not None:
        problems = scene_name_problems(data, listing, body_key, renamed_names)
        if problems:
            lines = ["renamed names still in packed scenes or resources (rewrite_scenes) in {0}".format(artifact.name)]
            lines.extend("  " + line for line in problems)
            raise VerifyError("\n".join(lines), NEXT_DOCTOR)

    if sign_packs:
        if secret is None or not godot_tag:
            raise PackError(
                "sign_packs verify requires the project secret and godot tag",
                NEXT_VERIFY,
            )
        signature = read_reserved_signature(data, listing.pck_start, listing.version)
        pubkey = public_key_for_secret(secret, godot_tag)
        index = listing.index_bytes(data)
        if signature == b"\x00" * SIG_LEN or not verify_index(index, signature, pubkey):
            raise VerifyError(
                "missing or invalid pack signature in {0}".format(artifact.name),
                NEXT_DOCTOR,
            )
    return result


def random_iv_path(data: bytes, listing: PackListing, aes_key: bytes | None, seed: int) -> str | None:
    """
    The path of an encrypted body whose IV is not the one Godot derives from `seed`
    and its plaintext (core/godot_iv.py), or None when it is, or nothing is encrypted.

    Godot applies the preset seed to every file of an export, so one body shows
    whether the export used it: project.binary when encrypted (export always
    encrypts it), else the smallest encrypted body, so the check stays cheap with
    the pure-Python AES.
    """
    encrypted = [item for item in listing.files if item.flags & PACK_FILE_ENCRYPTED]
    if not encrypted:
        return None
    probe = next(
        (item for item in encrypted if item.path.replace("res://", "", 1) == "project.binary"),
        None,
    ) or min(encrypted, key=lambda item: (item.size, item.path))
    plaintext = _packed_body(data, listing, probe, aes_key, "file IVs")
    stored_iv = listing.blob(data, probe)[24 : 24 + IV_LEN]
    return None if stored_iv == file_iv(seed, plaintext) else probe.path


def _stock_dir_encrypted(data: bytes, offset: int) -> bool:
    """True when the stock GDPC header at offset has PACK_DIR_ENCRYPTED set."""
    flags_at = offset + _HEADER_FLAGS_OFFSET
    if flags_at + 4 > len(data):
        return False
    return bool(struct.unpack_from("<I", data, flags_at)[0] & PACK_DIR_ENCRYPTED)


def read_stock_listing(
    data: bytes,
    *,
    secret: bytes | None,
    godot_tag: str | None,
    source: str,
    key_epoch: int = 0,
) -> PackListing:
    """
    Stock GDPC listing. `fortressgd export` with dialect=false always encrypts the
    directory with the derived key, so an encrypted directory is read with that key
    (stock magic and field order).
    """
    offset = find_gdpc_offset(data)
    if offset is None:
        raise PackError("no stock GDPC pack in {0}".format(source))
    if not _stock_dir_encrypted(data, offset):
        return read_pack_listing_at(data, offset, source=source)
    if secret is None:
        raise PackError(
            "encrypted pack directory; verify needs the project secret "
            "(.fortressgd.secret or FORTRESSGD_SECRET)",
            NEXT_SECRET,
        )
    if not godot_tag:
        raise PackError(
            "encrypted pack directory; verify needs the godot version from .fortressgd.toml",
            NEXT_VERIFY,
        )
    return read_dialect_listing_at(
        data,
        offset,
        magic=STOCK_PACK_MAGIC,
        perm=STOCK_INDEX_PERM,
        aes_key=dialect_key_for_secret(secret, godot_tag, key_epoch=key_epoch),
        source=source,
    )


def _packed_body(data: bytes, listing: PackListing, item, aes_key: bytes | None, purpose: str) -> bytes:
    """A packed file's bytes, decrypted when its PACK_FILE_ENCRYPTED flag is set."""
    blob = listing.blob(data, item)
    if not item.flags & PACK_FILE_ENCRYPTED:
        return blob
    if aes_key is None:
        raise VerifyError(
            "cannot inspect encrypted {0} without the project secret "
            "(.fortressgd.secret or FORTRESSGD_SECRET)".format(purpose),
            NEXT_SECRET,
        )
    try:
        return decrypt_fae_blob(blob, aes_key)
    except PackError as exc:
        raise VerifyError("cannot decrypt {0}: {1}".format(item.path, exc), NEXT_DOCTOR) from exc


# Bodies that must be encrypted whenever the directory is: compiled and text scripts.
_SCRIPT_SUFFIXES = (".gdc", ".gde", ".gd")
UNENCRYPTED_BODY = "unencrypted body; Encryption Include Filters was empty"
UNENCRYPTED_SCRIPT = "unencrypted script body"


def _plaintext_body_leaks(listing: PackListing, include: Sequence[str] | None) -> list[Leak]:
    """
    File bodies left in plaintext inside a pack whose directory is encrypted.

    Godot encrypts a body only when it matches the preset's
    encryption_include_filters; an empty filter encrypts none. A pack with an
    encrypted directory but no encrypted body is that mistake, so every body is
    reported. Otherwise a narrower filter is the project's choice (for example
    large media left plaintext for load speed), but scripts must still be
    encrypted. [filters].include exempts a path.
    """
    if not listing.dir_encrypted:
        return []
    include_list = [p for p in (include or ()) if p]
    bodies = [item for item in listing.files if item.size > 0]
    plain = [
        item
        for item in bodies
        if not item.flags & PACK_FILE_ENCRYPTED
        and not any(glob_match(item.path, pattern) for pattern in include_list)
    ]
    if bodies and not any(item.flags & PACK_FILE_ENCRYPTED for item in bodies):
        return [Leak(path=item.path, pattern=UNENCRYPTED_BODY) for item in plain]
    return [
        Leak(path=item.path, pattern=UNENCRYPTED_SCRIPT)
        for item in plain
        if item.path.lower().endswith(_SCRIPT_SUFFIXES)
    ]


def _shader_source_leaks(
    data: bytes, listing: PackListing, include: Sequence[str] | None, aes_key: bytes | None
) -> list[Leak]:
    """Packed shaders that still carry comments. Godot ships shader text verbatim;
    comments and author notes are the part that leaks intent. [filters].include
    exempts a path."""
    include_list = [p for p in (include or ()) if p]
    leaks: list[Leak] = []
    for item in listing.files:
        if not is_shader_path(item.path):
            continue
        if any(glob_match(item.path, pattern) for pattern in include_list):
            continue
        body = _packed_body(data, listing, item, aes_key, "shader for the shader-source check")
        if shader_has_comments(body.decode("utf-8", errors="replace")):
            leaks.append(Leak(path=item.path, pattern=SHADER_MARKER))
    return leaks


def named_gdc_paths(data: bytes, listing: PackListing, aes_key: bytes | None) -> list[str]:
    """
    Packed .gdc files that still carry stock identifier or line tables.

    Encrypted bodies (PACK_FILE_ENCRYPTED, written by Godot's export with the
    script encryption key) are decrypted first. Only .gdc bodies are decrypted:
    AES here is pure Python, and the bytecode is what this check is about.
    """
    named: list[str] = []
    for item in listing.files:
        is_gdc = item.path.lower().endswith(".gdc")
        blob = listing.blob(data, item)
        if item.flags & PACK_FILE_ENCRYPTED:
            if not is_gdc:
                continue
            if aes_key is None:
                raise VerifyError(
                    "cannot inspect encrypted .gdc for nameless_bytecode without the project "
                    "secret (.fortressgd.secret or FORTRESSGD_SECRET)",
                    NEXT_SECRET,
                )
            try:
                blob = decrypt_fae_blob(blob, aes_key)
            except PackError as exc:
                raise VerifyError(
                    "cannot decrypt {0} for nameless_bytecode: {1}".format(item.path, exc),
                    NEXT_DOCTOR,
                ) from exc
        look = is_gdc or blob.startswith(b"GDSC")
        if not look and b"GDSC" not in blob:
            continue
        try:
            if has_debug_name_tables(blob):
                named.append(item.path)
        except CompressedGdscError as exc:
            raise VerifyError(
                "packed .gdc uses Compressed binary tokens ({0}); nameless_bytecode verify needs "
                "Python 3.14+ or the preset's GDScript Export Mode set to Binary tokens".format(
                    item.path
                ),
                NEXT_DOCTOR,
            ) from exc
        except ValueError as exc:
            raise VerifyError(
                "cannot decode {0} for nameless_bytecode: {1}".format(item.path, exc),
                NEXT_DOCTOR,
            ) from exc
    return named


def string_literal_problems(
    data: bytes,
    listing: PackListing,
    aes_key: bytes | None,
    string_key: bytes,
    plain_strings: Sequence[str] = (),
) -> list[str]:
    """
    One line per packed .gdc whose string constants are not all encrypted under
    ``string_key`` (encrypt_strings, #19): constants stored as text that
    plain_strings does not list, and encrypted constants that do not decrypt and
    check. The lines give counts, never a constant's text: a leaked literal must
    not reach a CI log either.
    """
    problems: list[str] = []
    for item in listing.files:
        if not item.path.lower().endswith(".gdc"):
            continue
        blob = _packed_body(data, listing, item, aes_key, ".gdc for encrypt_strings")
        try:
            counts = check_gdsc_strings(blob, string_key, plain_strings)
        except CompressedGdscError as exc:
            raise VerifyError(
                "packed .gdc uses Compressed binary tokens ({0}); encrypt_strings verify needs "
                "Python 3.14+ or the preset's GDScript Export Mode set to Binary tokens".format(item.path),
                NEXT_DOCTOR,
            ) from exc
        except (ValueError, struct.error) as exc:
            raise VerifyError(
                "cannot decode {0} for encrypt_strings: {1}".format(item.path, exc), NEXT_DOCTOR
            ) from exc
        if counts.leaked:
            problems.append("{0}: {1} string constant(s) as plain text".format(item.path, counts.leaked))
        if counts.bad:
            problems.append(
                "{0}: {1} encrypted string constant(s) that do not decrypt with this build's string key".format(
                    item.path, counts.bad
                )
            )
    return problems


def scene_name_problems(
    data: bytes, listing: PackListing, aes_key: bytes | None, originals: Iterable[str]
) -> list[str]:
    """Packed scenes and resources (and project.binary) that still hold a name the
    mangler renamed (rewrite_scenes, #34): "<path>: name, name"."""
    from fortressgd.core.scene_rewrite import is_packed_resource, leaked_original_names

    names = sorted(set(originals))
    problems = []
    if not names:
        return problems
    for item in listing.files:
        if not is_packed_resource(item.path):
            continue
        body = _packed_body(data, listing, item, aes_key, "resource for rewrite_scenes")
        leaked = leaked_original_names(item.path, body, names)
        if leaked:
            problems.append("{0}: {1}".format(item.path, ", ".join(leaked)))
    return problems


def find_source_map(project_root: Path, artifact: Path) -> Path | None:
    """The source map export wrote for this artifact, or for the executable next to
    a .pck (the preset's export path), when exactly one such map exists."""
    from fortressgd.core.mangle import MAP_SUFFIX, source_map_path

    direct = source_map_path(project_root, artifact)
    if direct.is_file():
        return direct
    folder = direct.parent
    if not folder.is_dir():
        return None
    stem = Path(artifact).stem
    found = [
        p for p in folder.iterdir()
        if p.name.endswith(MAP_SUFFIX) and Path(p.name[: -len(MAP_SUFFIX)]).stem == stem
    ]
    return found[0] if len(found) == 1 else None


def _filter_patterns(cfg: dict, key: str) -> list[str]:
    filters = cfg.get("filters") or {}
    values = filters.get(key) or []
    if not isinstance(values, list):
        return []
    return [p for p in values if isinstance(p, str)]


def config_needs_secret(cfg: dict) -> bool:
    """True when verify cannot run without the project secret for this config."""
    production = cfg.get("production") or {}
    return (
        bool(production.get("dialect", False))
        or bool(production.get("sign_packs", False))
        or bool(production.get("encrypt_strings", False))
        # The scene check decrypts packed scenes and resources.
        or rewrite_scenes_on(cfg)
    )


def rewrite_scenes_on(cfg: dict) -> bool:
    production = cfg.get("production") or {}
    return bool(production.get("rewrite_scenes", False)) and bool(production.get("mangle_scripts", False))


def renamed_names_from_map(map_path: Path) -> list[str]:
    import json

    try:
        data = json.loads(Path(map_path).read_text(encoding="utf-8"))
        identifiers = data["identifiers"]
        if not isinstance(identifiers, dict):
            raise TypeError("identifiers is not an object")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise VerifyError("cannot read source map {0}: {1}".format(map_path, exc), NEXT_VERIFY) from exc
    return sorted(str(name) for name in identifiers)


def verify_with_config(
    artifact: Path,
    cfg: dict,
    secret: bytes | None,
    *,
    executable: Path | None = None,
    identifier_map: dict[str, str] | None = None,
    source_map: Path | None = None,
    project_root: Path | None = None,
) -> VerifyResult:
    """
    Verify an artifact the way `.fortressgd.toml` asks. Shared by `fortressgd verify`
    and `fortressgd export` (verify_on_export) so the two cannot drift apart.

    With rewrite_scenes the original names come from ``identifier_map`` (export),
    else from ``source_map``, else from the map export wrote under
    ``project_root/.fortressgd/maps/`` for this artifact.

    Raises the leak VerifyError from format_verify_leaks when excluded paths are packed
    or the byte scan finds something.
    """
    production = cfg.get("production") or {}
    renamed: list[str] | None = None
    if rewrite_scenes_on(cfg):
        if identifier_map is not None:
            renamed = sorted(identifier_map)
        else:
            map_path = source_map
            if map_path is None:
                map_path = find_source_map(project_root or Path.cwd(), Path(artifact))
            if map_path is None:
                raise VerifyError(
                    "rewrite_scenes is on, but there is no source map for {0} under "
                    ".fortressgd/maps/; export it with fortressgd export, or pass --map".format(Path(artifact).name),
                    NEXT_VERIFY,
                )
            renamed = renamed_names_from_map(map_path)
    dialect = bool(production.get("dialect", False))
    godot_tag = None
    if cfg.get("godot"):
        from fortressgd.core.templates import concrete_godot_tag

        godot_tag = concrete_godot_tag(str(cfg["godot"]))
    if config_needs_secret(cfg) and not godot_tag:
        raise PackError("verify needs the godot version from .fortressgd.toml", NEXT_VERIFY)
    from fortressgd.core.macos_bundle import MacBundle, is_macos_bundle

    if is_macos_bundle(Path(artifact)):
        # A macOS export (DESIGN.md §18.9): the pack in Contents/Resources, and the
        # game executable in Contents/MacOS scanned with it.
        with MacBundle(Path(artifact)) as bundle:
            result = verify_with_config(
                bundle.pack,
                cfg,
                secret,
                executable=executable or bundle.executable,
                # The names found above, from the map of the bundle (not of its pack).
                identifier_map=dict.fromkeys(renamed, "") if renamed is not None else None,
            )
        return replace(result, artifact=Path(artifact))
    result = verify_artifact(
        artifact,
        include=_filter_patterns(cfg, "include"),
        exclude=_filter_patterns(cfg, "exclude"),
        dialect=dialect,
        secret=secret,
        godot_tag=godot_tag,
        nameless_bytecode=bool(production.get("nameless_bytecode", False)),
        sign_packs=bool(production.get("sign_packs", False)),
        key_epoch=key_epoch(cfg),
        executable=executable,
        encrypt_strings=bool(production.get("encrypt_strings", False)),
        plain_strings=[s for s in production.get("plain_strings") or [] if isinstance(s, str)],
        renamed_names=renamed,
    )
    if result.leaks or result.scan_hits:
        raise format_verify_leaks(result)
    return result


def format_verify_ok(result: VerifyResult) -> str:
    return "ok: no production leaks in {0} ({1} packed files)".format(
        result.artifact.name, len(result.paths)
    )


def format_verify_leaks(result: VerifyResult) -> VerifyError:
    lines: list[str] = []
    if result.leaks:
        lines.append("leaked or unencrypted file(s) in {0}".format(result.artifact.name))
        for leak in result.leaks:
            lines.append("  {0} ({1})".format(leak.path, leak.pattern))
    if result.scan_hits:
        lines.append("bytes that must not ship (fingerprint, secret material, stock magic, anchor string):")
        lines.extend(format_hits(result.scan_hits))
    return VerifyError("\n".join(lines), NEXT_DOCTOR)
