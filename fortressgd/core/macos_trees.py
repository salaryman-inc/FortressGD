"""Published macOS build trees (DESIGN.md §18.9, #93).

A release compiles both arches' build trees for each macOS tag on a hosted runner
(`prebuild_trees`), packs each as a tar archive and lists the archives in
``trees.lock.json`` (name, tree inputs id, toolchain, SHA-256), which the release
attests. The `build-templates` Action at that release checks the attestation,
downloads the archives whose inputs id is this machine's, and imports them: a
template then relinks in about 35 seconds instead of compiling Godot first.

An archive imports only into the tree of the same name, which names the tag, the
arch and the inputs id (`tree_inputs_id`: the pinned commit, the patchset, the
entrypoint, the placeholder and the toolchain). A Mac with another Xcode computes
another id and compiles its own trees, as before.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sys
import tarfile
from pathlib import Path, PurePosixPath
from typing import Any, Sequence

from fortressgd.core.errors import NEXT_TEMPLATES, ToolError, UserError

LOCK_NAME = "trees.lock.json"
LOCK_SCHEMA = 1
ARCHIVE_SUFFIX = ".tar.gz"
_TREE_NAME = re.compile(r"^godot(?P<tag>[0-9][0-9A-Za-z.\-]*)-macos-(?P<arch>x86_64|arm64)-(?P<inputs>[0-9a-f]{12})$")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _tar_filter(member: tarfile.TarInfo) -> tarfile.TarInfo:
    # Owners are not the release runner's business; keep modes and mtimes (SCons
    # compares the mtimes it recorded before it hashes a file).
    member.uid = member.gid = 0
    member.uname = member.gname = ""
    return member


def archive_tree(tree: Path, out_dir: Path) -> Path:
    """Pack a ready build tree as <tree name>.tar.gz in out_dir."""
    from fortressgd.core.macos import TREE_READY

    if not (tree / TREE_READY).is_file():
        raise ToolError("{0} is not a ready build tree".format(tree), NEXT_TEMPLATES)
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / (tree.name + ARCHIVE_SUFFIX)
    tmp = out.with_name(out.name + ".part")
    with tarfile.open(tmp, "w:gz", compresslevel=6, format=tarfile.PAX_FORMAT) as tf:
        tf.add(tree, arcname=tree.name, recursive=False, filter=_tar_filter)
        for dirpath, dirnames, filenames in os.walk(tree):
            dirnames.sort()
            base = Path(dirpath)
            for name in sorted(dirnames) + sorted(filenames):
                path = base / name
                arcname = (Path(tree.name) / path.relative_to(tree)).as_posix()
                info = _tar_filter(tf.gettarinfo(str(path), arcname))
                if info.islnk():
                    # A second name for a file already packed: import accepts only
                    # files, directories and symlinks, so store a copy.
                    info.type = tarfile.REGTYPE
                    info.linkname = ""
                    info.size = path.stat().st_size
                if info.isfile():
                    with open(path, "rb") as fh:
                        tf.addfile(info, fh)
                elif info.isdir() or info.issym():
                    tf.addfile(info)
                else:
                    raise ToolError("{0}: not a file, directory or symlink".format(path), NEXT_TEMPLATES)
    os.replace(tmp, out)
    return out


def lock_entry(tag: str, arch: str, tree: Path, archive: Path, toolchain: dict[str, str]) -> dict[str, Any]:
    m = _TREE_NAME.match(tree.name)
    if not m:
        raise ToolError("not a build tree name: {0}".format(tree.name), NEXT_TEMPLATES)
    return {
        "godot": tag,
        "arch": arch,
        "name": tree.name,
        "inputs": m.group("inputs"),
        "asset": archive.name,
        "sha256": sha256_file(archive),
        "size": archive.stat().st_size,
        "toolchain": toolchain,
    }


def write_lock(entries: Sequence[dict[str, Any]], commit: str, out: Path) -> Path:
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise UserError("commit must be 40 hex", "python -m fortressgd.release --help")
    names = [e["name"] for e in entries]
    if len(set(names)) != len(names):
        raise UserError("two archives for one build tree", "python -m fortressgd.release --help")
    data = {"schema": LOCK_SCHEMA, "commit": commit,
            "trees": sorted(entries, key=lambda e: (e["godot"], e["arch"]))}
    out.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return out


def read_lock(path: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise UserError("cannot read {0}: {1}".format(path, exc), NEXT_TEMPLATES) from exc
    if not isinstance(data, dict) or data.get("schema") != LOCK_SCHEMA or not isinstance(data.get("trees"), list):
        raise UserError("{0} is not a schema {1} trees lock".format(path, LOCK_SCHEMA), NEXT_TEMPLATES)
    out = []
    for entry in data["trees"]:
        if (
            not isinstance(entry, dict)
            or not _TREE_NAME.match(str(entry.get("name", "")))
            or not re.fullmatch(r"[0-9a-f]{64}", str(entry.get("sha256", "")))
            or entry.get("asset") != str(entry.get("name")) + ARCHIVE_SUFFIX
        ):
            raise UserError("{0} has a malformed entry".format(path), NEXT_TEMPLATES)
        out.append(entry)
    return out


def local_tree_names(tag: str, environ: dict[str, str] | None = None, patches_dir: Path | None = None) -> dict[str, str]:
    """arch → the name this Mac's build tree for the tag has (its toolchain included)."""
    from fortressgd.core.macos import MACOS_ARCHS, detect_toolchain, tree_inputs_id
    from fortressgd.core.patches import patch_dir_for_tag, patchset_id, template_patchset_inputs
    from fortressgd.core.paths import patches_root
    from fortressgd.core.templates import concrete_godot_tag

    tag = concrete_godot_tag(tag)
    root = patches_root() if patches_dir is None else Path(patches_dir)
    pset = patchset_id(template_patchset_inputs(patch_dir_for_tag(tag, root)))
    toolchain = detect_toolchain(environ)
    return {
        arch: "godot{0}-macos-{1}-{2}".format(tag, arch, tree_inputs_id(tag, arch, pset, toolchain, root))
        for arch in MACOS_ARCHS
    }


_MAX_LINK_DEPTH = 40


def _resolve_in_archive(parts: Sequence[str], links: dict[PurePosixPath, str], depth: int = 0) -> list[str]:
    """Resolve a path inside the archive as the file system would once unpacked,
    following the archive's own symlinks. Raises when it leaves the top entry."""
    if depth > _MAX_LINK_DEPTH:
        raise ValueError("too many levels of symlinks")
    out: list[str] = []
    for part in parts:
        if part in ("", "."):
            continue
        if part == "..":
            if len(out) <= 1:
                raise ValueError("leaves the build tree")
            out.pop()
            continue
        out.append(part)
        target = links.get(PurePosixPath(*out))
        if target is not None:
            if target.startswith("/"):
                raise ValueError("absolute symlink")
            out = _resolve_in_archive(out[:-1] + list(PurePosixPath(target).parts), links, depth + 1)
    return out


def _check_members(members: Sequence[tarfile.TarInfo], top: str) -> None:
    """Refuse anything but files, directories and symlinks under `top`, any entry
    below a symlink, and any symlink that, followed through the archive's other
    symlinks as the file system would, leaves `top` (or loops)."""
    links = {PurePosixPath(m.name): m.linkname for m in members if m.issym()}
    for member in members:
        rel = PurePosixPath(member.name)
        if rel.is_absolute() or ".." in rel.parts or not rel.parts or rel.parts[0] != top:
            raise ToolError("unsafe path in build tree archive: {0}".format(member.name), NEXT_TEMPLATES)
        if not (member.isfile() or member.isdir() or member.issym()):
            raise ToolError("unexpected entry type in build tree archive: {0}".format(member.name), NEXT_TEMPLATES)
        if any(parent in links for parent in rel.parents):
            raise ToolError("entry below a symlink in build tree archive: {0}".format(member.name), NEXT_TEMPLATES)
        if member.issym():
            try:
                resolved = _resolve_in_archive(list(rel.parts), links)
            except ValueError as exc:
                raise ToolError("symlink leaving the build tree ({0}): {1}".format(exc, member.name),
                                NEXT_TEMPLATES) from exc
            if not resolved or resolved[0] != top:
                raise ToolError("symlink leaving the build tree: {0}".format(member.name), NEXT_TEMPLATES)


def import_tree(
    archive: Path,
    sha256: str,
    *,
    cache_dir: str | Path | None = None,
    environ: dict[str, str] | None = None,
    patches_dir: Path | None = None,
) -> Path | None:
    """Unpack a published build tree into this Mac's build-trees directory.

    The archive must have the given SHA-256 and hold exactly one tree, named as
    this Mac's tree for its tag and arch (same toolchain), ready, with the
    placeholder in place of generated code. Returns the tree, or None when it was
    already there.
    """
    from fortressgd.core.macos import TREE_READY, _locked, _remove_stale_trees, tree_path
    from fortressgd.core.paths import patches_root

    archive = Path(archive)
    if not hasattr(tarfile, "data_filter"):
        raise UserError(
            "importing a build tree needs a Python with tarfile extraction filters (3.12, or a 2023 or later "
            "patch release of 3.9 to 3.11)", "templates build compiles this Mac's own tree instead")
    m = _TREE_NAME.match(archive.name[: -len(ARCHIVE_SUFFIX)] if archive.name.endswith(ARCHIVE_SUFFIX) else "")
    if not m:
        raise ToolError("not a build tree archive: {0}".format(archive.name), NEXT_TEMPLATES)
    name = m.group(0)
    tag, arch = m.group("tag"), m.group("arch")
    local = local_tree_names(tag, environ, patches_dir).get(arch)
    if local != name:
        raise UserError(
            "{0} was built with another toolchain or FortressGD version than this Mac's ({1}); "
            "templates build compiles this Mac's own tree instead".format(archive.name, local),
            NEXT_TEMPLATES,
        )
    tree = tree_path(cache_dir, tag, arch, m.group("inputs"))
    root = patches_root() if patches_dir is None else Path(patches_dir)
    placeholder = (root / "common" / "fortressgd_gen_placeholder.cpp").read_bytes()
    with _locked(tree.with_name(tree.name + ".lock")):
        if (tree / TREE_READY).is_file():
            return None
        # One staging directory per tree, under the tree's lock: an import that was
        # killed leaves it behind, and the next import of that tree removes it.
        staging = tree.with_name(".import-" + tree.name)
        shutil.rmtree(staging, ignore_errors=True)
        staging.mkdir()
        try:
            # Hash and unpack the same open file, so it cannot change in between.
            with open(archive, "rb") as fh:
                digest = hashlib.sha256()
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    digest.update(chunk)
                if digest.hexdigest() != sha256.lower():
                    raise ToolError("{0} has SHA-256 {1}, not {2}".format(archive.name, digest.hexdigest(), sha256),
                                    NEXT_TEMPLATES)
                fh.seek(0)
                with tarfile.open(fileobj=fh, mode="r:gz") as tf:
                    members = tf.getmembers()
                    _check_members(members, name)
                    tf.extractall(staging, members=members, filter="data")
            unpacked = staging / name
            ready = unpacked / TREE_READY
            try:
                recorded = json.loads(ready.read_text(encoding="utf-8")).get("inputs")
            except (OSError, ValueError):
                recorded = None
            if recorded != m.group("inputs"):
                raise ToolError("{0} is not a ready build tree for {1}".format(archive.name, name), NEXT_TEMPLATES)
            gen = unpacked / "core" / "fortressgd_gen.cpp"
            if not gen.is_file() or gen.read_bytes() != placeholder:
                raise ToolError("{0} does not hold the placeholder in core/fortressgd_gen.cpp".format(archive.name),
                                NEXT_TEMPLATES)
            if tree.exists():
                shutil.rmtree(tree)
            os.replace(unpacked, tree)
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        _remove_stale_trees(tree)
    return tree


def main(argv: list[str] | None = None) -> int:
    """python -m fortressgd.core.macos_trees: what the build-templates Action runs.

    wanted --lock F --godot TAG   print "<asset> <sha256>" for each locked archive
                                  this Mac can use and does not have yet
    import ARCHIVE --sha256 HEX   unpack one archive into the build-trees directory
    """
    import argparse

    from fortressgd.core.macos import TREE_READY, tree_path

    parser = argparse.ArgumentParser(prog="python -m fortressgd.core.macos_trees")
    sub = parser.add_subparsers(dest="command", required=True)
    wanted = sub.add_parser("wanted")
    wanted.add_argument("--lock", required=True)
    wanted.add_argument("--godot", required=True)
    wanted.add_argument("--cache-dir", default=None)
    imp = sub.add_parser("import")
    imp.add_argument("archive")
    imp.add_argument("--sha256", required=True)
    imp.add_argument("--cache-dir", default=None)
    args = parser.parse_args(argv)
    try:
        if args.command == "wanted":
            from fortressgd.core.templates import concrete_godot_tag

            tag = concrete_godot_tag(args.godot)
            local = local_tree_names(tag)
            for entry in read_lock(Path(args.lock)):
                if entry["godot"] != tag or local.get(entry["arch"]) != entry["name"]:
                    continue
                m = _TREE_NAME.match(entry["name"])
                assert m is not None
                if (tree_path(args.cache_dir, tag, entry["arch"], m.group("inputs")) / TREE_READY).is_file():
                    continue
                print(entry["asset"], entry["sha256"])
        else:
            tree = import_tree(Path(args.archive), args.sha256, cache_dir=args.cache_dir)
            print("imported {0}".format(tree.name) if tree else "already present")
    except (UserError, ToolError) as err:
        sys.stderr.write(err.format() + "\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
