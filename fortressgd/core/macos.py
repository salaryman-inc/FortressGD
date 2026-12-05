"""macOS templates, built natively on a Mac (DESIGN.md §18.9).

Apple's SDK cannot be redistributed, so there is no macOS build image. Instead
`templates build --platform macos` runs the same entrypoint on the Mac itself:

- Each arch (x86_64, arm64) gets a build tree under ``<cache_dir>/build-trees/``,
  compiled once against the placeholder like a build image. A project's template
  then recompiles its generated file and relinks in that tree, which takes seconds.
  The tree is named by everything it was built from, Xcode's SDK and clang
  included, so a changed input gets a new tree instead of reusing a stale one.
- After each relink the project's generated code is removed from the tree again:
  unlike a container, the tree outlives the build.
- The two arches are merged with lipo, signed ad hoc, and packaged as Godot's
  ``macos.zip`` (``macos_template.app``). The zip is written with fixed times and
  modes, so two builds of one project in the same trees give the same bytes.

`--from-source` (and dialect = false) compiles both arches in temporary trees
instead.
"""

from __future__ import annotations

import collections
import contextlib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Iterator, NamedTuple, Sequence

from fortressgd.core.errors import NEXT_TEMPLATES, ToolError, UserError
from fortressgd.core.leakscan import format_leaks, redact, scan_paths
from fortressgd.core.patches import patch_dir_for_tag, upstream_commit
from fortressgd.core.paths import docker_dir, patches_root
from fortressgd.core.version import __version__

MACOS = "macos"
MACOS_ARCHS = ("x86_64", "arm64")
UNIVERSAL_ARCH = "universal"
# The binary Godot's macOS exporter takes from the template zip for a release
# export with binary_format/architecture = universal.
TEMPLATE_BINARY = "godot_macos_release.universal"
TEMPLATE_APP = "macos_template.app"
APP_SKELETON = Path("misc") / "dist" / TEMPLATE_APP
# The SCons the CI and release runs use; `pip install "fortressgd[macos]"` installs it.
SCONS_VERSION = "4.10.1"
# The Xcode release builds and the build-templates Action select on GitHub's
# macos-26 runners (/Applications/Xcode_<version>.app), so their toolchain, and so
# their build tree names, match the trees a release publishes (#93). The runner's
# default Xcode moves with each image update.
PINNED_XCODE = "26.6"
BUILD_TREES_DIR = "build-trees"
TREE_READY = Path(".fortressgd") / "ready"
# The entrypoint's SCons output, kept in the tree; a compiler message can quote the
# generated file.
SCONS_LOGS = (".fortressgd-scons.log", ".fortressgd-scons.log.plain")
# Zip entries get this time and fixed modes, so the template zip is reproducible.
ZIP_TIME = (1980, 1, 1, 0, 0, 0)
# build-deps.sh of a tag that supports macOS installs its dependencies here.
_MACOS_DEPS_MARK = '"$platform" = "macos"'


class Toolchain(NamedTuple):
    """What a macOS template is compiled with; part of each build tree's name."""

    sdk: str
    sdk_build: str
    clang: str
    scons: str

    def as_dict(self) -> dict[str, str]:
        return {"sdk": self.sdk, "sdk_build": self.sdk_build, "clang": self.clang, "scons": self.scons}


def macos_build_command(godot: str) -> str:
    return "fortressgd templates build --godot {0} --platform macos".format(godot)


def host_is_macos() -> bool:
    return sys.platform == "darwin"


def macos_supported(tag_dir: Path) -> bool:
    """True when this tag's build-deps.sh installs the macOS dependencies."""
    deps = Path(tag_dir) / "build-deps.sh"
    try:
        return _MACOS_DEPS_MARK in deps.read_text(encoding="utf-8")
    except OSError:
        return False


def macos_tags(root: Path | None = None) -> list[str]:
    base = patches_root() if root is None else Path(root)
    return sorted(p.name for p in base.iterdir() if p.is_dir() and macos_supported(p))


def require_macos_tag(tag: str, tag_dir: Path, root: Path) -> None:
    if not macos_supported(tag_dir):
        raise UserError(
            "macOS templates are not available for Godot {0}: its build-deps.sh does not install "
            "the macOS dependencies (macOS is supported for {1})".format(tag, ", ".join(macos_tags(root)) or "no tag"),
            NEXT_TEMPLATES,
        )


def require_macos_host(godot: str) -> None:
    if not host_is_macos():
        raise UserError(
            "macOS templates are built on a Mac with Xcode or its command line tools; "
            "Apple's SDK cannot be put in a build image (DESIGN.md §18.9)",
            "on a Mac: " + macos_build_command(godot),
        )


def tool_environ(environ: dict[str, str] | None = None) -> dict[str, str]:
    """environ with this Python's script directories last on PATH, so the entrypoint
    finds the `scons` of the environment FortressGD is installed in (``pip install
    "fortressgd[macos]"``) when PATH has none, without overriding what PATH names."""
    env = dict(os.environ if environ is None else environ)
    parts = [p for p in env.get("PATH", "").split(os.pathsep) if p]
    for directory in (sysconfig.get_path("scripts"), str(Path(sys.executable).parent)):
        if directory and directory not in parts:
            parts.append(directory)
    env["PATH"] = os.pathsep.join(parts)
    return env


def _first_line(cmd: list[str], env: dict[str, str]) -> str:
    try:
        run = subprocess.run(cmd, capture_output=True, text=True, env=env)
    except OSError:
        return ""
    lines = (run.stdout or "").strip().splitlines()
    return lines[0].strip() if run.returncode == 0 and lines else ""


def detect_toolchain(environ: dict[str, str] | None = None) -> Toolchain:
    """The SDK, clang and SCons a macOS build would use. Fails naming what is missing."""
    env = tool_environ(environ)
    missing = [
        tool
        for tool in ("xcrun", "lipo", "codesign", "git", "python3", "scons")
        if shutil.which(tool, path=env["PATH"]) is None
    ]
    if missing:
        raise ToolError(
            "macOS templates need {0} on PATH".format(", ".join(missing)),
            'xcode-select --install && pip install "fortressgd[macos]", then: fortressgd doctor',
        )
    sdk = _first_line(["xcrun", "--sdk", "macosx", "--show-sdk-version"], env)
    sdk_build = _first_line(["xcrun", "--sdk", "macosx", "--show-sdk-build-version"], env)
    clang = _first_line(["xcrun", "clang", "--version"], env)
    scons_out = _first_line(["scons", "--version"], env)
    scons_full = ""
    try:
        scons_full = subprocess.run(["scons", "--version"], capture_output=True, text=True, env=env).stdout or ""
    except OSError:
        pass
    match = re.search(r"\bv(\d+\.\d+\.\d+)", scons_full) or re.search(r"\bv(\d+\.\d+\.\d+)", scons_out)
    if not (sdk and clang and match):
        raise ToolError(
            "could not read the macOS SDK, clang or SCons version (xcrun --show-sdk-version, "
            "xcrun clang --version, scons --version)",
            "xcode-select --install, then: fortressgd doctor",
        )
    return Toolchain(sdk=sdk, sdk_build=sdk_build, clang=clang, scons=match.group(1))


def toolchain_status(environ: dict[str, str] | None = None) -> list[str]:
    """doctor lines for a project that builds macOS templates."""
    if not host_is_macos():
        return ["note: macOS templates are built on a Mac; run there: fortressgd templates build --platform macos"]
    try:
        tc = detect_toolchain(environ)
    except ToolError as exc:
        return ["warning: {0}\nRun: {1}".format(exc, exc.next_command)]
    lines = ["ok: macOS toolchain: SDK {0} ({1}), {2}, SCons {3}".format(tc.sdk, tc.sdk_build, tc.clang, tc.scons)]
    if tc.scons != SCONS_VERSION:
        lines.append(
            'note: SCons {0} is not the {1} FortressGD is tested with: pip install "fortressgd[macos]"'.format(
                tc.scons, SCONS_VERSION
            )
        )
    return lines


def tree_inputs_id(tag: str, arch: str, patchset: str, toolchain: Toolchain, root: Path) -> str:
    """12 hex naming everything a macOS build tree is built from (DESIGN.md §18.9):
    the tag and its pinned commit, the arch, the template patchset, the entrypoint,
    the placeholder the tree is compiled against, and the toolchain."""
    digest = hashlib.sha256()
    for part in (
        b"fortressgd-macos-tree-1",
        tag.encode("utf-8"),
        upstream_commit(patch_dir_for_tag(tag, root)).encode("ascii"),
        arch.encode("utf-8"),
        patchset.encode("utf-8"),
        (docker_dir() / "entrypoint.sh").read_bytes(),
        (root / "common" / "fortressgd_gen_placeholder.cpp").read_bytes(),
        json.dumps(toolchain.as_dict(), sort_keys=True).encode("utf-8"),
    ):
        digest.update(len(part).to_bytes(8, "big") + part)
    return digest.hexdigest()[:12]


def build_trees_dir(cache_dir: str | Path | None = None) -> Path:
    from fortressgd.core.templates import templates_cache_dir

    return templates_cache_dir(cache_dir).parent / BUILD_TREES_DIR


def tree_path(cache_dir: str | Path | None, tag: str, arch: str, inputs_id: str) -> Path:
    return build_trees_dir(cache_dir) / "godot{0}-{1}-{2}-{3}".format(tag, MACOS, arch, inputs_id)


def tree_set_id(godot: str, environ: dict[str, str] | None = None, patches_dir: Path | None = None) -> str:
    """12 hex covering both arches' trees, for a CI cache key."""
    from fortressgd.core.patches import patchset_id, template_patchset_inputs
    from fortressgd.core.version import concrete_godot_tag

    tag = concrete_godot_tag(godot)
    root = patches_root() if patches_dir is None else Path(patches_dir)
    pset = patchset_id(template_patchset_inputs(patch_dir_for_tag(tag, root)))
    tc = detect_toolchain(environ)
    ids = [tree_inputs_id(tag, arch, pset, tc, root) for arch in MACOS_ARCHS]
    return hashlib.sha256("-".join(ids).encode("ascii")).hexdigest()[:12]


@contextlib.contextmanager
def _locked(path: Path) -> Iterator[None]:
    """An exclusive lock, so two builds never change one tree at once."""
    import fcntl

    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a+") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("fortressgd: waiting for another build of {0}".format(path.stem), file=sys.stderr, flush=True)
            fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def _run_entrypoint(env: dict[str, str], needles: Sequence[tuple[str, bytes]], what: str) -> None:
    """Run entrypoint.sh natively, streaming its output (redacted) to stderr."""
    entry = docker_dir() / "entrypoint.sh"
    tail: collections.deque[str] = collections.deque(maxlen=40)
    with subprocess.Popen(
        ["sh", str(entry)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
    ) as proc:
        assert proc.stdout is not None
        for line in proc.stdout:
            line = redact(line, needles)
            tail.append(line)
            sys.stderr.write(line)
        sys.stderr.flush()
    if proc.returncode != 0:
        raise ToolError(
            "macOS {0} failed:\n{1}".format(what, "".join(tail).rstrip()),
            NEXT_TEMPLATES,
        )


def _prune_tree(tree: Path, arch: str) -> None:
    """Drop the ANGLE libraries of other platforms that install_angle.py fetched."""
    deps = tree / "bin" / "build_deps"
    keep = "angle-{0}-macos".format(arch)
    for path in deps.glob("angle-*") if deps.is_dir() else []:
        if path.is_dir() and path.name != keep:
            shutil.rmtree(path)


def scrub_tree(tree: Path, placeholder: Path) -> None:
    """Remove a project's generated code from a tree after its relink.

    The generated source, its object, the core library that archives it and the
    linked binaries all carry the project's encoded pack key. A container's copy
    of them is discarded with the container; a build tree is kept, so they are
    deleted here, and the next relink recompiles and relinks them anyway.
    """
    core = tree / "core"
    if core.is_dir():
        shutil.copyfile(placeholder, core / "fortressgd_gen.cpp")
    keep = core / "fortressgd_gen.cpp"
    doomed: list[Path] = [tree / name for name in SCONS_LOGS]
    # Wherever the build put them: next to the sources, or under bin/obj with
    # redirect_build_objects. The tree's .git is Godot's checkout, never built into.
    for path in _tree_files(tree):
        name = path.name
        if (name.startswith("fortressgd_gen.") and path != keep) or (
            name.startswith("libcore.") and name.endswith(".a")
        ):
            doomed.append(path)
    doomed += [p for p in (tree / "bin").glob("godot.macos.*") if p.is_file()]
    for path in doomed:
        path.unlink(missing_ok=True)


def _tree_files(tree: Path) -> Iterator[Path]:
    """Every regular file of a build tree outside its .git."""
    for dirpath, dirnames, filenames in os.walk(tree):
        if dirpath == str(tree):
            dirnames[:] = [d for d in dirnames if d != ".git"]
        for name in filenames:
            path = Path(dirpath) / name
            if path.is_file() and not path.is_symlink():
                yield path


_GEN_ARRAY = re.compile(r"\[(\d+)\]\s*=\s*\{([^{}]*)\}")


def generated_needles(gen_cpp: Path) -> list[tuple[str, bytes]]:
    """The first bytes of each encoded array in a project's generated file. They are
    stored verbatim wherever the compiled code is (a binary, a non-LTO object), so a
    tree file holding one still holds the project's key material."""
    needles: dict[bytes, None] = {}
    for match in _GEN_ARRAY.finditer(gen_cpp.read_text(encoding="utf-8")):
        try:
            values = [int(v, 0) for v in match.group(2).split(",") if v.strip()]
        except ValueError:
            continue
        if len(values) >= 16 and all(0 <= v < 256 for v in values):
            needles[bytes(values[:32])] = None
    return [("generated code", n) for n in needles]


def check_scrubbed(tree: Path, needles: Sequence[tuple[str, bytes]], since: float) -> None:
    """Fail, and delete the tree, when a file the relink wrote still holds the
    project's generated code after scrub_tree. Only files written since `since`
    can hold it; LTO bitcode does not store the arrays verbatim, so the names
    scrub_tree deletes remain the first line of defence."""
    fresh = [p for p in _tree_files(tree) if p.stat().st_mtime >= since]
    leaks = scan_paths(fresh, needles)
    if leaks:
        names = sorted({str(leak.path.relative_to(tree)) for leak in leaks})
        shutil.rmtree(tree, ignore_errors=True)
        raise ToolError(
            "the macOS build tree still held this project's generated code after the relink "
            "({0}); the tree was deleted".format(", ".join(names)),
            NEXT_TEMPLATES,
        )


def _remove_stale_trees(tree: Path) -> None:
    """Delete this tag and arch's trees built from other inputs (an older Xcode or
    FortressGD), unless a build holds one."""
    import fcntl

    prefix = tree.name.rsplit("-", 1)[0] + "-"
    for other in tree.parent.glob(prefix + "*"):
        if other == tree or not other.is_dir():
            continue
        lock = other.with_name(other.name + ".lock")
        with open(lock, "a+") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                continue
            shutil.rmtree(other, ignore_errors=True)
        lock.unlink(missing_ok=True)


# What the entrypoint, SCons, Xcode and the dependency scripts may see of the
# caller's environment. A container gets an explicit list (templates.py); a native
# build must not pass on the rest either: FORTRESSGD_SECRET, and variables Godot's
# own build reads, such as SCRIPT_AES256_ENCRYPTION_KEY, which would bake a key
# into every template built in the tree.
ENV_ALLOWED = frozenset({
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TMPDIR", "TERM", "LANG", "LC_ALL", "LC_CTYPE",
    "DEVELOPER_DIR", "SDKROOT",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    "GIT_TERMINAL_PROMPT",
})


def _entry_env(base: dict[str, str], values: dict[str, str]) -> dict[str, str]:
    env = {k: v for k, v in base.items() if k in ENV_ALLOWED}
    env.update(values)
    return env


def _output(out_dir: Path) -> tuple[Path, Path]:
    """(binary, manifest) the entrypoint wrote to out_dir."""
    bins = [p for p in out_dir.glob("godot-*") if not p.name.endswith(".manifest.json")]
    if len(bins) != 1:
        raise ToolError("the macOS build wrote {0} templates, not one".format(len(bins)), NEXT_TEMPLATES)
    manifest = Path(str(bins[0]) + ".manifest.json")
    if not manifest.is_file():
        raise ToolError("the macOS build wrote no manifest for {0}".format(bins[0].name), NEXT_TEMPLATES)
    return bins[0], manifest


def _deterministic_zip(dest: Path, entries: list[tuple[str, Path]]) -> None:
    """Write a zip with sorted entries, fixed times and fixed Unix modes."""
    with zipfile.ZipFile(dest, "w") as zf:
        for name, src in sorted(entries):
            info = zipfile.ZipInfo(name, date_time=ZIP_TIME)
            info.create_system = 3  # Unix, so the modes below are read
            mode = 0o755 if os.access(src, os.X_OK) else 0o644
            info.external_attr = (0o100000 | mode) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            with open(src, "rb") as handle:
                zf.writestr(info, handle.read(), compresslevel=9)


def package_template(
    binaries: dict[str, Path], skeleton: Path, dest_zip: Path, env: dict[str, str]
) -> Path:
    """lipo the arches into one universal binary, sign it ad hoc, and write Godot's
    macos.zip layout to dest_zip. Returns the universal binary (next to dest_zip)."""
    if not skeleton.is_dir() or not (skeleton / "Contents" / "Info.plist").is_file():
        raise ToolError("{0} is not Godot's macOS app skeleton".format(skeleton), NEXT_TEMPLATES)
    universal = dest_zip.parent / TEMPLATE_BINARY
    cmd = ["lipo", "-create"] + [str(binaries[a]) for a in MACOS_ARCHS] + ["-output", str(universal)]
    for step in (cmd, ["codesign", "--force", "--sign", "-", str(universal)]):
        run = subprocess.run(step, capture_output=True, text=True, env=env)
        if run.returncode != 0:
            raise ToolError(
                "{0} failed: {1}".format(step[0], (run.stderr or run.stdout or "").strip()), NEXT_TEMPLATES
            )
    universal.chmod(0o755)
    entries: list[tuple[str, Path]] = []
    for path in sorted(skeleton.rglob("*")):
        rel = path.relative_to(skeleton).as_posix()
        if path.is_symlink():
            raise ToolError("unexpected symlink {0} in Godot's macOS app skeleton".format(rel), NEXT_TEMPLATES)
        if path.is_file() and path.name != ".DS_Store":
            entries.append(("{0}/{1}".format(TEMPLATE_APP, rel), path))
    entries.append(("{0}/Contents/MacOS/{1}".format(TEMPLATE_APP, TEMPLATE_BINARY), universal))
    _deterministic_zip(dest_zip, entries)
    return universal


def _merged_manifest(per_arch: dict[str, Path]) -> dict:
    data = {arch: json.loads(path.read_text(encoding="utf-8")) for arch, path in per_arch.items()}
    first = data[MACOS_ARCHS[0]]
    for arch in MACOS_ARCHS[1:]:
        other = {k: v for k, v in data[arch].items() if k != "arch"}
        if other != {k: v for k, v in first.items() if k != "arch"}:
            raise ToolError("the macOS arches were built from different inputs", NEXT_TEMPLATES)
    merged = dict(first)
    merged["arch"] = UNIVERSAL_ARCH
    merged["archs"] = list(MACOS_ARCHS)
    return merged


def _entry_common(tag: str, tag_dir: Path, root: Path, dialect: bool, generator: int) -> dict[str, str]:
    from fortressgd.core.templates import godot_git_tag

    return {
        "GODOT_VERSION": godot_git_tag(tag),
        "FGD_GODOT": tag,
        "FGD_PLATFORM": MACOS,
        "PATCHES_DIR": str(tag_dir),
        "FORTRESSGD_COMMON": str(root / "common"),
        "FGD_DIALECT": "1" if dialect else "0",
        "FGD_GENERATOR": str(generator),
    }


def _compile_tree(
    tree: Path,
    inputs: str,
    tag: str,
    arch: str,
    common: dict[str, str],
    patchset: str,
    env: dict[str, str],
    needles: Sequence[tuple[str, bytes]],
    placeholder: Path,
) -> None:
    """Compile this arch's build tree against the placeholder, unless it is ready.
    The caller holds the tree's lock."""
    if (tree / TREE_READY).is_file():
        return
    if tree.exists():
        shutil.rmtree(tree)
    print(
        "fortressgd: compiling the Godot {0} macOS {1} build tree once; "
        "later template builds relink in it".format(tag, arch),
        file=sys.stderr,
        flush=True,
    )
    with tempfile.TemporaryDirectory(prefix="fortressgd-prebuild-") as pre:
        _run_entrypoint(
            _entry_env(env, dict(common, FGD_ARCH=arch, FGD_MODE="prebuild",
                                 FGD_PATCHSET=patchset, GODOT_SRC=str(tree), OUT_DIR=pre)),
            needles,
            "{0} build tree".format(arch),
        )
    _prune_tree(tree, arch)
    scrub_tree(tree, placeholder)
    (tree / TREE_READY).write_text(json.dumps({"inputs": inputs}) + "\n", encoding="utf-8")
    _remove_stale_trees(tree)


def prebuild_trees(
    tag: str,
    *,
    cache_dir: str | Path | None = None,
    environ: dict[str, str] | None = None,
    patches_dir: Path | None = None,
) -> dict[str, Path]:
    """Compile both arches' build trees for a tag, with no project: what a release
    publishes (DESIGN.md §18.9). Returns the ready tree of each arch."""
    from fortressgd.core.patches import patchset_id, template_patchset_inputs
    from fortressgd.generator.codeseed import CODEGEN_VERSION

    root = patches_root() if patches_dir is None else Path(patches_dir)
    tag_dir = patch_dir_for_tag(tag, root)
    require_macos_tag(tag, tag_dir, root)
    patchset = patchset_id(template_patchset_inputs(tag_dir))
    env = tool_environ(environ)
    toolchain = detect_toolchain(environ)
    common = _entry_common(tag, tag_dir, root, True, CODEGEN_VERSION)
    placeholder = root / "common" / "fortressgd_gen_placeholder.cpp"
    trees: dict[str, Path] = {}
    for arch in MACOS_ARCHS:
        inputs = tree_inputs_id(tag, arch, patchset, toolchain, root)
        tree = tree_path(cache_dir, tag, arch, inputs)
        with _locked(tree.with_name(tree.name + ".lock")):
            _compile_tree(tree, inputs, tag, arch, common, patchset, env, (), placeholder)
        trees[arch] = tree
    return trees


def build_macos_template(
    *,
    tag: str,
    root: Path,
    tag_dir: Path,
    patchset: str,
    commit: str,
    secrethash: str,
    dialect_id: str,
    gen_cpp: Path,
    out_dir: Path,
    name: str,
    needles: Sequence[tuple[str, bytes]],
    cache_dir: str | Path | None,
    dialect: bool,
    require_signature: bool,
    key_epoch: int,
    generator: int,
    from_source: bool,
    environ: dict[str, str] | None = None,
) -> tuple[Path, Path]:
    """Build the universal template zip and its manifest into out_dir; returns both.

    The caller has checked the host and the tag, scans the result for secret
    material and copies it into the template cache.
    """
    env = tool_environ(environ)
    toolchain = detect_toolchain(environ)
    common = _entry_common(tag, tag_dir, root, dialect, generator)
    project = {
        "FGD_PATCHSET": patchset,
        "FGD_SECRET_HASH": secrethash,
        "FGD_DIALECT_ID": dialect_id,
        "FGD_KEY_EPOCH": str(int(key_epoch)),
        "FGD_REQUIRE_SIGNATURE": "1" if require_signature else "0",
        "FORTRESSGD_GEN_CPP": str(gen_cpp),
    }
    placeholder = root / "common" / "fortressgd_gen_placeholder.cpp"
    generated = generated_needles(gen_cpp)
    if not generated:
        raise ToolError("{0} holds no encoded arrays; it was not written by the generator".format(gen_cpp), NEXT_TEMPLATES)
    use_trees = dialect and not from_source
    binaries: dict[str, Path] = {}
    manifests: dict[str, Path] = {}
    trees: dict[str, str] = {}
    skeleton_parent = out_dir / "skeleton"
    with tempfile.TemporaryDirectory(prefix="fortressgd-macos-") as raw:
        work = Path(raw)
        for arch in MACOS_ARCHS:
            arch_out = work / ("out-" + arch)
            arch_out.mkdir()
            if use_trees:
                inputs = tree_inputs_id(tag, arch, patchset, toolchain, root)
                tree = tree_path(cache_dir, tag, arch, inputs)
                trees[arch] = inputs
                with _locked(tree.with_name(tree.name + ".lock")):
                    _compile_tree(tree, inputs, tag, arch, common, patchset, env, needles, placeholder)
                    since = time.time() - 2
                    try:
                        _run_entrypoint(
                            _entry_env(env, dict(common, **project, FGD_ARCH=arch, FGD_MODE="relink",
                                                 GODOT_SRC=str(tree), OUT_DIR=str(arch_out))),
                            needles,
                            "{0} relink".format(arch),
                        )
                    finally:
                        scrub_tree(tree, placeholder)
                    check_scrubbed(tree, generated, since)
                    if arch == MACOS_ARCHS[0]:
                        shutil.copytree(tree / APP_SKELETON, skeleton_parent / TEMPLATE_APP)
            else:
                src = work / ("godot-" + arch)
                _run_entrypoint(
                    _entry_env(env, dict(common, **project, FGD_ARCH=arch, FGD_MODE="source",
                                         GODOT_SRC=str(src), OUT_DIR=str(arch_out))),
                    needles,
                    "{0} source build".format(arch),
                )
                if arch == MACOS_ARCHS[0]:
                    shutil.copytree(src / APP_SKELETON, skeleton_parent / TEMPLATE_APP)
                shutil.rmtree(src, ignore_errors=True)
            binaries[arch], manifests[arch] = _output(arch_out)
        leaks = scan_paths(list(binaries.values()) + list(manifests.values()), needles)
        if leaks:
            raise ToolError(
                "refusing to package macOS output that contains secret material:\n" + format_leaks(leaks),
                macos_build_command(tag),
            )
        dest_zip = out_dir / name
        universal = package_template(binaries, skeleton_parent / TEMPLATE_APP, dest_zip, env)
        manifest = _merged_manifest(manifests)
    manifest["godot_commit"] = commit
    manifest["fortressgd_version"] = __version__
    manifest["toolchain"] = toolchain.as_dict()
    if use_trees:
        manifest["build_mode"] = "relink"
        manifest["build_trees"] = trees
    else:
        manifest["build_mode"] = "source"
    shutil.rmtree(skeleton_parent, ignore_errors=True)
    man_path = out_dir / (name + ".manifest.json")
    from fortressgd.core.templates import write_manifest

    write_manifest(man_path, manifest)
    leaks = scan_paths([universal, dest_zip, man_path], needles)
    universal.unlink()
    if leaks:
        raise ToolError(
            "refusing to cache a macOS template that contains secret material:\n" + format_leaks(leaks),
            macos_build_command(tag),
        )
    return dest_zip, man_path


def main(argv: list[str] | None = None) -> int:
    """python -m fortressgd.core.macos tree-key --godot TAG: the CI cache key part."""
    import argparse

    parser = argparse.ArgumentParser(prog="python -m fortressgd.core.macos")
    sub = parser.add_subparsers(dest="command", required=True)
    key = sub.add_parser("tree-key", help="print 12 hex naming this Mac's build trees for a Godot tag")
    key.add_argument("--godot", required=True)
    sub.add_parser("xcode-pin", help="print the Xcode version releases build macOS trees with")
    args = parser.parse_args(argv)
    if args.command == "tree-key":
        print(tree_set_id(args.godot))
    elif args.command == "xcode-pin":
        print(PINNED_XCODE)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
