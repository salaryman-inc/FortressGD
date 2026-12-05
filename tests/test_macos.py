"""macOS templates built natively on a Mac, and macOS app exports (DESIGN.md §18.9).

The template build runs the real entrypoint on a seeded mini Godot tree with fake
Apple tools on PATH: `scons` writes a per-arch binary and the objects a real build
leaves, `lipo` concatenates, `codesign`, `strip` and `xcrun` stand in for Xcode's.
The real compile, lipo and signing run in the e2e workflow on a macOS runner.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

from fortressgd.core import macos
from fortressgd.core.errors import ToolError, UserError
from fortressgd.core.kdf import secret_hash
from fortressgd.core.leakscan import secret_needles
from fortressgd.core.macos_bundle import MacBundle, is_macos_bundle
from fortressgd.core.patches import patchset_id, template_patchset_inputs, upstream_commit
from fortressgd.core.secret import SECRET_BYTES
from fortressgd.core.templates import (
    build_templates,
    template_arch,
    template_filename,
    templates_cache_dir,
)
from fortressgd.generator.codeseed import CODEGEN_VERSION
from fortressgd.generator.dialect import dialect_material
from fortressgd.generator.generate import render_gen_cpp
from tests.support import PKG, seed_mini_godot_tree

TAG = "4.7.2"


def _patches_without_macos(dest: Path, tag: str) -> Path:
    """A copy of the shipped patches whose `tag` has no macOS dependencies."""
    root = dest / "patches"
    shutil.copytree(PKG / "patches", root)
    deps = root / tag / "build-deps.sh"
    deps.write_text(deps.read_text(encoding="utf-8").replace('"$platform" = "macos"', '"$platform" = "none"'),
                    encoding="utf-8")
    return root


def base_pythonpath() -> str:
    from tests.support import base_env

    return base_env()["PYTHONPATH"]
SECRET_A = bytes(range(SECRET_BYTES))
SECRET_B = bytes(range(1, SECRET_BYTES + 1))

# Compiles core/fortressgd_gen.cpp when it changed or its object is gone, as SCons
# would; writes the object and the core archive under bin/obj, and the binary. The
# build passes it only an allowlisted environment, so it takes its switches from
# files next to it: `fail` fails a relink, `leak` leaves the generated arrays in an
# extra file. It also records the environment it got.
FAKE_SCONS = """#!{python}
import hashlib, json, os, pathlib, sys
here = pathlib.Path({here!r})
args = dict(a.split("=", 1) for a in sys.argv[1:] if "=" in a and not a.startswith("-"))
with open(here / "scons.log", "a", encoding="utf-8") as fh:
    fh.write(" ".join(sys.argv[1:]) + "\\n")
(here / "scons-env.json").write_text(json.dumps(dict(os.environ)))
gen = pathlib.Path("core/fortressgd_gen.cpp").read_bytes()
placeholder = b"placeholder" in gen.lower()
if (here / "fail").exists() and not placeholder:
    print("error: fake compile failure")
    sys.exit(1)
if (here / "leak").exists() and not placeholder:
    sys.path.insert(0, {root!r})
    from fortressgd.core.macos import generated_needles
    pathlib.Path("bin/obj/servers").mkdir(parents=True, exist_ok=True)
    pathlib.Path("bin/obj/servers/unexpected.blob").write_bytes(
        b"".join(n for _l, n in generated_needles(pathlib.Path("core/fortressgd_gen.cpp"))))
arch = args["arch"]
obj = pathlib.Path("bin/obj/core/fortressgd_gen.macos.template_release.{{0}}.o".format(arch))
lib = pathlib.Path("bin/obj/core/libcore.macos.template_release.{{0}}.a".format(arch))
stamp = pathlib.Path(".fake-scons-gen.md5")
digest = hashlib.md5(gen).hexdigest()
if not obj.exists() or not stamp.exists() or stamp.read_text() != digest:
    print("Compiling core/fortressgd_gen.cpp ...")
stamp.write_text(digest)
obj.parent.mkdir(parents=True, exist_ok=True)
obj.write_bytes(gen)
lib.write_bytes(b"!<arch>\\n" + gen)
d = (0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
     0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203)
import struct
out = pathlib.Path("bin/godot.macos.template_release.{{0}}".format(arch))
out.write_bytes("fake {{0}} template ".format(arch).encode() + hashlib.sha256(gen).digest() + struct.pack("<16q", *d))
"""

FAKE_LIPO = """#!{python}
import sys
args = sys.argv[1:]
assert args[0] == "-create", args
out = args[args.index("-output") + 1]
inputs = args[1:args.index("-output")]
with open(out, "wb") as fh:
    for path in inputs:
        fh.write(open(path, "rb").read())
"""

FAKE_CODESIGN = """#!{python}
import sys
with open(sys.argv[-1], "ab") as fh:
    fh.write(b" adhoc-signed")
"""

FAKE_XCRUN = """#!{python}
import os, sys
args = sys.argv[1:]
if "--show-sdk-version" in args:
    print(os.environ.get("FAKE_SDK", "26.1"))
elif "--show-sdk-build-version" in args:
    print("25B74")
elif args[:2] == ["clang", "--version"]:
    print("Apple clang version 17.0.0 (clang-1700.3.19.1)")
    print("Target: arm64-apple-darwin25.1.0")
else:
    sys.exit(1)
"""

FAKE_SCONS_VERSION = """#!/bin/sh
if [ "$1" = "--version" ]; then
    printf 'SCons by Steven Knight et al.:\\n\\tSCons: v4.10.1.0123456789, 2025-11-01, by bdbaddog on M1Dog2021\\n'
    exit 0
fi
exec "{real}" "$@"
"""

FAKE_GIT = """#!{python}
import os, shutil, sys
args = sys.argv[1:]
if args[:1] == ["clone"]:
    shutil.copytree({seed!r}, args[-1], symlinks=True)
    sys.exit(0)
if args[-2:] == ["rev-parse", "HEAD"]:
    print({head!r})
    sys.exit(0)
os.execv({git!r}, [{git!r}] + args)
"""

INFO_PLIST = b"""<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>CFBundleExecutable</key><string>godot_macos_release.universal</string></dict></plist>
"""


def _tool(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)


class MacTemplateBuildTests(unittest.TestCase):
    seed: Path
    _holder: tempfile.TemporaryDirectory

    @classmethod
    def setUpClass(cls) -> None:
        cls._holder = tempfile.TemporaryDirectory()
        seed = seed_mini_godot_tree(TAG, Path(cls._holder.name) / "seed")
        app = seed / "misc" / "dist" / "macos_template.app" / "Contents"
        (app / "MacOS").mkdir(parents=True)
        (app / "Resources").mkdir()
        (app / "Info.plist").write_bytes(INFO_PLIST)
        (app / "PkgInfo").write_bytes(b"APPL????")
        (app / "Resources" / "icon.icns").write_bytes(b"icns")
        (app / "MacOS" / ".DS_Store").write_bytes(b"finder")
        env = dict(os.environ, GIT_AUTHOR_NAME="fgd", GIT_AUTHOR_EMAIL="fgd@local",
                   GIT_COMMITTER_NAME="fgd", GIT_COMMITTER_EMAIL="fgd@local")
        subprocess.run(["git", "add", "-A"], cwd=seed, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-qm", "app"], cwd=seed, check=True, capture_output=True, env=env)
        cls.seed = seed

    @classmethod
    def tearDownClass(cls) -> None:
        cls._holder.cleanup()

    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.tmp = Path(holder.name)
        # The patches root: 4.7.2 with a build-deps.sh that supports macOS and
        # needs no network, and the common files.
        self.root = self.tmp / "patches"
        shutil.copytree(PKG / "patches" / TAG, self.root / TAG)
        shutil.copytree(PKG / "patches" / "common", self.root / "common")
        (self.root / TAG / "build-deps.sh").write_text(
            '#!/bin/sh\nplatform="$1"\nif [ "$platform" = "macos" ]; then echo "angle=yes vulkan=yes"; fi\n',
            encoding="utf-8",
        )
        self.tag_dir = self.root / TAG
        self.pset = patchset_id(template_patchset_inputs(self.tag_dir))
        bindir = self.tmp / "bin"
        bindir.mkdir()
        _tool(bindir / "scons", FAKE_SCONS.format(python=sys.executable, here=str(bindir), root=str(PKG.parent)))
        _tool(bindir / "lipo", FAKE_LIPO.format(python=sys.executable))
        _tool(bindir / "codesign", FAKE_CODESIGN.format(python=sys.executable))
        _tool(bindir / "xcrun", FAKE_XCRUN.format(python=sys.executable))
        _tool(bindir / "strip", "#!/bin/sh\nexit 0\n")
        _tool(bindir / "git", FAKE_GIT.format(python=sys.executable, seed=str(self.seed),
                                               head=upstream_commit(self.tag_dir), git=shutil.which("git")))
        # `scons --version` must look like SCons; real runs go to the fake.
        real = bindir / "scons-real"
        (bindir / "scons").rename(real)
        _tool(bindir / "scons", FAKE_SCONS_VERSION.format(real=real))
        self.bindir = bindir
        self.scons_log = bindir / "scons.log"
        self.cache = self.tmp / "cache"
        self.environ = dict(os.environ)
        for key in ("FGD_SECRET_HASH", "FGD_PATCHSET", "FGD_LTO", "FORTRESSGD_GEN_CPP", "FGD_DIALECT_ID"):
            self.environ.pop(key, None)
        self.environ.update({
            "PATH": str(bindir) + os.pathsep + os.environ.get("PATH", ""),
            "GIT_TERMINAL_PROMPT": "0",
            # Never reach the native build.
            "FORTRESSGD_SECRET": SECRET_A.hex(),
            "SCRIPT_AES256_ENCRYPTION_KEY": "ab" * 32,
        })
        paths = mock.patch.multiple(
            "fortressgd.core.macos",
            patches_root=lambda: self.root,
        )
        paths.start()
        self.addCleanup(paths.stop)

    def _build(self, secret: bytes, *, from_source: bool = False, require_signature: bool = False,
               environ: dict[str, str] | None = None) -> tuple[Path, dict]:
        out = Path(tempfile.mkdtemp(dir=self.tmp, prefix="out-"))
        gen = out / "fortressgd_gen.cpp"
        gen.write_text(render_gen_cpp(secret, TAG), encoding="utf-8")
        did = dialect_material(secret, TAG)[3]
        sh = secret_hash(secret)
        name = template_filename(TAG, "macos", "universal", self.pset, sh, require_signature=require_signature)
        with redirect_stderr(io.StringIO()):
            zip_path, man = macos.build_macos_template(
                tag=TAG, root=self.root, tag_dir=self.tag_dir, patchset=self.pset,
                commit=upstream_commit(self.tag_dir), secrethash=sh, dialect_id=did, gen_cpp=gen,
                out_dir=out, name=name, needles=secret_needles(secret, TAG), cache_dir=self.cache,
                dialect=True, require_signature=require_signature, key_epoch=0, generator=CODEGEN_VERSION,
                from_source=from_source, environ=environ or self.environ,
            )
        self.assertEqual(zip_path.name, name)
        return zip_path, json.loads(man.read_text(encoding="utf-8"))

    def _trees(self) -> list[Path]:
        base = macos.build_trees_dir(self.cache)
        return sorted(p for p in base.iterdir() if p.is_dir()) if base.is_dir() else []

    def _scons_runs(self) -> int:
        return len(self.scons_log.read_text().splitlines()) if self.scons_log.exists() else 0

    def test_relinks_in_cached_trees_and_packages_a_universal_zip(self) -> None:
        first, manifest = self._build(SECRET_A)
        trees = self._trees()
        self.assertEqual([t.name.rsplit("-", 1)[0] for t in trees],
                         ["godot4.7.2-macos-arm64", "godot4.7.2-macos-x86_64"])
        self.assertEqual(self._scons_runs(), 4, "a prebuild and a relink per arch")
        with zipfile.ZipFile(first) as zf:
            names = zf.namelist()
            binary = zf.read("macos_template.app/Contents/MacOS/godot_macos_release.universal")
            info = zf.getinfo("macos_template.app/Contents/MacOS/godot_macos_release.universal")
        self.assertEqual(names, sorted(names))
        self.assertIn("macos_template.app/Contents/Info.plist", names)
        self.assertIn("macos_template.app/Contents/Resources/icon.icns", names)
        self.assertFalse([n for n in names if n.endswith(".DS_Store")])
        self.assertEqual(info.date_time, macos.ZIP_TIME)
        self.assertEqual((info.external_attr >> 16) & 0o777, 0o755)
        self.assertTrue(binary.startswith(b"fake x86_64 template "))
        self.assertIn(b"fake arm64 template ", binary)
        self.assertTrue(binary.endswith(b" adhoc-signed"))
        self.assertEqual(manifest["arch"], "universal")
        self.assertEqual(manifest["archs"], ["x86_64", "arm64"])
        self.assertEqual(manifest["platform"], "macos")
        self.assertEqual(manifest["build_mode"], "relink")
        self.assertEqual(sorted(manifest["build_trees"]), ["arm64", "x86_64"])
        self.assertEqual(manifest["toolchain"]["sdk"], "26.1")
        self.assertEqual(manifest["toolchain"]["scons"], "4.10.1")
        self.assertEqual(manifest["godot_commit"], upstream_commit(self.tag_dir))
        self.assertEqual(manifest["secret_hash"], secret_hash(SECRET_A))
        self.assertFalse((first.parent / macos.TEMPLATE_BINARY).exists(), "the loose universal binary is removed")

        # The project's generated code does not stay in the trees.
        placeholder = (self.root / "common" / "fortressgd_gen_placeholder.cpp").read_bytes()
        for tree in trees:
            self.assertEqual((tree / "core" / "fortressgd_gen.cpp").read_bytes(), placeholder)
            self.assertEqual(list((tree / "bin").glob("godot.macos.*")), [])
            self.assertEqual([p for p in (tree / "bin" / "obj").rglob("*") if p.is_file()], [])
            self.assertTrue((tree / macos.TREE_READY).is_file())

        # Another project relinks without a prebuild; the first again gives the same bytes.
        self._build(SECRET_B)
        again, _ = self._build(SECRET_A)
        self.assertEqual(self._scons_runs(), 8)
        self.assertEqual(again.read_bytes(), first.read_bytes())

    def test_a_new_toolchain_gets_new_trees_and_drops_the_old(self) -> None:
        self._build(SECRET_A)
        before = self._trees()
        self._build(SECRET_A, environ=dict(self.environ, FAKE_SDK="26.2"))
        after = self._trees()
        # The new toolchain's trees replace the old ones.
        self.assertEqual(len(after), 2)
        self.assertFalse(set(before) & set(after))

    def test_a_failed_relink_still_removes_the_project_from_the_tree(self) -> None:
        self._build(SECRET_A)
        (self.bindir / "fail").touch()
        with self.assertRaises(ToolError) as ctx:
            self._build(SECRET_B)
        self.assertIn("relink failed", str(ctx.exception))
        placeholder = (self.root / "common" / "fortressgd_gen_placeholder.cpp").read_bytes()
        for tree in self._trees():
            self.assertEqual((tree / "core" / "fortressgd_gen.cpp").read_bytes(), placeholder)

    def test_the_build_sees_only_allowlisted_variables(self) -> None:
        self._build(SECRET_A)
        seen = json.loads((self.bindir / "scons-env.json").read_text())
        for name in ("FORTRESSGD_SECRET", "SCRIPT_AES256_ENCRYPTION_KEY"):
            self.assertNotIn(name, seen)
        self.assertNotIn(SECRET_A.hex(), json.dumps(seen))
        self.assertEqual(seen["FGD_PLATFORM"], "macos")

    def test_generated_code_left_in_the_tree_fails_the_build_and_drops_the_tree(self) -> None:
        self._build(SECRET_A)
        (self.bindir / "leak").touch()
        with self.assertRaises(ToolError) as ctx:
            self._build(SECRET_B)
        self.assertIn("bin/obj/servers/unexpected.blob", str(ctx.exception))
        self.assertEqual(len(self._trees()), 1, "the leaking tree is deleted")

    def test_scrub_removes_logs_and_objects_next_to_the_sources(self) -> None:
        tree = self.tmp / "tree"
        for rel in ("core/fortressgd_gen.cpp", "core/fortressgd_gen.macos.template_release.arm64.o",
                    "core/libcore.macos.template_release.arm64.a", "modules/x/fortressgd_gen.o",
                    ".fortressgd-scons.log", ".fortressgd-scons.log.plain", "bin/godot.macos.template_release.arm64",
                    "core/io/file_access_pack.cpp", ".git/fortressgd_gen.keep"):
            (tree / rel).parent.mkdir(parents=True, exist_ok=True)
            (tree / rel).write_text("x")
        placeholder = self.root / "common" / "fortressgd_gen_placeholder.cpp"
        macos.scrub_tree(tree, placeholder)
        left = sorted(p.relative_to(tree).as_posix() for p in tree.rglob("*") if p.is_file())
        self.assertEqual(left, [".git/fortressgd_gen.keep", "core/fortressgd_gen.cpp", "core/io/file_access_pack.cpp"])
        self.assertEqual((tree / "core/fortressgd_gen.cpp").read_bytes(), placeholder.read_bytes())

    def test_from_source_builds_in_temporary_trees(self) -> None:
        _zip, manifest = self._build(SECRET_A, from_source=True, require_signature=True)
        self.assertEqual(manifest["build_mode"], "source")
        self.assertNotIn("build_trees", manifest)
        self.assertIs(manifest["require_signature"], True)
        self.assertEqual(self._trees(), [])

    def test_doctor_reports_the_toolchain(self) -> None:
        with mock.patch("fortressgd.core.macos.host_is_macos", return_value=True):
            lines = macos.toolchain_status(self.environ)
        self.assertEqual(len(lines), 1, lines)
        self.assertIn("ok: macOS toolchain: SDK 26.1 (25B74)", lines[0])
        self.assertIn("SCons 4.10.1", lines[0])

    def test_missing_tools_are_named(self) -> None:
        with self.assertRaises(ToolError) as ctx:
            macos.detect_toolchain(dict(self.environ, PATH=str(self.tmp / "nowhere")))
        self.assertIn("xcrun", str(ctx.exception))
        self.assertIn("fortressgd[macos]", ctx.exception.next_command)


class MacTemplatePlumbingTests(unittest.TestCase):
    def test_template_names(self) -> None:
        name = template_filename(TAG, "macos", template_arch("macos"), "p" * 12, "s" * 16, require_signature=True)
        self.assertTrue(name.startswith("godot-4.7.2-template_release-macos-universal-fgd"))
        self.assertTrue(name.endswith("-sig.zip"))
        self.assertEqual(template_arch("linux"), "x86_64")
        self.assertFalse(template_filename(TAG, "linux", "x86_64", "p" * 12, "s" * 16).endswith(".zip"))

    def test_only_tags_whose_deps_support_macos(self) -> None:
        self.assertTrue(macos.macos_supported(PKG / "patches" / "4.7.2"))
        self.assertTrue(macos.macos_supported(PKG / "patches" / "4.6.2"))
        self.assertEqual(macos.macos_tags(PKG / "patches"), ["4.6.2", "4.7.2"])
        with tempfile.TemporaryDirectory() as tmp:
            root = _patches_without_macos(Path(tmp), "4.6.2")
            self.assertFalse(macos.macos_supported(root / "4.6.2"))
            self.assertEqual(macos.macos_tags(root), ["4.7.2"])

    @unittest.skipIf(shutil.which("sh") is None, "needs a POSIX shell")
    def test_macos_deps_flags_name_no_host_path(self) -> None:
        # A build tree is kept and may be published or moved: the SCons arguments
        # its build-deps.sh prints are recorded with it and must stay true
        # wherever it lands. Downloads and unpacking are stubbed out.
        for tag in macos.macos_tags(PKG / "patches"):
            with self.subTest(tag=tag), tempfile.TemporaryDirectory() as tmp:
                tree = Path(tmp) / "godot"
                tree.mkdir()
                bindir = Path(tmp) / "bin"
                bindir.mkdir()
                for tool in ("python3", "curl", "unzip", "tar"):
                    _tool(bindir / tool, "#!/bin/sh\ncat >/dev/null\n")
                proc = subprocess.run(
                    ["sh", str(PKG / "patches" / tag / "build-deps.sh"), "macos"],
                    cwd=str(tree), capture_output=True, text=True, stdin=subprocess.DEVNULL,
                    env={"PATH": str(bindir) + os.pathsep + "/usr/bin:/bin", "HOME": tmp},
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                flags = proc.stdout.split()
                self.assertIn("vulkan=yes", flags)
                self.assertTrue(any(f.startswith("vulkan_sdk_path=") for f in flags), flags)
                for flag in flags:
                    value = flag.split("=", 1)[-1]
                    for part in value.split(","):
                        part = part[2:] if part.startswith(("-I", "-L")) else part
                        self.assertFalse(part.startswith("/"), flag)
                self.assertNotIn(tmp, proc.stdout)

    def _build(self, platforms: list[str], **kw) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = {"FORTRESSGD_SECRET": SECRET_A.hex(), "PATH": os.environ.get("PATH", "")}
            build_templates(godot=kw.pop("godot", TAG), platforms=platforms, environ=env,
                            cwd=Path(tmp), cache_dir=Path(tmp) / "cache", **kw)

    def test_build_refuses_macos_before_any_docker_build(self) -> None:
        with mock.patch("fortressgd.core.macos.host_is_macos", return_value=False), \
                mock.patch("fortressgd.core.templates._docker_available") as docker:
            with self.assertRaises(UserError) as ctx:
                self._build(["linux", "macos"])
            self.assertIn("built on a Mac", str(ctx.exception))
            docker.assert_not_called()
            with tempfile.TemporaryDirectory() as tmp, self.assertRaises(UserError) as ctx:
                self._build(["macos"], godot="4.6.2", patches_dir=_patches_without_macos(Path(tmp), "4.6.2"))
            self.assertIn("not available for Godot 4.6.2", str(ctx.exception))
            self.assertIn("4.7.2", str(ctx.exception))
            with self.assertRaises(UserError) as ctx:
                self._build(["macos"], image="ghcr.io/x/y@sha256:" + "0" * 64)
            self.assertIn("--image", str(ctx.exception))
            docker.assert_not_called()

    def test_merged_manifest_needs_matching_arches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = {}
            for arch, did in (("x86_64", "a"), ("arm64", "b")):
                paths[arch] = Path(tmp) / arch
                paths[arch].write_text(json.dumps({"arch": arch, "dialect_id": did}), encoding="utf-8")
            with self.assertRaises(ToolError):
                macos._merged_manifest(paths)
            paths["arm64"].write_text(json.dumps({"arch": "arm64", "dialect_id": "a"}), encoding="utf-8")
            self.assertEqual(macos._merged_manifest(paths)["arch"], "universal")

    def test_package_refuses_symlinks_in_the_skeleton(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            skel = Path(tmp) / "macos_template.app"
            (skel / "Contents").mkdir(parents=True)
            (skel / "Contents" / "Info.plist").write_bytes(INFO_PLIST)
            (skel / "Contents" / "link").symlink_to("/etc/passwd")
            bins = {}
            for arch in macos.MACOS_ARCHS:
                bins[arch] = Path(tmp) / arch
                bins[arch].write_bytes(arch.encode())
            with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, "", "")):
                with mock.patch("pathlib.Path.chmod"):
                    with self.assertRaises(ToolError) as ctx:
                        macos.package_template(bins, skel, Path(tmp) / "t.zip", {})
            self.assertIn("symlink", str(ctx.exception))

    def test_cli_skips_macos_from_the_config_on_another_host(self) -> None:
        from fortressgd.cli import main as cli

        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, ".fortressgd.toml").write_text(
                'schema = 1\ngodot = "4.7.2"\n\n[platforms]\nbuild = ["linux", "macos"]\n', encoding="utf-8"
            )
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                with mock.patch.object(cli, "host_is_macos", return_value=False), \
                        mock.patch.object(cli, "build_templates", return_value=[]) as build, \
                        redirect_stderr(io.StringIO()) as err, \
                        mock.patch("sys.stdout", new=io.StringIO()):
                    self.assertEqual(cli.main(["templates", "build"]), 0)
                    self.assertEqual(build.call_args.kwargs["platforms"], ["linux"])
                    self.assertIn("skipping macos", err.getvalue())
                    Path(tmp, ".fortressgd.toml").write_text(
                        'schema = 1\ngodot = "4.7.2"\n\n[platforms]\nbuild = ["macos"]\n', encoding="utf-8"
                    )
                    with self.assertRaises(UserError):
                        cli.cmd_templates_build(cli.build_parser().parse_args(["templates", "build"]))
            finally:
                os.chdir(cwd)


def _bundle_zip(path: Path, pack: bytes, exe: bytes = b"exe") -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data, mode in (
            ("Game.app/Contents/Info.plist",
             b'<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleExecutable</key>'
             b"<string>Game</string></dict></plist>", 0o644),
            ("Game.app/Contents/MacOS/Game", exe, 0o755),
            ("Game.app/Contents/Resources/Game.pck", pack, 0o644),
            ("Game.app/Contents/Resources/icon.icns", b"icns", 0o644),
        ):
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 2, 3, 4, 6))
            info.create_system = 3
            info.external_attr = (0o100000 | mode) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, data)


class MacBundleTests(unittest.TestCase):
    def test_zip_bundle_extracts_and_writes_the_pack_back(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "game.zip"
            _bundle_zip(path, b"GDPC old pack")
            self.assertTrue(is_macos_bundle(path))
            before = {i.filename: i for i in zipfile.ZipFile(path).infolist()}
            with MacBundle(path) as bundle:
                self.assertEqual(bundle.pack.read_bytes(), b"GDPC old pack")
                self.assertEqual(bundle.executable.read_bytes(), b"exe")
                bundle.pack.write_bytes(b"GDPC signed pack")
                bundle.write_back()
                folder = bundle.pack.parent
            self.assertFalse(folder.exists(), "close removes the extracted copies")
            with zipfile.ZipFile(path) as zf:
                self.assertEqual(zf.read("Game.app/Contents/Resources/Game.pck"), b"GDPC signed pack")
                after = zf.infolist()
            self.assertEqual([i.filename for i in after], list(before))
            for info in after:
                self.assertEqual(info.external_attr, before[info.filename].external_attr)
                self.assertEqual(info.date_time, before[info.filename].date_time)

    def test_app_folder_uses_the_bundle_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "Game.app"
            for rel, data in (("Contents/MacOS/Game", b"exe"), ("Contents/Resources/Game.pck", b"pack")):
                (app / rel).parent.mkdir(parents=True, exist_ok=True)
                (app / rel).write_bytes(data)
            self.assertTrue(is_macos_bundle(app))
            with MacBundle(app) as bundle:
                self.assertEqual(bundle.pack, app / "Contents/Resources/Game.pck")
                self.assertEqual(bundle.executable, app / "Contents/MacOS/Game")
            self.assertTrue(bundle.pack.is_file())

    def test_other_zips_are_not_bundles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plain = Path(tmp) / "game.zip"
            with zipfile.ZipFile(plain, "w") as zf:
                zf.writestr("game.pck", b"GDPC")
                zf.writestr("Nested/Game.app/Contents/Resources/Game.pck", b"GDPC")
            self.assertFalse(is_macos_bundle(plain))
            (Path(tmp) / "bad.zip").write_bytes(b"not a zip")
            self.assertFalse(is_macos_bundle(Path(tmp) / "bad.zip"))

    def test_an_ambiguous_executable_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "Game.app"
            for rel in ("Contents/MacOS/A", "Contents/MacOS/B", "Contents/Resources/Game.pck"):
                (app / rel).parent.mkdir(parents=True, exist_ok=True)
                (app / rel).write_bytes(b"x")
            with self.assertRaises(UserError):
                MacBundle(app)



MAC_PRESETS = """[preset.0]

name="macOS"
platform="macOS"
runnable=true
custom_features="fortressgd_production"
export_filter="all_resources"
export_path="build/{path}"
encrypt_pck=false
encrypt_directory=false
script_export_mode=1

[preset.0.options]

custom_template/debug=""
custom_template/release=""
binary_format/architecture="{arch}"
codesign/codesign=1
application/bundle_identifier="com.example.game"
"""


class MacProjectMixin:
    """A project with a macOS preset and a cached stub template, exported by a stub
    Godot that writes an app (tests/godot_stub.py, FGD_STUB_MACOS)."""

    def _project(self, tmp: str, *, path: str = "game.zip", arch: str = "universal",
                 dialect: bool = False, sign_packs: bool = False, extra_options: str = "") -> Path:
        from fortressgd.core.secret import read_secret_file
        from fortressgd.core.templates import patchset_for_tag
        from tests.support import run_fortressgd, write_godot_stub

        root = Path(tmp)
        write_godot_stub(root)
        with open(root / "project.godot", "a", encoding="utf-8") as fh:
            fh.write("\n[rendering]\n\ntextures/vram_compression/import_etc2_astc=true\n")
        self.assertEqual(run_fortressgd("init", cwd=root).returncode, 0)
        toml = root / ".fortressgd.toml"
        text = toml.read_text(encoding="utf-8")
        text = text.replace('cache_dir = "~/.cache/fortressgd"', 'cache_dir = "{0}"'.format((root / "cache").as_posix()))
        text = text.replace('godot = "4.6.2"', 'godot = "4.7.2"')
        text = text.replace("dialect = true", "dialect = {0}".format(str(dialect).lower()))
        text = text.replace("dialect = false", "dialect = {0}".format(str(dialect).lower()))
        text = text.replace("sign_packs = false", "sign_packs = {0}".format(str(sign_packs).lower()))
        toml.write_text(text, encoding="utf-8")
        (root / "export_presets.cfg").write_text(MAC_PRESETS.format(path=path, arch=arch) + extra_options,
                                                     encoding="utf-8")
        self.assertEqual(run_fortressgd("secret", "generate", cwd=root).returncode, 0)
        secret = bytes.fromhex(read_secret_file(root / ".fortressgd.secret"))
        cache = templates_cache_dir(root / "cache")
        cache.mkdir(parents=True, exist_ok=True)
        name = template_filename(TAG, "macos", "universal", patchset_for_tag(TAG), secret_hash(secret),
                                 require_signature=sign_packs)
        (cache / name).write_bytes(b"PK stub macos template")
        return root

    def _export(self, root: Path, **stub_env: str) -> subprocess.CompletedProcess:
        from tests.support import base_env, run_fortressgd
        from tests.test_templates_export import _write_godot_stub_bin

        bindir = root / "bin"
        _write_godot_stub_bin(bindir, root / "godot-env.json")
        env = base_env()
        env["PATH"] = str(bindir) + os.pathsep + env.get("PATH", "")
        # Both the official editor (dialect off) and the shared editor are the stub.
        env["FORTRESSGD_EDITOR"] = str(bindir / "godot")
        env["FGD_STUB_MACOS"] = "1"
        env.update(stub_env)
        return run_fortressgd("export", "--preset", "macOS", cwd=root, env=env)

    def _godot_call(self, root: Path) -> dict:
        return json.loads((root / "godot-env.json").read_text(encoding="utf-8"))


class MacExportTests(MacProjectMixin, unittest.TestCase):
    """`fortressgd export` of a macOS preset with a stub Godot that writes an app."""

    def test_exports_and_verifies_a_zipped_app(self) -> None:
        for dialect in (False, True):
            with self.subTest(dialect=dialect), tempfile.TemporaryDirectory() as tmp:
                root = self._project(tmp, dialect=dialect)
                proc = self._export(root)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("ok: no production leaks in game.zip", proc.stdout)
                call = self._godot_call(root)
                self.assertIn("--export-release", call["argv"])
                self.assertNotIn("--export-pack", call["argv"])
                self.assertTrue(call["argv"][-1].endswith("build/game.zip"))
                self.assertIn("-macos-universal-", call["presets"])
                self.assertIn('.zip"', call["presets"].split("custom_template/release=")[1].splitlines()[0])
                # Code signing is the preset's own without sign_packs.
                self.assertIn("codesign/codesign=1", call["presets"])
                from tests.support import run_fortressgd

                ok = run_fortressgd("verify", "build/game.zip", cwd=root)
                self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
                self.assertIn("ok: no production leaks in game.zip", ok.stdout)

    def test_exports_an_app_folder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp, path="Game.app", dialect=True)
            proc = self._export(root)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("ok: no production leaks in Game.app", proc.stdout)
            self.assertTrue((root / "build" / "Game.app" / "Contents" / "Resources" / "Game.pck").is_file())

    def test_leaks_in_the_pack_or_the_executable_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            proc = self._export(root, FGD_STUB_FILES="main.tscn,scripts/main.gd")
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertIn("scripts/main.gd", proc.stderr)
            proc = self._export(root, FGD_STUB_EXE_TEXT="FortressGD")
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertIn("Game at offset", proc.stderr)
            self.assertIn("fingerprint", proc.stderr)

    def test_sign_packs_signs_the_pack_in_the_zip_with_code_signing_off(self) -> None:
        from tests.support import run_fortressgd

        for dialect in (False, True):
            with self.subTest(dialect=dialect), tempfile.TemporaryDirectory() as tmp:
                root = self._project(tmp, dialect=dialect, sign_packs=True)
                proc = self._export(root)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("without a code signature", proc.stdout + proc.stderr)
                artifact = root / "build" / "game.zip"
                with zipfile.ZipFile(artifact) as zf:
                    self.assertEqual(zf.read("Game.app/Contents/codesign.txt"), b"0")
                    pack = bytearray(zf.read("Game.app/Contents/Resources/Game.pck"))
                self.assertNotEqual(bytes(pack[40:104]), b"\x00" * 64)
                # The preset on disk keeps its own setting.
                self.assertIn("codesign/codesign=1", (root / "export_presets.cfg").read_text(encoding="utf-8"))
                ok = run_fortressgd("verify", str(artifact), cwd=root)
                self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
                pack[40:104] = b"\x00" * 64
                _bundle_zip(artifact, bytes(pack), exe=b"\xcf\xfa\xed\xfe stub")
                bad = run_fortressgd("verify", str(artifact), cwd=root)
                self.assertEqual(bad.returncode, 2, bad.stdout + bad.stderr)
                self.assertIn("pack signature", bad.stderr)

    def test_refuses_presets_it_cannot_protect(self) -> None:
        for kw, message in (
            ({"path": "game.dmg"}, "as .zip or .app"),
            ({"arch": "arm64"}, "set Binary Format"),
        ):
            with self.subTest(**kw), tempfile.TemporaryDirectory() as tmp:
                root = self._project(tmp, **kw)
                proc = self._export(root)
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                self.assertIn(message, proc.stderr)
                self.assertFalse((root / "godot-env.json").exists(), "Godot must not run")

    def test_needs_etc2_astc_textures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            project = root / "project.godot"
            project.write_text(project.read_text(encoding="utf-8").replace("import_etc2_astc=true", "import_etc2_astc=false"),
                               encoding="utf-8")
            proc = self._export(root)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("Import ETC2 ASTC", proc.stderr)
            self.assertFalse((root / "godot-env.json").exists(), "Godot must not run")

    def test_refuses_notarization_with_sign_packs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp, sign_packs=True)
            presets = root / "export_presets.cfg"
            presets.write_text(presets.read_text(encoding="utf-8") + "notarization/notarization=1\n", encoding="utf-8")
            proc = self._export(root)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("set Notarization to Disabled", proc.stderr)
            self.assertFalse((root / "godot-env.json").exists(), "Godot must not run")

    def test_refuses_a_godot_tag_without_macos_templates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            toml = root / ".fortressgd.toml"
            toml.write_text(toml.read_text(encoding="utf-8").replace('godot = "4.7.2"', 'godot = "4.6.2"'), encoding="utf-8")
            # Every shipped tag builds macOS templates; a later tag may not. The CLI
            # runs in its own process, so a sitecustomize there treats 4.6.2 as one.
            hook = Path(tmp) / "hook"
            hook.mkdir()
            (hook / "sitecustomize.py").write_text(
                "from pathlib import Path\n"
                "import fortressgd.core.macos as m\n"
                "_real = m.macos_supported\n"
                "m.macos_supported = lambda d: Path(d).name != '4.6.2' and _real(d)\n",
                encoding="utf-8",
            )
            proc = self._export(root, PYTHONPATH=str(hook) + os.pathsep + base_pythonpath())
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("macOS exports are protected from Godot 4.7.2", proc.stderr)

    def test_an_export_that_is_not_an_app_fails_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            proc = self._export(root, FGD_STUB_MACOS="0")
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("did not produce a usable macOS app", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

    def test_missing_template_names_the_mac_build(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = self._project(tmp)
            for path in templates_cache_dir(root / "cache").iterdir():
                path.unlink()
            proc = self._export(root)
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("--platform macos", proc.stderr)


if __name__ == "__main__":
    unittest.main()
