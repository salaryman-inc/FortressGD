"""Published macOS build trees (#93): archive, lock, and checked import."""

from __future__ import annotations

import io
import json
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fortressgd.core import macos_trees
from fortressgd.core.errors import ToolError, UserError
from fortressgd.core.macos import TREE_READY, build_trees_dir
from fortressgd.core.paths import patches_root

INPUTS = "0123456789ab"
NAME = "godot4.7.2-macos-arm64-" + INPUTS
OTHER = "godot4.7.2-macos-arm64-ba9876543210"


def _hardlink(name: str, target: str) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = tarfile.LNKTYPE
    info.linkname = target
    return info


def _make_tree(base: Path, name: str = NAME, inputs: str = INPUTS) -> Path:
    tree = base / name
    (tree / "core").mkdir(parents=True)
    (tree / "core" / "fortressgd_gen.cpp").write_bytes(
        (patches_root() / "common" / "fortressgd_gen_placeholder.cpp").read_bytes()
    )
    (tree / "core" / "object.o").write_bytes(b"\xcf\xfa\xed\xfe object")
    (tree / "bin").mkdir()
    exe = tree / "bin" / "tool.sh"
    exe.write_text("#!/bin/sh\n", encoding="utf-8")
    exe.chmod(0o755)
    os.utime(tree / "core" / "object.o", (1_700_000_000, 1_700_000_000))
    (tree / "thirdparty").mkdir()
    (tree / "thirdparty" / "link").symlink_to("../core/object.o")
    # A framework's layout: links through links that stay inside (MoltenVK has one).
    fw = tree / "deps" / "L.framework"
    (fw / "Versions" / "A" / "Resources").mkdir(parents=True)
    (fw / "Versions" / "A" / "Resources" / "Info.plist").write_text("<plist/>", encoding="utf-8")
    (fw / "Versions" / "Current").symlink_to("A")
    (fw / "Resources").symlink_to("Versions/Current/Resources")
    (tree / TREE_READY).parent.mkdir(parents=True, exist_ok=True)
    (tree / TREE_READY).write_text(json.dumps({"inputs": inputs}) + "\n", encoding="utf-8")
    return tree


class TreeArchiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.cache = self.tmp / "cache"
        names = mock.patch.object(macos_trees, "local_tree_names", return_value={"arm64": NAME, "x86_64": "x"})
        names.start()
        self.addCleanup(names.stop)

    def _archive(self, tree: Path) -> Path:
        return macos_trees.archive_tree(tree, self.tmp / "dist")

    def test_round_trip_keeps_modes_mtimes_and_links(self) -> None:
        archive = self._archive(_make_tree(self.tmp / "src"))
        self.assertEqual(archive.name, NAME + ".tar.gz")
        with tarfile.open(archive) as tf:
            for m in tf.getmembers():
                self.assertEqual((m.uid, m.gid, m.uname, m.gname), (0, 0, "", ""))
        tree = macos_trees.import_tree(archive, macos_trees.sha256_file(archive), cache_dir=self.cache)
        self.assertEqual(tree, build_trees_dir(self.cache) / NAME)
        self.assertTrue((tree / TREE_READY).is_file())
        self.assertTrue(os.access(tree / "bin" / "tool.sh", os.X_OK))
        self.assertEqual(int((tree / "core" / "object.o").stat().st_mtime), 1_700_000_000)
        self.assertEqual(os.readlink(tree / "thirdparty" / "link"), "../core/object.o")
        self.assertEqual((tree / "deps/L.framework/Resources/Info.plist").read_text(encoding="utf-8"), "<plist/>")
        # Nothing is left beside the tree but its lock.
        self.assertEqual(sorted(p.name for p in tree.parent.iterdir()), [NAME, NAME + ".lock"])
        # A second import finds it ready.
        self.assertIsNone(macos_trees.import_tree(archive, macos_trees.sha256_file(archive), cache_dir=self.cache))

    def test_hardlinks_are_packed_as_files(self) -> None:
        tree = _make_tree(self.tmp / "src")
        os.link(tree / "core" / "object.o", tree / "core" / "same.o")
        archive = self._archive(tree)
        with tarfile.open(archive) as tf:
            self.assertFalse([m.name for m in tf.getmembers() if m.islnk()])
        imported = macos_trees.import_tree(archive, macos_trees.sha256_file(archive), cache_dir=self.cache)
        self.assertEqual((imported / "core" / "same.o").read_bytes(), b"\xcf\xfa\xed\xfe object")

    def test_a_killed_import_is_cleaned_up_by_the_next(self) -> None:
        archive = self._archive(_make_tree(self.tmp / "src"))
        left = build_trees_dir(self.cache) / (".import-" + NAME)
        (left / "junk").mkdir(parents=True)
        macos_trees.import_tree(archive, macos_trees.sha256_file(archive), cache_dir=self.cache)
        self.assertFalse(left.exists())

    def test_refuses_without_extraction_filters(self) -> None:
        archive = self._archive(_make_tree(self.tmp / "src"))
        with mock.patch.object(macos_trees.tarfile, "data_filter", create=True):
            del macos_trees.tarfile.data_filter
            with self.assertRaisesRegex(UserError, "extraction filters"):
                macos_trees.import_tree(archive, macos_trees.sha256_file(archive), cache_dir=self.cache)

    def test_import_replaces_older_trees_of_the_tag_and_arch(self) -> None:
        old = _make_tree(build_trees_dir(self.cache), OTHER, "ba9876543210")
        archive = self._archive(_make_tree(self.tmp / "src"))
        macos_trees.import_tree(archive, macos_trees.sha256_file(archive), cache_dir=self.cache)
        self.assertFalse(old.exists())

    def test_refuses_a_wrong_hash(self) -> None:
        archive = self._archive(_make_tree(self.tmp / "src"))
        with self.assertRaisesRegex(ToolError, "SHA-256"):
            macos_trees.import_tree(archive, "0" * 64, cache_dir=self.cache)
        self.assertFalse((build_trees_dir(self.cache) / NAME).exists())

    def test_refuses_another_toolchains_tree(self) -> None:
        archive = self._archive(_make_tree(self.tmp / "src", OTHER, "ba9876543210"))
        with self.assertRaisesRegex(UserError, "another toolchain"):
            macos_trees.import_tree(archive, macos_trees.sha256_file(archive), cache_dir=self.cache)

    def test_refuses_a_tree_that_is_not_ready_or_not_scrubbed(self) -> None:
        tree = _make_tree(self.tmp / "a")
        (tree / TREE_READY).write_text(json.dumps({"inputs": "ffffffffffff"}), encoding="utf-8")
        archive = self._archive_unchecked(tree)
        with self.assertRaisesRegex(ToolError, "not a ready build tree"):
            macos_trees.import_tree(archive, macos_trees.sha256_file(archive), cache_dir=self.cache)
        tree = _make_tree(self.tmp / "b")
        (tree / "core" / "fortressgd_gen.cpp").write_text("const unsigned char k[16] = {1};\n", encoding="utf-8")
        archive = self._archive(tree)
        with self.assertRaisesRegex(ToolError, "placeholder"):
            macos_trees.import_tree(archive, macos_trees.sha256_file(archive), cache_dir=self.cache)
        self.assertFalse((build_trees_dir(self.cache) / NAME).exists())
        self.assertEqual([p.name for p in build_trees_dir(self.cache).iterdir() if p.name.startswith(".import")], [])

    def _archive_unchecked(self, tree: Path) -> Path:
        out = self.tmp / "dist" / (tree.name + ".tar.gz")
        out.parent.mkdir(parents=True, exist_ok=True)
        with tarfile.open(out, "w:gz") as tf:
            tf.add(tree, arcname=tree.name)
        return out

    def _evil(self, add) -> Path:
        out = self.tmp / (NAME + ".tar.gz")
        with tarfile.open(out, "w:gz") as tf:
            add(tf)
        return out

    def test_refuses_paths_and_links_that_leave_the_tree(self) -> None:
        def file(tf, name):
            info = tarfile.TarInfo(name)
            info.size = 1
            tf.addfile(info, io.BytesIO(b"x"))

        def link(tf, name, target):
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            tf.addfile(info)

        cases = [
            lambda tf: file(tf, NAME + "/../escape"),
            lambda tf: file(tf, "/abs"),
            lambda tf: file(tf, "other/file"),
            lambda tf: link(tf, NAME + "/l", "../../escape"),
            lambda tf: link(tf, NAME + "/l", "/etc/passwd"),
            lambda tf: link(tf, NAME + "/a/l", "../../" + NAME + "x/f"),
            # Each link stays in the tree as text; together they leave it.
            lambda tf: (link(tf, NAME + "/y", "."), link(tf, NAME + "/x", "y/y/y/../../../escape")),
            lambda tf: (link(tf, NAME + "/d", "."), file(tf, NAME + "/d/f")),
            lambda tf: (link(tf, NAME + "/a", "b"), link(tf, NAME + "/b", "a")),
            lambda tf: (link(tf, NAME + "/d/c", ".."), link(tf, NAME + "/e", "d/c/../../escape")),
            lambda tf: (file(tf, NAME + "/f"), tf.addfile(_hardlink(NAME + "/h", NAME + "/f"))),
        ]
        for add in cases:
            archive = self._evil(add)
            with self.assertRaises(ToolError):
                macos_trees.import_tree(archive, macos_trees.sha256_file(archive), cache_dir=self.cache)
        self.assertFalse((self.tmp / "escape").exists())

    def test_lock_round_trip_and_wanted(self) -> None:
        archive = self._archive(_make_tree(self.tmp / "src"))
        entry = macos_trees.lock_entry("4.7.2", "arm64", self.tmp / "src" / NAME, archive, {"sdk": "26.5"})
        lock = macos_trees.write_lock([entry], "a" * 40, self.tmp / macos_trees.LOCK_NAME)
        (read,) = macos_trees.read_lock(lock)
        self.assertEqual(read["sha256"], macos_trees.sha256_file(archive))
        self.assertEqual(read["inputs"], INPUTS)
        with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertEqual(macos_trees.main(["wanted", "--lock", str(lock), "--godot", "4.7.2",
                                               "--cache-dir", str(self.cache)]), 0)
        self.assertEqual(out.getvalue().split(), [archive.name, read["sha256"]])
        macos_trees.import_tree(archive, read["sha256"], cache_dir=self.cache)
        with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            macos_trees.main(["wanted", "--lock", str(lock), "--godot", "4.7.2", "--cache-dir", str(self.cache)])
        self.assertEqual(out.getvalue(), "", "a tree already present is not wanted")
        with self.assertRaises(UserError):
            macos_trees.write_lock([entry, entry], "a" * 40, self.tmp / "dup.json")
        bad = dict(entry, asset="evil.tar.gz")
        (self.tmp / "bad.json").write_text(json.dumps({"schema": 1, "commit": "a" * 40, "trees": [bad]}),
                                           encoding="utf-8")
        with self.assertRaises(UserError):
            macos_trees.read_lock(self.tmp / "bad.json")


class ReleaseTreesTests(unittest.TestCase):
    def test_write_trees_lock_merges_the_listings(self) -> None:
        from fortressgd import release

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            entries = [
                {"godot": "4.7.2", "arch": arch, "name": "godot4.7.2-macos-{0}-{1}".format(arch, INPUTS),
                 "inputs": INPUTS, "asset": "godot4.7.2-macos-{0}-{1}.tar.gz".format(arch, INPUTS),
                 "sha256": "ab" * 32, "size": 1, "toolchain": {}}
                for arch in ("x86_64", "arm64")
            ]
            (base / "4.7.2.trees.json").write_text(json.dumps(entries), encoding="utf-8")
            out = base / macos_trees.LOCK_NAME
            with mock.patch("sys.stdout", new_callable=io.StringIO):
                self.assertEqual(release.main(["write-trees-lock", "--commit", "c" * 40, "--out", str(out),
                                               str(base / "4.7.2.trees.json")]), 0)
            self.assertEqual([e["arch"] for e in macos_trees.read_lock(out)], ["arm64", "x86_64"])

    def test_release_builds_trees_for_every_macos_tag(self) -> None:
        import re as _re

        from fortressgd.core.macos import macos_tags

        text = (Path(__file__).resolve().parents[1] / ".github/workflows/release.yml").read_text(encoding="utf-8")
        job = text[text.index("  macos-trees:"):text.index("  release:")]
        (matrix,) = _re.findall(r'godot: \[([^\]]*)\]', job)
        self.assertEqual(sorted(json.loads("[" + matrix + "]")), macos_tags())


class XcodePinTests(unittest.TestCase):
    def test_pin_is_printed_and_used_by_the_workflows(self) -> None:
        from fortressgd.core import macos

        with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertEqual(macos.main(["xcode-pin"]), 0)
        self.assertEqual(out.getvalue().strip(), macos.PINNED_XCODE)
        root = Path(__file__).resolve().parents[1]
        for path in (".github/workflows/release.yml", ".github/workflows/e2e.yml", "actions/build-templates/action.yml"):
            text = (root / path).read_text(encoding="utf-8")
            self.assertIn("fortressgd.core.macos xcode-pin", text, path)
            self.assertIn('/Applications/Xcode_${v}.app/Contents/Developer', text, path)


if __name__ == "__main__":
    unittest.main()
