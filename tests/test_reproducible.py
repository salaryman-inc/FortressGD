"""Reproducible template builds (#25, DESIGN.md §14)."""

from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from tests.pe_timestamp import main as pe_main
from tests.pe_timestamp import pe_timestamp
from tests.support import PKG, ROOT


def _pe(stamp: int, offset: int = 0x80) -> bytes:
    data = bytearray(offset + 24)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, offset)
    data[offset:offset + 4] = b"PE\0\0"
    struct.pack_into("<HHI", data, offset + 4, 0x8664, 1, stamp)
    return bytes(data)


class PeTimestampTests(unittest.TestCase):
    def test_reads_the_coff_timestamp(self) -> None:
        self.assertEqual(pe_timestamp(_pe(0)), 0)
        self.assertEqual(pe_timestamp(_pe(0x65A1B2C3, offset=0x100)), 0x65A1B2C3)

    def test_rejects_what_is_not_pe(self) -> None:
        for data in (b"", b"\x7fELF" + bytes(60), b"MZ" + bytes(0x3E)):
            with self.subTest(data=data[:4]):
                with self.assertRaises(ValueError):
                    pe_timestamp(data)

    def test_main_fails_on_a_link_time(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "t.exe"
            path.write_bytes(_pe(0))
            self.assertEqual(pe_main([str(path)]), 0)
            path.write_bytes(_pe(1700000000))
            self.assertEqual(pe_main([str(path)]), 1)


MINGW = "x86_64-w64-mingw32-g++"


class MingwLinkTests(unittest.TestCase):
    """The entrypoint's Windows link flag, on the MinGW the template image uses."""

    def _link(self, tmp: Path, name: str, flags: list[str]) -> bytes:
        out = tmp / name
        subprocess.run([MINGW, "-O2", str(tmp / "a.cpp"), "-o", str(out), *flags], check=True)
        return out.read_bytes()

    def test_no_insert_timestamp_makes_two_links_identical(self) -> None:
        required = [c for c in os.environ.get("FORTRESSGD_REQUIRE_COMPILERS", "").split(",") if c]
        if shutil.which(MINGW) is None:
            self.assertNotIn(MINGW, required, "FORTRESSGD_REQUIRE_COMPILERS names compilers that are not on PATH")
            self.skipTest("MinGW is not on PATH")
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            (tmp / "a.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")
            # Control: without the flag, ld writes the link time into the header.
            stamped = self._link(tmp, "stamped.exe", [])
            self.assertNotEqual(pe_timestamp(stamped), 0)
            flag = ["-Wl,--no-insert-timestamp"]
            first = self._link(tmp, "first.exe", flag)
            time.sleep(1.1)
            second = self._link(tmp, "second.exe", flag)
            self.assertEqual(pe_timestamp(first), 0)
            self.assertEqual(first, second)


class ToolchainTests(unittest.TestCase):
    def test_windows_links_without_a_timestamp(self) -> None:
        text = (PKG / "docker" / "entrypoint.sh").read_text(encoding="utf-8")
        windows = re.search(r"scons platform=windows .*?\| tee", text, re.S)
        self.assertIsNotNone(windows)
        self.assertIn("linkflags=-Wl,--no-insert-timestamp", windows.group(0))

    def test_image_records_its_packages_and_fetches_nothing_from_pypi(self) -> None:
        text = (PKG / "docker" / "Dockerfile.templates").read_text(encoding="utf-8")
        self.assertNotIn("pip install", text)
        self.assertIn("dpkg-query -W", text)
        self.assertIn("/usr/share/fortressgd/fortressgd-toolchain.txt", text)

    def test_e2e_checks_reproducibility(self) -> None:
        workflow = (ROOT / ".github" / "workflows" / "e2e.yml").read_text(encoding="utf-8")
        self.assertIn("python -m tests.pe_timestamp", workflow)
        self.assertIn("check_reproducible: true", workflow)
        self.assertRegex(workflow, r"cmp \"\$first\" \"\$second\"")


if __name__ == "__main__":
    unittest.main()
