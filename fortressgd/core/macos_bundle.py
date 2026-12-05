"""The pack and executable inside a macOS export (DESIGN.md §18.9).

Godot's macOS exporter writes an app bundle, as a ``.app`` folder or a ``.zip``
holding one: ``<Name>.app/Contents/MacOS/<executable>`` and
``<Name>.app/Contents/Resources/<Name>.pck``. Signing, checking and verifying a
macOS export work on that pack and executable, so they are taken out of a zip
into a temporary folder, and a pack changed there (its index signature) is
written back into the zip.
"""

from __future__ import annotations

import os
import plistlib
import re
import shutil
import tempfile
import zipfile
from pathlib import Path

from fortressgd.core.errors import NEXT_EXPORT, UserError

_PACK_ENTRY = re.compile(r"^([^/]+\.app)/Contents/Resources/([^/]+\.pck)$")
_EXE_DIR = re.compile(r"^([^/]+\.app)/Contents/MacOS/([^/]+)$")


def _zip_pack_entries(names: list[str]) -> list[re.Match]:
    return [m for m in (_PACK_ENTRY.match(n) for n in names) if m]


def is_macos_bundle(path: Path) -> bool:
    """True for a ``.app`` folder, or a ``.zip`` holding an app bundle with a pack."""
    path = Path(path)
    if path.suffix.lower() == ".app":
        return path.is_dir()
    if path.suffix.lower() != ".zip" or not path.is_file():
        return False
    try:
        with zipfile.ZipFile(path) as zf:
            return bool(_zip_pack_entries(zf.namelist()))
    except zipfile.BadZipFile:
        return False


def _executable_name(plist_bytes: bytes | None, candidates: list[str], where: str) -> str:
    """CFBundleExecutable from Info.plist, else the only file in Contents/MacOS."""
    if plist_bytes:
        try:
            name = plistlib.loads(plist_bytes).get("CFBundleExecutable")
        except Exception:  # an unreadable plist falls back to the folder listing
            name = None
        if isinstance(name, str) and name in candidates:
            return name
    if len(candidates) == 1:
        return candidates[0]
    raise UserError(
        "cannot tell the game executable in {0}: Contents/MacOS holds {1}".format(
            where, ", ".join(sorted(candidates)) or "nothing"
        ),
        NEXT_EXPORT,
    )


class MacBundle:
    """The pack and executable of a macOS export, as files on disk.

    For a ``.app`` they are the bundle's own files. For a ``.zip`` they are copies
    in a temporary folder: call `write_back` after changing the pack, and `close`
    (or use ``with``) to delete the copies.
    """

    def __init__(self, artifact: Path):
        self.artifact = Path(artifact)
        self._tmp: tempfile.TemporaryDirectory | None = None
        self._pack_entry = ""
        if self.artifact.is_dir():
            self._open_app()
        else:
            self._open_zip()

    def _open_app(self) -> None:
        app = self.artifact
        packs = sorted((app / "Contents" / "Resources").glob("*.pck"))
        if len(packs) != 1:
            raise UserError(
                "{0} holds {1} packs in Contents/Resources, expected one".format(app.name, len(packs)),
                NEXT_EXPORT,
            )
        exe_dir = app / "Contents" / "MacOS"
        names = sorted(p.name for p in exe_dir.iterdir() if p.is_file()) if exe_dir.is_dir() else []
        plist = app / "Contents" / "Info.plist"
        name = _executable_name(plist.read_bytes() if plist.is_file() else None, names, app.name)
        self.pack = packs[0]
        self.executable = exe_dir / name

    def _open_zip(self) -> None:
        with zipfile.ZipFile(self.artifact) as zf:
            names = zf.namelist()
            found = _zip_pack_entries(names)
            if len(found) != 1:
                raise UserError(
                    "{0} holds {1} app packs (<Name>.app/Contents/Resources/*.pck), expected one".format(
                        self.artifact.name, len(found)
                    ),
                    NEXT_EXPORT,
                )
            app = found[0].group(1)
            exes = [m.group(2) for m in (_EXE_DIR.match(n) for n in names) if m and m.group(1) == app]
            plist_name = app + "/Contents/Info.plist"
            plist = zf.read(plist_name) if plist_name in names else None
            exe = _executable_name(plist, exes, self.artifact.name)
            self._pack_entry = found[0].group(0)
            self._tmp = tempfile.TemporaryDirectory(prefix="fortressgd-macos-bundle-")
            base = Path(self._tmp.name)
            self.pack = base / found[0].group(2)
            self.executable = base / "MacOS" / exe
            self.executable.parent.mkdir()
            for entry, dest in ((self._pack_entry, self.pack), (app + "/Contents/MacOS/" + exe, self.executable)):
                with zf.open(entry) as src, open(dest, "wb") as out:
                    shutil.copyfileobj(src, out, 1 << 20)

    def write_back(self) -> None:
        """Put a changed pack back into the zip; every other entry is kept as it was."""
        if self._tmp is None:
            return
        fd, tmp_name = tempfile.mkstemp(prefix=".fortressgd-", suffix=".zip", dir=str(self.artifact.parent))
        os.close(fd)
        try:
            with zipfile.ZipFile(self.artifact) as src, zipfile.ZipFile(tmp_name, "w") as dst:
                for info in src.infolist():
                    if info.filename == self._pack_entry:
                        dst.writestr(info, self.pack.read_bytes())
                    else:
                        dst.writestr(info, src.read(info))
            shutil.copymode(self.artifact, tmp_name)
            os.replace(tmp_name, self.artifact)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise

    def close(self) -> None:
        if self._tmp is not None:
            self._tmp.cleanup()
            self._tmp = None

    def __enter__(self) -> "MacBundle":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
