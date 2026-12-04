"""Golden corpus for the scene rewrite (#34, fortressgd/core/scene_rewrite.py).

Each case is a directory:

    <case>/input/**             a small project: scripts, scenes, resources,
                                project.godot (addons/ scripts are scanned, as in
                                an export, and never rewritten)
    <case>/expected/**          every file the rewrite changes, as Godot would see it
    <case>/expected_map.json    identifier map, or
    <case>/expected_error.txt   the error message for cases that must fail

The run is what `fortressgd export` does with mangle_scripts and rewrite_scenes
on, with CORPUS_SECRET_HEX as the project secret. Regenerate the expected files
deliberately and review the diff:

    python3 tests/scene_corpus/regen.py
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

CORPUS = Path(__file__).resolve().parent
ROOT = CORPUS.parents[1]
# Test-only secret. Never use it for a real project.
CORPUS_SECRET_HEX = "0123456789abcdef" * 4


def _path() -> None:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))


def iter_cases() -> list[Path]:
    return sorted(p for p in CORPUS.iterdir() if (p / "input").is_dir())


def run_case(project: Path) -> dict:
    """{ok, error, files, mapping}: files is rel -> text of every changed file."""
    _path()
    from fortressgd.core.mangle import (
        MangleError,
        collect_scan_only_names,
        derive_mangle_key,
        iter_gdscript_files,
        iter_scan_only_gdscript_files,
    )
    from fortressgd.core.scene_rewrite import mangle_with_scenes

    project = project.resolve()
    sources = {
        p.resolve().relative_to(project).as_posix(): p.read_text(encoding="utf-8")
        for p in iter_gdscript_files(project)
    }
    addon_names = collect_scan_only_names(p.read_text(encoding="utf-8") for p in iter_scan_only_gdscript_files(project))
    try:
        mangled, mapping, resources = mangle_with_scenes(
            project,
            sources,
            mangle_key=derive_mangle_key(bytes.fromhex(CORPUS_SECRET_HEX)),
            exclude=addon_names,
        )
    except MangleError as err:
        return {"ok": False, "error": str(err), "files": {}, "mapping": {}}
    files = {rel: text for rel, text in mangled.items() if text != sources[rel]}
    for rel, (_before, after) in resources.items():
        files[rel] = after.decode("utf-8")
    return {"ok": True, "error": "", "files": dict(sorted(files.items())), "mapping": mapping}


def expected(case: Path) -> dict:
    error = case / "expected_error.txt"
    if error.is_file():
        return {"ok": False, "error": error.read_text(encoding="utf-8").rstrip("\n"), "files": {}, "mapping": {}}
    files = {
        p.relative_to(case / "expected").as_posix(): p.read_text(encoding="utf-8")
        for p in sorted((case / "expected").rglob("*"))
        if p.is_file()
    }
    return {
        "ok": True,
        "error": "",
        "files": files,
        "mapping": json.loads((case / "expected_map.json").read_text(encoding="utf-8")),
    }


def regenerate(case: Path) -> None:
    result = run_case(case / "input")
    shutil.rmtree(case / "expected", ignore_errors=True)
    for name in ("expected_map.json", "expected_error.txt"):
        if (case / name).exists():
            (case / name).unlink()
    if not result["ok"]:
        (case / "expected_error.txt").write_text(result["error"] + "\n", encoding="utf-8")
        return
    for rel, text in result["files"].items():
        dest = case / "expected" / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8", newline="")
    (case / "expected_map.json").write_text(
        json.dumps(result["mapping"], indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def main() -> int:
    for case in iter_cases():
        regenerate(case)
        print("regenerated", case.name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
