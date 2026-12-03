"""Golden corpus for the two shader minifiers (fortressgd/core/shader_minify.py
and fortressgd/plugin/addons/fortressgd/shader_minify.gd).

Each input is a ``*.gdshader`` or ``*.gdshaderinc`` file in this folder. Next to
it is ``<input>.expected`` (the minified text) or ``<input>.error`` (the error
message, for inputs that must fail). Regenerate them from the Python minifier
deliberately and review the diff:

    python3 tests/shader_corpus/regen.py
"""

from __future__ import annotations

import sys
from pathlib import Path

CORPUS = Path(__file__).resolve().parent
ROOT = CORPUS.parents[1]


def iter_inputs() -> list[Path]:
    return sorted(p for p in CORPUS.iterdir() if p.suffix in (".gdshader", ".gdshaderinc"))


def run_python(path: Path) -> dict:
    """{"ok": True, "text": ...} or {"ok": False, "error": ...}, the shape the
    GDScript harness prints."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from fortressgd.core.shader_minify import ShaderMinifyError, minify_shader

    try:
        return {"ok": True, "text": minify_shader(path.read_bytes().decode("utf-8"))}
    except ShaderMinifyError as exc:
        return {"ok": False, "error": str(exc)}


def expected(path: Path) -> dict:
    error = path.with_name(path.name + ".error")
    if error.is_file():
        return {"ok": False, "error": error.read_bytes().decode("utf-8")}
    return {"ok": True, "text": path.with_name(path.name + ".expected").read_bytes().decode("utf-8")}


def main() -> int:
    for path in iter_inputs():
        for stale in (path.with_name(path.name + ".expected"), path.with_name(path.name + ".error")):
            if stale.exists():
                stale.unlink()
        result = run_python(path)
        if result["ok"]:
            path.with_name(path.name + ".expected").write_bytes(result["text"].encode("utf-8"))
        else:
            path.with_name(path.name + ".error").write_bytes(result["error"].encode("utf-8"))
        print("{0}: {1}".format(path.name, "ok" if result["ok"] else result["error"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
