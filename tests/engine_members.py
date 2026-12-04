"""Engine names the mangler never renames (fortressgd/plugin/addons/fortressgd/engine_members.json).

A script refers to the members of the engine class it extends by bare name
(`velocity`, `text`, `play()`), and to global scope by bare name (`OK`,
`smoothstep()`, `KEY_A`, `Label`, `ProjectSettings`). The mangler renames one
global map, so a user declaration with the same name in any other script would
rename those bare uses too and break the script. Every method, property, signal,
constant and enum value of every engine class, every global function, constant,
enum value and singleton, and every class name is therefore reserved, for each
supported Godot version.

Add a Godot version's names (the list only grows) and review the diff:

    godot --headless --dump-extension-api      # writes extension_api.json
    python3 tests/engine_members.py extension_api.json

Without a Godot binary for a version, its class reference XML (doc/classes,
modules/*/doc_classes, platform/*/doc_classes of the source tree at the release
tag) gives nearly the same list; a few undocumented storage properties are
missing from it, which CI's check against the real binary reports:

    python3 tests/engine_members.py --docs 4.7.2 path/to/godot-source

CI's Godot job checks that the list covers the API of each Godot it runs
(tests/test_scene_rewrite.py).
"""

from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENGINE_MEMBERS = ROOT / "fortressgd" / "plugin" / "addons" / "fortressgd" / "engine_members.json"


def api_member_names(extension_api: dict) -> set[str]:
    names: set[str] = set()
    for key in ("global_constants", "utility_functions", "singletons", "classes", "builtin_classes", "native_structures"):
        for item in extension_api.get(key) or []:
            names.add(item["name"])
    for enum in extension_api.get("global_enums") or []:
        for value in enum.get("values") or []:
            names.add(value["name"])
    for cls in extension_api.get("classes", []):
        for key in ("methods", "properties", "signals", "constants"):
            for member in cls.get(key) or []:
                names.add(member["name"])
        for enum in cls.get("enums") or []:
            for value in enum.get("values") or []:
                names.add(value["name"])
    return names


_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
# Variant types: not classes a script can extend, so their members (x, y, a, r)
# are never bare names in a script.
_BUILTIN_TYPES = frozenset({
    "AABB", "Array", "Basis", "Callable", "Color", "Dictionary", "Nil", "NodePath", "Object",
    "PackedByteArray", "PackedColorArray", "PackedFloat32Array", "PackedFloat64Array",
    "PackedInt32Array", "PackedInt64Array", "PackedStringArray", "PackedVector2Array",
    "PackedVector3Array", "PackedVector4Array", "Plane", "Projection", "Quaternion", "RID",
    "Rect2", "Rect2i", "Signal", "String", "StringName", "Transform2D", "Transform3D",
    "Vector2", "Vector2i", "Vector3", "Vector3i", "Vector4", "Vector4i", "bool", "float", "int",
})


def doc_member_names(source: Path) -> set[str]:
    """Names from a Godot source tree's class reference XML: every class name, the
    members of every class (Object's too; not those of Variant types), and the
    global scope pages (@GlobalScope, @GDScript)."""
    names: set[str] = set()
    files = list(source.glob("doc/classes/*.xml"))
    files += list(source.glob("modules/*/doc_classes/*.xml")) + list(source.glob("platform/*/doc_classes/*.xml"))
    # @GDScript's page lives with the GDScript module.
    files += list(source.glob("modules/gdscript/doc_classes/*.xml"))
    files = sorted(set(files))
    for path in files:
        root = ET.parse(path).getroot()
        cls = root.get("name", "")
        if _IDENT.match(cls):
            names.add(cls)
        if cls in _BUILTIN_TYPES and cls != "Object":
            continue
        for tag in ("methods/method", "members/member", "signals/signal", "constants/constant"):
            for element in root.findall(tag):
                for value in (element.get("name"), element.get("setter"), element.get("getter")):
                    if value and _IDENT.match(value):
                        names.add(value)
    return names


def merge(paths: list[Path], docs: list[tuple[str, Path]] = ()) -> None:
    data = json.loads(ENGINE_MEMBERS.read_text(encoding="utf-8")) if ENGINE_MEMBERS.is_file() else {}
    names = set(data.get("names", []))
    versions = set(data.get("godot", []))
    for path in paths:
        api = json.loads(path.read_text(encoding="utf-8"))
        header = api["header"]
        versions.add("{0}.{1}.{2}".format(header["version_major"], header["version_minor"], header["version_patch"]))
        names |= api_member_names(api)
    for version, source in docs:
        versions.add("{0} (class reference)".format(version))
        names |= doc_member_names(source)
    out = {"godot": sorted(versions), "names": sorted(names)}
    text = json.dumps(out, indent=0, ensure_ascii=True)
    ENGINE_MEMBERS.write_text(text + "\n", encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.stderr.write(__doc__)
        raise SystemExit(2)
    if sys.argv[1] == "--docs" and len(sys.argv) == 4:
        merge([], [(sys.argv[2], Path(sys.argv[3]))])
    else:
        merge([Path(p) for p in sys.argv[1:]])
