"""Scene rewrite table (#34, DESIGN.md §9.2): rename scene-referenced names too.

Without it the mangler keeps every name that appears anywhere in a text scene,
text resource or project.godot (``collect_resource_reference_names``). With
``[production].rewrite_scenes`` it renames those names as well and rewrites the
resources to match, in the same export pass, but only where the reference can be
followed to a script that declares the name:

- a property set on a node or resource whose script (its own, or the root
  script of the scene it instances) declares it: ``@export`` values;
- the ``signal`` and ``method`` of a ``[connection]`` whose ``from`` / ``to``
  node has such a script: editor-connected signals;
- the first subname of an animation track path, and the ``method`` of a method
  track, when the AnimationPlayer (or other AnimationMixer) that plays the
  animation is in the same scene and the track's node has such a script;
- autoload names in ``project.godot``'s ``[autoload]`` section.

Any other identifier in a resource (a node name, a string value, a key on a node
without a user script, a track in an animation that lives in its own file, a
built-in script's source) keeps that name out of the rename map, as before. Text
in a binary ``.scn`` / ``.res`` is scanned the same way, and a compressed one
fails the export: a missed reference breaks the game, an extra unrenamed name
only shows it.

The rename map stays global, as in ``mangle_scripts``: a name is renamed
everywhere or nowhere, so a reference that resolves to a script declaring the
name can be renamed without knowing which script the engine will call.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Iterable

from fortressgd.core.mangle import (
    ADDONS_DIR,
    BINARY_RESOURCE_SUFFIXES,
    PLUGIN_ADDON,
    TEXT_RESOURCE_NAMES,
    TEXT_RESOURCE_SUFFIXES,
    MangleError,
    _iter_project_files,
    _under,
    reserved_names,
    tokenize,
)

_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_WORD_BYTES = re.compile(rb"[A-Za-z_][A-Za-z0-9_]*")
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_ESCAPE = re.compile(r"\\(?:u[0-9a-fA-F]{4}|U[0-9a-fA-F]{6}|.)", re.S)
_TRACK_KEY = re.compile(r"tracks/(\d+)/(path|type|keys)\Z")
_DECL = frozenset({"var", "const", "signal", "func", "enum"})
# Strings Godot itself writes into a packed (binary) scene or resource, and into
# project.binary, that are not in the text it was converted from. With the scene
# rewrite on they stay unrenamed, so the packed-resource check (verify) never
# mistakes them for a leaked name.
GODOT_FORMAT_NAMES = frozenset(
    {
        "_bundled", "base_scene", "conn_count", "conns", "editable_instances", "id_paths",
        "local", "names", "node_count", "node_ids", "node_paths", "nodes", "res",
        "resource_local_to_scene", "resource_name", "resource_path", "script", "uid",
        "variants", "version",
    }
)
FORMAT_REASON = "(Godot's packed scene format)"
# A binary resource's text can only be scanned uncompressed (RSRC). RSCC is the
# compressed container; its strings are not readable without decompressing.
RSRC_MAGIC = b"RSRC"
RSCC_MAGIC = b"RSCC"


class ResourceParseError(ValueError):
    pass


# --- Godot text resources (VariantParser syntax) ------------------------------


@dataclass(frozen=True)
class RTok:
    kind: str  # "str", "ident", "num", "punct"
    text: str  # for "str": the content between the quotes, still escaped
    start: int  # absolute offset of the first character (prefix and quote included)
    end: int
    prefix: str = ""  # "&" StringName, "^" NodePath, "" String
    content_start: int = 0  # for "str": offset of the first content character

    def value_is(self, value: str) -> bool:
        return self.kind == "punct" and self.text == value


@dataclass
class Prop:
    key: str
    key_start: int
    key_end: int
    quoted_key: bool
    value: list[RTok]


@dataclass
class Section:
    tag: str
    attrs: dict[str, list[RTok]]
    attr_values: list[RTok]  # the tokens of every attribute value
    props: list[Prop] = field(default_factory=list)

    def attr_str(self, name: str) -> str | None:
        toks = self.attrs.get(name)
        if toks and len(toks) == 1 and toks[0].kind == "str":
            return unescape(toks[0].text)
        return None

    def prop(self, key: str) -> Prop | None:
        for prop in self.props:
            if prop.key == key:
                return prop
        return None


def unescape(text: str) -> str:
    out: list[str] = []
    i = 0
    simple = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "a": "\a", "v": "\v"}
    while i < len(text):
        ch = text[i]
        if ch != "\\" or i + 1 >= len(text):
            out.append(ch)
            i += 1
            continue
        nxt = text[i + 1]
        if nxt in simple:
            out.append(simple[nxt])
            i += 2
        elif nxt in "uU":
            width = 4 if nxt == "u" else 6
            digits = text[i + 2 : i + 2 + width]
            try:
                out.append(chr(int(digits, 16)))
                i += 2 + width
            except ValueError:
                out.append(nxt)
                i += 2
        else:
            out.append(nxt)
            i += 2
    return "".join(out)


def string_words(text: str) -> set[str]:
    """Every identifier-shaped word of a string token's content, escaped or not.

    Broad on purpose: ``"Press\\njump"`` yields Press, njump and jump.
    """
    words = set(_WORD.findall(text))
    words.update(_WORD.findall(_ESCAPE.sub(" ", text)))
    words.update(_WORD.findall(unescape(text)))
    return words


def _read_string(text: str, i: int) -> int:
    """Index just after the closing quote of the string whose quote is at i."""
    n = len(text)
    j = i + 1
    while j < n:
        ch = text[j]
        if ch == "\\":
            j += 2
            continue
        if ch == '"':
            return j + 1
        j += 1
    raise ResourceParseError("unterminated string at offset {0}".format(i))


def parse_resource_text(text: str) -> list[Section]:
    """Sections of a .tscn / .tres / project.godot, with every token's offset.

    Properties before the first header (``config_version=5`` in project.godot)
    go in a section with tag "". Values are kept as flat token lists; the
    analysis only needs strings, identifiers and their brackets.
    """
    sections: list[Section] = [Section(tag="", attrs={}, attr_values=[])]
    n = len(text)
    i = 0

    def skip_blank(pos: int) -> int:
        while pos < n:
            ch = text[pos]
            if ch in " \t\r\n﻿":
                pos += 1
            elif ch == ";":
                while pos < n and text[pos] != "\n":
                    pos += 1
            else:
                break
        return pos

    def read_tokens(pos: int, *, header: bool) -> tuple[list[RTok], int]:
        """Tokens of one value (or one header) starting at pos."""
        toks: list[RTok] = []
        depth = 1 if header else 0
        while pos < n:
            ch = text[pos]
            if ch == "\n" and depth == 0 and toks:
                return toks, pos
            if ch in " \t\r\n":
                pos += 1
                continue
            if ch == ";" and depth == 0 and not header:
                while pos < n and text[pos] != "\n":
                    pos += 1
                continue
            prefix = ""
            if ch in "&^" and pos + 1 < n and text[pos + 1] == '"':
                prefix = ch
                pos += 1
                ch = '"'
            if ch == '"':
                end = _read_string(text, pos)
                toks.append(
                    RTok("str", text[pos + 1 : end - 1], pos - len(prefix), end, prefix, pos + 1)
                )
                pos = end
                continue
            if (ch.isascii() and ch.isalpha()) or ch == "_":
                m = _WORD.match(text, pos)
                assert m is not None
                toks.append(RTok("ident", m.group(0), pos, m.end()))
                pos = m.end()
                continue
            if ch.isdigit() or (ch in "-+." and pos + 1 < n and (text[pos + 1].isdigit() or text[pos + 1] == ".")):
                j = pos + 1
                while j < n and (text[j].isalnum() or text[j] in "._+-"):
                    if text[j] in "+-" and text[j - 1] not in "eE":
                        break
                    j += 1
                toks.append(RTok("num", text[pos:j], pos, j))
                pos = j
                continue
            toks.append(RTok("punct", ch, pos, pos + 1))
            pos += 1
            if ch in "[({":
                depth += 1
            elif ch in "])}":
                depth -= 1
                if depth < 0:
                    raise ResourceParseError("unbalanced {0!r} at offset {1}".format(ch, pos - 1))
                if header and depth == 0:
                    return toks[:-1], pos
        if header or depth:
            raise ResourceParseError("unterminated {0} at end of file".format("header" if header else "value"))
        return toks, pos

    while True:
        i = skip_blank(i)
        if i >= n:
            break
        if text[i] == "[":
            toks, i = read_tokens(i + 1, header=True)
            if not toks or toks[0].kind != "ident":
                raise ResourceParseError("section header without a tag at offset {0}".format(i))
            attrs: dict[str, list[RTok]] = {}
            values: list[RTok] = []
            current: str | None = None
            k = 1
            while k < len(toks):
                tok = toks[k]
                nxt = toks[k + 1] if k + 1 < len(toks) else None
                level = sum(1 for t in toks[1:k] if t.value_is("(") or t.value_is("[") or t.value_is("{")) - sum(
                    1 for t in toks[1:k] if t.value_is(")") or t.value_is("]") or t.value_is("}")
                )
                if level == 0 and tok.kind == "ident" and nxt is not None and nxt.value_is("="):
                    # An attribute name and its '=' are structure, not data.
                    current = tok.text
                    attrs[current] = []
                    k += 2
                    continue
                if current is None:
                    raise ResourceParseError("malformed section header at offset {0}".format(tok.start))
                attrs[current].append(tok)
                values.append(tok)
                k += 1
            sections.append(Section(tag=toks[0].text, attrs=attrs, attr_values=values))
            continue
        # key = value. The key runs to the '=' on its line; it may be quoted.
        if text[i] == '"':
            end = _read_string(text, i)
            key, key_start, key_end, quoted = unescape(text[i + 1 : end - 1]), i, end, True
            j = end
        else:
            j = i
            while j < n and text[j] not in "=\n":
                j += 1
            raw = text[i:j].rstrip()
            key, key_start, key_end, quoted = raw, i, i + len(raw), False
        j = skip_inline(text, j)
        if j >= n or text[j] != "=":
            raise ResourceParseError("expected '=' after {0!r} at offset {1}".format(text[i:j][:40], i))
        value, i = read_tokens(j + 1, header=False)
        sections[-1].props.append(Prop(key, key_start, key_end, quoted, value))
    return sections


def skip_inline(text: str, pos: int) -> int:
    while pos < len(text) and text[pos] in " \t":
        pos += 1
    return pos


def _call_arg(toks: list[RTok], name: str) -> str | None:
    """The string argument of ``Name("x")`` when toks is exactly that call."""
    if (
        len(toks) == 4
        and toks[0].kind == "ident"
        and toks[0].text == name
        and toks[1].value_is("(")
        and toks[2].kind == "str"
        and toks[3].value_is(")")
    ):
        return unescape(toks[2].text)
    return None


def _calls(toks: list[RTok], name: str) -> list[str]:
    """Every string argument of ``Name("x")`` anywhere in toks."""
    out = []
    for k in range(len(toks) - 3):
        if toks[k].kind == "ident" and toks[k].text == name and toks[k + 1].value_is("(") and toks[k + 2].kind == "str" and toks[k + 3].value_is(")"):
            out.append(unescape(toks[k + 2].text))
    return out


def _nodepath_token(toks: list[RTok]) -> RTok | None:
    """The string of a value that is exactly ``NodePath("…")`` or ``^"…"``."""
    if len(toks) == 1 and toks[0].kind == "str" and toks[0].prefix == "^":
        return toks[0]
    if _call_arg(toks, "NodePath") is not None:
        return toks[2]
    return None


# --- scripts ------------------------------------------------------------------


def script_declarations(source: str) -> tuple[set[str], tuple[str, str] | None, str | None]:
    """(top-level member names, parent, class_name) of a GDScript source.

    Members: ``var`` / ``const`` / ``signal`` / ``func`` / ``enum`` names declared
    on an unindented line, after any annotations and ``static``. The parent is
    ``("path", "res://…")`` or ``("class", Name)`` from ``extends``, or
    ``("unknown", …)`` for an inner class (``extends "a.gd".Inner``).
    """
    tokens = tokenize(source)
    lines: list[list] = [[]]
    depth = 0
    for tok in tokens:
        if tok.kind == "punct" and tok.value in "([{":
            depth += 1
        elif tok.kind == "punct" and tok.value in ")]}":
            depth = max(0, depth - 1)
        if tok.kind == "newline" and depth == 0:
            lines.append([])
            continue
        lines[-1].append(tok)
    members: set[str] = set()
    parent: tuple[str, str] | None = None
    class_name: str | None = None
    for line in lines:
        if not line or line[0].kind == "space":
            continue  # blank or indented
        code = [tok for tok in line if tok.kind not in ("space", "newline", "comment")]
        k = 0
        while k < len(code):
            tok = code[k]
            if tok.kind == "annotation":
                k += 1
                if k < len(code) and code[k].kind == "punct" and code[k].value == "(":
                    level = 0
                    while k < len(code):
                        if code[k].kind == "punct" and code[k].value == "(":
                            level += 1
                        elif code[k].kind == "punct" and code[k].value == ")":
                            level -= 1
                            if level == 0:
                                k += 1
                                break
                        k += 1
                continue
            if tok.kind == "ident" and tok.value == "static":
                k += 1
                continue
            break
        while k < len(code):
            tok = code[k]
            nxt = code[k + 1] if k + 1 < len(code) else None
            after = code[k + 2] if k + 2 < len(code) else None
            dotted = after is not None and after.kind == "punct" and after.value == "."
            if tok.kind == "ident" and tok.value in _DECL and nxt is not None and nxt.kind == "ident":
                members.add(nxt.value)
                break
            if tok.kind == "ident" and tok.value == "class_name" and nxt is not None and nxt.kind == "ident":
                class_name = nxt.value
                k += 2
                continue
            if tok.kind == "ident" and tok.value == "extends" and nxt is not None:
                if nxt.kind == "string":
                    raw = nxt.value.strip("'\"")
                    parent = ("unknown", raw) if dotted else ("path", raw)
                elif nxt.kind == "ident":
                    parent = ("unknown", nxt.value) if dotted else ("class", nxt.value)
                break
            break
    return members, parent, class_name


# --- the plan -----------------------------------------------------------------


@dataclass
class ScenePlan:
    """What the resources allow: names to keep, autoloads, and where to rename."""

    # name -> project-relative files with a reference the rewrite cannot follow
    excluded: dict[str, set[str]] = field(default_factory=dict)
    autoloads: set[str] = field(default_factory=set)
    # project-relative file -> (start, end, name) spans to rename when mapped
    occurrences: dict[str, list[tuple[int, int, str]]] = field(default_factory=dict)
    # project-relative file -> (raw bytes, decoded text without BOM, had BOM)
    texts: dict[str, tuple[bytes, str, bool]] = field(default_factory=dict)

    def exclude(self, names: Iterable[str], rel: str) -> None:
        for name in names:
            self.excluded.setdefault(name, set()).add(rel)

    def excluded_names(self) -> set[str]:
        return set(self.excluded)

    def rewrite(self, mapping: dict[str, str]) -> dict[str, tuple[bytes, bytes]]:
        """{rel: (original bytes, rewritten bytes)} for each resource that changes."""
        out: dict[str, tuple[bytes, bytes]] = {}
        for rel, spans in self.occurrences.items():
            raw, text, bom = self.texts[rel]
            pieces: list[str] = []
            last = 0
            changed = False
            for start, end, name in sorted(set(spans)):
                new = mapping.get(name)
                if new is None:
                    continue
                if start < last:
                    raise MangleError("overlapping rename spans in {0}".format(rel))
                pieces.append(text[last:start])
                pieces.append(new)
                last = end
                changed = True
            if not changed:
                continue
            pieces.append(text[last:])
            data = "".join(pieces).encode("utf-8")
            out[rel] = (raw, (b"\xef\xbb\xbf" if bom else b"") + data)
        return out


class _Project:
    """Lazily parsed scenes and scripts of one project."""

    def __init__(self, root: Path, scripts: dict[str, str]) -> None:
        self.root = root
        self.scripts = dict(scripts)  # rel -> source, game and addon scripts
        self._decls: dict[str, tuple[set[str], tuple[str, str] | None, str | None]] = {}
        self._members: dict[str, frozenset[str]] = {}
        self._scenes: dict[str, list[Section] | None] = {}
        self.class_paths: dict[str, str] = {}
        for rel, source in self.scripts.items():
            cls = self.declarations(rel)[2]
            if cls:
                self.class_paths[cls] = rel

    def declarations(self, rel: str):
        if rel not in self._decls:
            self._decls[rel] = script_declarations(self.scripts[rel])
        return self._decls[rel]

    def members(self, rel: str | None, seen: frozenset[str] = frozenset()) -> frozenset[str]:
        """Members a script declares, with those of its user-script parents."""
        if rel is None or rel not in self.scripts or rel in seen:
            return frozenset()
        if rel in self._members:
            return self._members[rel]
        own, parent, _cls = self.declarations(rel)
        names = set(own)
        if parent is not None:
            kind, value = parent
            parent_rel = None
            if kind == "path":
                parent_rel = _res_rel(value)
            elif kind == "class":
                parent_rel = self.class_paths.get(value)
            names |= self.members(parent_rel, seen | {rel})
        result = frozenset(names)
        self._members[rel] = result
        return result

    def scene(self, rel: str | None) -> list[Section] | None:
        if rel is None or not rel.endswith(".tscn"):
            return None
        if rel not in self._scenes:
            path = self.root / rel
            try:
                self._scenes[rel] = parse_resource_text(_decode(path.read_bytes(), rel)[0])
            except (OSError, ResourceParseError, MangleError):
                self._scenes[rel] = None
        return self._scenes[rel]


def _res_rel(path: str | None) -> str | None:
    if not path or not path.startswith("res://"):
        return None
    rel = path[len("res://") :]
    parts = PurePosixPath(rel).parts
    if ".." in parts:
        return None
    return "/".join(parts)


def _decode(raw: bytes, rel: str) -> tuple[str, bool]:
    bom = raw.startswith(b"\xef\xbb\xbf")
    try:
        return raw[3 if bom else 0 :].decode("utf-8"), bom
    except UnicodeDecodeError as exc:
        raise MangleError("cannot rewrite {0}: not UTF-8 ({1})".format(rel, exc))


@dataclass
class _Node:
    path: tuple[str, ...]  # segments from the scene root; () is the root
    section: Section
    instance: str | None  # project-relative scene it instances
    defined: bool  # has a type or instance: a node this file creates


def _ext_paths(sections: list[Section]) -> dict[str, str]:
    out = {}
    for sec in sections:
        if sec.tag == "ext_resource":
            rid, path = sec.attr_str("id"), sec.attr_str("path")
            if rid is not None and path is not None:
                out[rid] = path
    return out


def _split_path(text: str) -> tuple[str, ...] | None:
    """Node path segments; None for an absolute path."""
    if text.startswith("/"):
        return None
    out: list[str] = []
    for seg in text.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if not out:
                return None
            out.pop()
            continue
        out.append(seg)
    return tuple(out)


def _join(base: tuple[str, ...], rel: str) -> tuple[str, ...] | None:
    if rel.startswith("/"):
        return None
    out = list(base)
    for seg in rel.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if not out:
                return None
            out.pop()
            continue
        out.append(seg)
    return tuple(out)


def _scene_nodes(sections: list[Section]) -> dict[tuple[str, ...], _Node]:
    ext = _ext_paths(sections)
    nodes: dict[tuple[str, ...], _Node] = {}
    for sec in sections:
        if sec.tag != "node":
            continue
        name = sec.attr_str("name")
        parent = sec.attr_str("parent")
        if name is None:
            continue
        if parent is None:
            path: tuple[str, ...] | None = ()
        else:
            base = _split_path(parent)
            path = None if base is None else base + (name,)
        if path is None:
            continue
        inst_toks = sec.attrs.get("instance") or []
        inst_id = _call_arg(inst_toks, "ExtResource")
        instance = _res_rel(ext.get(inst_id)) if inst_id is not None else None
        defined = "type" in sec.attrs or bool(inst_toks)
        nodes[path] = _Node(path, sec, instance, defined)
    return nodes


class _Resolver:
    def __init__(self, project: _Project) -> None:
        self.project = project

    def script_of_section(self, sections: list[Section], sec: Section) -> tuple[bool, str | None]:
        """(has a script property, project-relative .gd it names or None)."""
        prop = sec.prop("script")
        if prop is None:
            return False, None
        ext_id = _call_arg(prop.value, "ExtResource")
        if ext_id is None:
            return True, None  # null, or a built-in SubResource script
        path = _ext_paths(sections).get(ext_id)
        rel = _res_rel(path)
        if rel is None or not rel.endswith(".gd"):
            return True, None
        return True, rel

    def node_members(self, scene_rel: str, path: tuple[str, ...] | None, depth: int = 0) -> frozenset[str]:
        """Members declared by the script on the node at path in scene_rel."""
        if path is None or depth > 32:
            return frozenset()
        sections = self.project.scene(scene_rel)
        if sections is None:
            return frozenset()
        nodes = _scene_nodes(sections)
        node = nodes.get(path)
        if node is not None:
            has_script, rel = self.script_of_section(sections, node.section)
            if has_script:
                return self.project.members(rel)
            if node.instance is not None:
                return self.node_members(node.instance, (), depth + 1)
            if node.defined:
                return frozenset()
        # Not created here: an override of a node inside an instanced scene.
        for cut in range(len(path), -1, -1):
            owner = nodes.get(path[:cut])
            if owner is not None and owner.instance is not None and cut < len(path):
                return self.node_members(owner.instance, path[cut:], depth + 1)
        return frozenset()


def _exclude_tokens(plan: ScenePlan, toks: Iterable[RTok], rel: str, skip: Iterable[RTok] = ()) -> None:
    skipped = {id(t) for t in skip}
    for tok in toks:
        if id(tok) in skipped:
            continue
        if tok.kind == "str":
            plan.exclude(string_words(tok.text), rel)
        elif tok.kind == "ident":
            plan.exclude([tok.text], rel)


def _string_spans(tok: RTok) -> list[tuple[int, int, str]] | None:
    """(start, end, piece) of each ':'-separated piece of a string token, or None
    when the string holds an escape (offsets would not map to text)."""
    if "\\" in tok.text:
        return None
    out = []
    pos = tok.content_start
    for piece in tok.text.split(":"):
        out.append((pos, pos + len(piece), piece))
        pos += len(piece) + 1
    return out


def _analyze_scene(plan: ScenePlan, rel: str, sections: list[Section], resolver: _Resolver, is_scene: bool) -> None:
    """Followable spans go to plan.occurrences; every other identifier is excluded."""
    occ = plan.occurrences.setdefault(rel, [])
    nodes = _scene_nodes(sections) if is_scene else {}
    node_by_section = {id(n.section): n for n in nodes.values()}
    sub_by_id: dict[str, Section] = {}
    for sec in sections:
        if sec.tag == "sub_resource":
            sid = sec.attr_str("id")
            if sid is not None:
                sub_by_id[sid] = sec

    def members_at(path: tuple[str, ...] | None) -> frozenset[str]:
        if not is_scene or path is None:
            return frozenset()
        return resolver.node_members(rel, path)

    # Animations owned by a mixer in this scene: animation sub_resource id ->
    # [(mixer node path, root_node)].
    owners: dict[str, list[tuple[tuple[str, ...], str]]] = {}
    for node in nodes.values():
        # `libraries = {&"": SubResource(...)}`, or one `libraries/<name> =
        # SubResource(...)` key per library, as Godot 4.6 saves a new scene.
        library_props = [p for p in node.section.props if p.key == "libraries" or p.key.startswith("libraries/")]
        if not library_props:
            continue
        root_prop = node.section.prop("root_node")
        root_node = ".."
        if root_prop is not None:
            tok = _nodepath_token(root_prop.value)
            root_node = unescape(tok.text) if tok is not None else "\0"
        for lib_id in [i for p in library_props for i in _calls(p.value, "SubResource")]:
            lib = sub_by_id.get(lib_id)
            data = lib.prop("_data") if lib is not None else None
            if data is None:
                continue
            for anim_id in _calls(data.value, "SubResource"):
                owners.setdefault(anim_id, []).append((node.path, root_node))

    def track_targets(anim_id: str | None, node_part: str) -> list[tuple[str, ...] | None]:
        targets: list[tuple[str, ...] | None] = []
        for mixer_path, root_node in owners.get(anim_id or "", []):
            base = None if root_node == "\0" else _join(mixer_path, root_node)
            targets.append(None if base is None else _join(base, node_part))
        return targets

    for sec in sections:
        script_members: frozenset[str] = frozenset()
        if sec.tag in ("node", "resource", "sub_resource"):
            has_script, script_rel = resolver.script_of_section(sections, sec)
            if has_script:
                script_members = resolver.project.members(script_rel)
            elif sec.tag == "node":
                node = node_by_section.get(id(sec))
                script_members = members_at(node.path) if node is not None else frozenset()
        header_skip: list[RTok] = []
        if sec.tag == "node":
            # node_paths lists the node's properties that hold NodePaths (typed
            # @export var target: Node): the same names as its property keys.
            for tok in sec.attrs.get("node_paths") or []:
                if tok.kind == "str" and _IDENT.match(tok.text) and tok.text in script_members:
                    occ.append((tok.content_start, tok.end - 1, tok.text))
                    header_skip.append(tok)
        if sec.tag == "connection" and is_scene:
            src = sec.attr_str("from")
            dst = sec.attr_str("to")
            src_members = members_at(_split_path(src) if src is not None else None)
            dst_members = members_at(_split_path(dst) if dst is not None else None)
            for attr, known in (("signal", src_members), ("method", dst_members)):
                toks = sec.attrs.get(attr) or []
                if len(toks) == 1 and toks[0].kind == "str":
                    name = toks[0].text
                    if _IDENT.match(name) and name in known:
                        occ.append((toks[0].content_start, toks[0].end - 1, name))
                        header_skip.append(toks[0])
        # Header tags and attribute names are structure; attribute values are not.
        _exclude_tokens(plan, sec.attr_values, rel, header_skip)

        anim_id = sec.attr_str("id") if sec.tag == "sub_resource" and sec.attr_str("type") == "Animation" else None
        track_types: dict[str, str] = {}
        track_paths: dict[str, tuple[str, list[tuple[str, ...] | None]]] = {}
        if anim_id is not None:
            for prop in sec.props:
                m = _TRACK_KEY.match(prop.key)
                if m and m.group(2) == "type" and len(prop.value) == 1 and prop.value[0].kind == "str":
                    track_types[m.group(1)] = prop.value[0].text
                if m and m.group(2) == "path":
                    tok = _nodepath_token(prop.value)
                    if tok is not None:
                        node_part = unescape(tok.text).split(":", 1)[0]
                        track_paths[m.group(1)] = (node_part, track_targets(anim_id, node_part))

        # Only the root project.godot is the project's; Godot ignores others.
        is_project = rel == "project.godot"
        if is_project:
            # project.binary keys are "<section>/<key>": section names ship too.
            plan.exclude(_WORD.findall(sec.tag), rel)
        in_autoload = sec.tag == "autoload" and is_project
        for prop in sec.props:
            value_skip: list[RTok] = []
            key_followed = False
            if in_autoload and not prop.quoted_key and _IDENT.match(prop.key):
                plan.autoloads.add(prop.key)
                occ.append((prop.key_start, prop.key_end, prop.key))
                key_followed = True
            elif not prop.quoted_key and _IDENT.match(prop.key) and prop.key in script_members:
                occ.append((prop.key_start, prop.key_end, prop.key))
                key_followed = True
            m = _TRACK_KEY.match(prop.key) if anim_id is not None else None
            if m and m.group(2) == "path":
                tok = _nodepath_token(prop.value)
                spans = _string_spans(tok) if tok is not None else None
                node_part, targets = track_paths.get(m.group(1), ("", []))
                if spans is not None and len(spans) >= 2 and targets and all(t is not None for t in targets):
                    start, end, piece = spans[1]
                    if _IDENT.match(piece) and all(piece in members_at(t) for t in targets):
                        occ.append((start, end, piece))
                        # The node part and later subnames stay excluded.
                        plan.exclude(_WORD.findall(node_part), rel)
                        for _s, _e, rest in spans[2:]:
                            plan.exclude(_WORD.findall(rest), rel)
                        value_skip.append(tok)
            if m and m.group(2) == "keys" and track_types.get(m.group(1)) == "method":
                node_part, targets = track_paths.get(m.group(1), ("", []))
                if targets and all(t is not None for t in targets):
                    known = None
                    for t in targets:
                        here = members_at(t)
                        known = here if known is None else known & here
                    vals = prop.value
                    for k in range(len(vals) - 2):
                        if (
                            vals[k].kind == "str"
                            and vals[k].text == "method"
                            and vals[k + 1].value_is(":")
                            and vals[k + 2].kind == "str"
                            and _IDENT.match(vals[k + 2].text)
                            and vals[k + 2].text in (known or ())
                        ):
                            occ.append((vals[k + 2].content_start, vals[k + 2].end - 1, vals[k + 2].text))
                            value_skip.append(vals[k + 2])
            if not key_followed:
                plan.exclude(_WORD.findall(prop.key), rel)
            _exclude_tokens(plan, prop.value, rel, value_skip)


def binary_resource_words(data: bytes) -> set[str] | None:
    """Identifier-shaped words in an uncompressed binary resource; None if compressed.

    Broad on purpose (any byte run, not only the string table): it only keeps
    names out of the rename map.
    """
    if data[:4] == RSCC_MAGIC:
        return None
    return {m.group(0).decode("ascii") for m in _WORD_BYTES.finditer(data)}


def plan_scene_rewrite(root: Path, scripts: dict[str, str]) -> ScenePlan:
    """Scan the project's resources for #34. ``scripts``: rel -> source of every
    .gd (game and addon) the project holds."""
    root = Path(root).resolve()
    project = _Project(root, scripts)
    resolver = _Resolver(project)
    plan = ScenePlan()
    errors: list[str] = []

    def wanted(rel: str) -> bool:
        if _under(rel, PLUGIN_ADDON):
            return False
        return rel.endswith(TEXT_RESOURCE_SUFFIXES) or rel.split("/")[-1] in TEXT_RESOURCE_NAMES

    for path, rel in _iter_project_files(root, wanted):
        raw = path.read_bytes()
        text, bom = _decode(raw, rel)
        try:
            sections = parse_resource_text(text)
        except ResourceParseError as exc:
            errors.append("cannot parse {0}: {1}".format(rel, exc))
            continue
        plan.texts[rel] = (raw, text, bom)
        _analyze_scene(plan, rel, sections, resolver, is_scene=rel.endswith(".tscn"))

    for path, rel in _iter_project_files(root, lambda r: r.endswith(BINARY_RESOURCE_SUFFIXES) and not _under(r, PLUGIN_ADDON)):
        words = binary_resource_words(path.read_bytes())
        if words is None:
            errors.append(
                "cannot scan compressed binary resource {0} for scene references; save it as "
                "text (.tscn/.tres), or turn off Editor Settings > filesystem/on_save/"
                "compress_binary_resources and save it again (addon files too), or turn off "
                "rewrite_scenes".format(rel)
            )
            continue
        plan.exclude(words, rel)

    if errors:
        raise MangleError("; ".join(errors))
    plan.exclude(GODOT_FORMAT_NAMES, FORMAT_REASON)
    # Node paths in scripts ($"/root/GameState", $Hud/Score, %Menu) name nodes,
    # and autoloads by their node name: the rewrite does not follow them.
    for rel, source in sorted(scripts.items()):
        for tok in tokenize(source):
            if tok.kind == "nodepath":
                plan.exclude(_WORD.findall(tok.value[1:]), rel)
    reserved = reserved_names()
    plan.autoloads -= reserved
    for rel in list(plan.occurrences):
        if not plan.occurrences[rel]:
            del plan.occurrences[rel]
    return plan


def mangle_with_scenes(
    root: Path,
    sources: dict[str, str],
    *,
    mangle_key: str,
    exclude: Iterable[str] = frozenset(),
) -> tuple[dict[str, str], dict[str, str], dict[str, tuple[bytes, bytes]]]:
    """``mangle_scripts`` with the scene rewrite (#34).

    ``sources``: the game scripts to mangle (rel -> text, as for mangle_scripts);
    ``exclude``: names kept for reasons outside resources (addon scripts).
    Returns (mangled sources, identifier map, {resource rel: (original bytes,
    rewritten bytes)}). Nothing is written.
    """
    from fortressgd.core.mangle import mangle_scripts

    plan = plan_scene_rewrite(root, project_scripts(root))
    mangled, mapping = mangle_scripts(
        sources,
        mangle_key=mangle_key,
        rename=True,
        exclude=plan.excluded_names() | set(exclude),
        include_exports=True,
        extra=plan.autoloads,
    )
    return mangled, mapping, plan.rewrite(mapping)


def project_scripts(root: Path) -> dict[str, str]:
    """rel -> source of every .gd under root, addons included (FortressGD's own skipped)."""
    out = {}

    def wanted(rel: str) -> bool:
        return rel.endswith(".gd") and not _under(rel, PLUGIN_ADDON)

    for path, rel in _iter_project_files(Path(root), wanted):
        out[rel] = path.read_text(encoding="utf-8", errors="replace")
    return out


# --- checking packed resources ------------------------------------------------

# Packed files whose contents are scenes and resources (text or converted to binary).
PACKED_RESOURCE_SUFFIXES = (".scn", ".res", ".tscn", ".tres")
PACKED_PROJECT_FILES = ("project.binary", "project.godot")


def _bare(path: str) -> str:
    return path[len("res://") :] if path.startswith("res://") else path


def _rsrc_leaks(data: bytes, names: list[str]) -> list[str]:
    """The names that occur as a whole identifier inside a length-prefixed,
    NUL-terminated string of a binary resource (save_unicode_string). One regex
    pass over the data; each hit is checked against the u32 length before it."""
    wanted = {n.encode("ascii") for n in names if n.isascii()}
    if not wanted:
        return []

    def compile_for(words: set[bytes]) -> re.Pattern[bytes]:
        alternation = b"|".join(re.escape(w) for w in sorted(words, key=len, reverse=True))
        return re.compile(rb"(?<![A-Za-z0-9_])(?:" + alternation + rb")(?![A-Za-z0-9_])")

    pattern = compile_for(wanted)
    found: set[bytes] = set()
    pos = 0
    while True:
        m = pattern.search(data, pos)
        if m is None:
            break
        pos = m.start() + 1
        word = m.group(0)
        nul = data.find(b"\0", m.end())
        if nul < 0:
            break
        # The string holds no NUL, so it starts just after the last NUL before the
        # hit, or a few bytes later when the length's high bytes are not zero.
        prev = data.rfind(b"\0", 0, m.start())
        for s in range(prev + 1, min(prev + 5, m.start() + 1)):
            if s >= 4 and (struct.unpack_from("<I", data, s - 4)[0] & 0x7FFFFFFF) == nul - s + 1:
                found.add(word)
                if found == wanted:
                    return sorted(w.decode("ascii") for w in found)
                pattern = compile_for(wanted - found)
                break
    return sorted(w.decode("ascii") for w in found)


def _is_word_byte(b: int) -> bool:
    return b == 0x5F or 0x30 <= b <= 0x39 or 0x41 <= b <= 0x5A or 0x61 <= b <= 0x7A


def _ecfg_words(data: bytes) -> set[str]:
    """Words in project.binary's keys and String / PackedStringArray values."""
    words: set[str] = set()
    if data[:4] != b"ECFG" or len(data) < 8:
        return set(_WORD.findall(data.decode("utf-8", "replace")))
    count = struct.unpack_from("<I", data, 4)[0]
    pos = 8
    try:
        for _ in range(count):
            klen = struct.unpack_from("<I", data, pos)[0]
            key = data[pos + 4 : pos + 4 + klen].decode("utf-8", "replace")
            pos += 4 + klen
            words.update(_WORD.findall(key))
            vlen = struct.unpack_from("<I", data, pos)[0]
            value = data[pos + 4 : pos + 4 + vlen]
            pos += 4 + vlen
            if len(value) < 4:
                continue
            vtype = struct.unpack_from("<I", value, 0)[0] & 0xFF
            if vtype in (4, 21):  # String, StringName
                slen = struct.unpack_from("<I", value, 4)[0]
                words.update(_WORD.findall(value[8 : 8 + slen].decode("utf-8", "replace")))
            elif vtype == 34:  # PackedStringArray
                items = struct.unpack_from("<I", value, 4)[0]
                off = 8
                for _ in range(items):
                    slen = struct.unpack_from("<I", value, off)[0]
                    words.update(_WORD.findall(value[off + 4 : off + 4 + slen].decode("utf-8", "replace")))
                    off += 4 + slen + (-slen % 4)
    except struct.error:
        words.update(_WORD.findall(data.decode("latin-1")))
    return words


def leaked_original_names(path: str, body: bytes, originals: Iterable[str]) -> list[str]:
    """Original (pre-mangling) names that still appear in a packed resource body."""
    names = sorted(set(originals) - GODOT_FORMAT_NAMES)
    path = _bare(path)
    if path in PACKED_PROJECT_FILES:
        if path.endswith(".binary"):
            words = _ecfg_words(body)
        else:
            words = resource_text_words(body.decode("utf-8", "replace"))
        return [n for n in names if n in words]
    if body[:4] == RSRC_MAGIC:
        return _rsrc_leaks(body, names)
    if body[:4] == RSCC_MAGIC:
        return ["<compressed resource: cannot check>"]
    return [n for n in names if n in resource_text_words(body.decode("utf-8", "replace"))]


def resource_text_words(text: str) -> set[str]:
    """Words of a text resource outside its structure (tags, attribute names)."""
    try:
        sections = parse_resource_text(text.lstrip("\ufeff"))
    except ResourceParseError:
        return set(_WORD.findall(text))
    words: set[str] = set()
    for sec in sections:
        for tok in sec.attr_values + [t for prop in sec.props for t in prop.value]:
            if tok.kind == "str":
                words |= string_words(tok.text)
            elif tok.kind == "ident":
                words.add(tok.text)
        for prop in sec.props:
            words.update(_WORD.findall(prop.key))
    return words


# Imported assets (a glTF converted to a compressed .scn, meshes, textures): made by
# importers from source files, never from the project's scenes, so they cannot
# hold a rewritten reference. Converted project scenes live in .godot/exported/.
IMPORTED_DIR = ".godot/imported/"


def is_packed_resource(path: str) -> bool:
    path = _bare(path)
    if path.startswith(IMPORTED_DIR):
        return False
    return path.endswith(PACKED_RESOURCE_SUFFIXES) or path in PACKED_PROJECT_FILES


__all__ = [
    "ScenePlan",
    "parse_resource_text",
    "plan_scene_rewrite",
    "project_scripts",
    "script_declarations",
    "leaked_original_names",
    "is_packed_resource",
    "binary_resource_words",
    "ResourceParseError",
    "ADDONS_DIR",
]
