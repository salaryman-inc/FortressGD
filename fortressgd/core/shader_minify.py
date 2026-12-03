"""Shader minifier for production export (#32, DESIGN.md §9.1).

Godot ships ``.gdshader`` and ``.gdshaderinc`` files as text. With
``[production].minify_shaders = true`` export removes comments, indentation,
blank lines and the spaces between tokens that Godot does not need.

It follows Godot's own rules (``servers/rendering/shader_preprocessor.cpp``):

- Comments are removed the way Godot's ``CommentRemover`` removes them before
  preprocessing. A ``"`` toggles a quoted span (escapes are not special), and
  ``//`` and ``/*`` inside one are text. A block comment leaves only its
  newlines, so ``a/**/b`` reads as ``ab``. An unterminated ``/*`` or a stray
  ``*/`` is an error, as in Godot.
- Line breaks are kept. Godot expands macros one line at a time, with at most
  50 passes per line, so joining lines could push a line over that limit or
  change which ``(`` a function-like macro takes its arguments from.
- Directive lines (first character other than space or tab is ``#``) and their
  ``\\``-newline continuations are kept as written, apart from leading and
  trailing spaces. Their text is macro bodies, conditions and include paths,
  where spacing can matter (``#define A (x)`` is not ``#define A(x)``).
- In other lines a space is kept between two tokens only if dropping it would
  make them read as different tokens. The tokenizer here joins at least as much
  as Godot's (a number is C's preprocessing number), so a space Godot needs is
  never dropped; the output is checked by tokenizing it again.

``fortressgd/plugin/addons/fortressgd/shader_minify.gd`` is the same algorithm
for editor exports; tests/shader_corpus holds the two to the same output.
"""

from __future__ import annotations

from pathlib import Path

SHADER_SUFFIXES = (".gdshader", ".gdshaderinc")
BOM = "﻿"
_SPACE = " \t\r"
_OPS3 = ("<<=", ">>=", "@@>", "@@<")
_OPS2 = (
    "//", "/*", "*/", "==", "!=", "<=", ">=", "<<", ">>", "&&", "||", "^^",
    "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "##", "@@",
)


class ShaderMinifyError(ValueError):
    """The shader text is malformed in a way Godot also rejects."""


def strip_comments(text: str) -> str:
    """Godot's CommentRemover: comments removed, their newlines kept."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    while i < n:
        c = text[i]
        if c == '"':
            in_string = not in_string
            out.append(c)
            i += 1
        elif not in_string and c == "/" and i + 1 < n and text[i + 1] == "/":
            end = text.find("\n", i + 2)
            if end == -1:
                i = n
            else:
                out.append("\n")
                i = end + 1
        elif not in_string and c == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                raise ShaderMinifyError(
                    "line {0}: unterminated /* comment".format(text.count("\n", 0, i) + 1)
                )
            out.append("\n" * text.count("\n", i + 2, end))
            i = end + 2
        elif not in_string and c == "*" and i + 1 < n and text[i + 1] == "/":
            raise ShaderMinifyError(
                "line {0}: */ without a matching /*".format(text.count("\n", 0, i) + 1)
            )
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _is_digit(c: str) -> bool:
    return "0" <= c <= "9"


def _is_word(c: str) -> bool:
    return ("a" <= c <= "z") or ("A" <= c <= "Z") or ("0" <= c <= "9") or c == "_"


def tokenize(line: str) -> list[str]:
    """Tokens of one line of shader code; spaces, tabs and CR separate them.

    Every character outside a space belongs to a token, so joining the tokens
    loses nothing but whitespace. Characters Godot rejects are one-character
    tokens and are kept.
    """
    tokens: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        c = line[i]
        if c in _SPACE:
            i += 1
            continue
        j = i + 1
        if c == '"':
            while j < n and line[j] != '"':
                if line[j] == "\\" and j + 1 < n and line[j + 1] in '"\\':
                    j += 2
                else:
                    j += 1
            j = j + 1 if j < n else i + 1
        elif _is_digit(c) or (c == "." and i + 1 < n and _is_digit(line[i + 1])):
            while j < n:
                if line[j] in "eEpP" and j + 1 < n and line[j + 1] in "+-":
                    j += 2
                elif _is_word(line[j]) or line[j] == ".":
                    j += 1
                else:
                    break
        elif _is_word(c):
            while j < n and _is_word(line[j]):
                j += 1
        elif line[i:i + 3] in _OPS3:
            j = i + 3
        elif line[i:i + 2] in _OPS2:
            j = i + 2
        tokens.append(line[i:j])
        i = j
    return tokens


def _join(tokens: list[str]) -> str:
    out: list[str] = []
    prev = ""
    for tok in tokens:
        if prev and tokenize(prev + tok) != [prev, tok]:
            out.append(" ")
        out.append(tok)
        prev = tok
    return "".join(out)


def _directive_line(line: str) -> str:
    """Trailing spaces go unless that would leave a backslash at the end: Godot
    reads a continuation only where ``\\`` is right before the newline."""
    trimmed = line.rstrip(_SPACE)
    return line if trimmed.endswith("\\") and trimmed != line else trimmed


def minify_shader(text: str) -> str:
    """Minified shader text. Raises ShaderMinifyError on unbalanced comments."""
    bom = ""
    if text.startswith(BOM):
        bom, text = BOM, text[1:]
    lines = strip_comments(text).split("\n")
    out: list[str] = []
    in_directive = False
    for line in lines:
        if in_directive or line.lstrip(" \t").startswith("#"):
            continued = in_directive
            if not continued:
                line = line.lstrip(" \t")
            in_directive = line.endswith("\\")
            if not in_directive:
                line = _directive_line(line)
            # An empty line that ends a continuation stays: dropping it would
            # pull the next line into the directive.
            if line or continued:
                out.append(line)
            continue
        tokens = tokenize(line)
        if not tokens:
            continue
        joined = _join(tokens)
        if tokenize(joined) != tokens:
            raise ShaderMinifyError("internal error: minified line reads differently: " + joined)
        out.append(joined)
    return bom + "".join(part + "\n" for part in out)


def is_shader_file(path: str) -> bool:
    return path.lower().endswith(SHADER_SUFFIXES)


def iter_shader_files(root: Path) -> list[Path]:
    """Every shader in the project, addons included: all of them ship as text.
    The FortressGD addon is never packed and is skipped."""
    from fortressgd.core.mangle import PLUGIN_ADDON, _iter_project_files, _under

    def wanted(rel: str) -> bool:
        return is_shader_file(rel) and not _under(rel, PLUGIN_ADDON)

    return [path for path, _rel in _iter_project_files(root, wanted)]
