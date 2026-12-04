"""GDSC (.gdc) debug-name-table scan (DESIGN.md §10 item 5 / Phase 5 nameless bytecode)."""

from __future__ import annotations

import struct

GDSC_MAGIC = b"GDSC"
TOKENIZER_VERSION = 101
IDENT_XOR = 0xB6
FGDN_MAGIC = b"FGDN"

# Set to "1" by `fortressgd export` for one export when [production].nameless_bytecode
# is true. The shared export editor (patches/common/fortressgd_editor_dialect.h)
# then writes .gdc without the stock identifier and line tables (#73). Unset,
# empty or "0": stock bytecode.
NAMELESS_ENV = "FORTRESSGD_NAMELESS"

# GDScriptTokenizer::Token::Type (gdscript_tokenizer.h). IDENTIFIER looks up
# identifiers[] inside _binary_to_token.
TOKEN_EMPTY = 0
TOKEN_ANNOTATION = 1
TOKEN_IDENTIFIER = 2
TOKEN_BYTE_MASK = 0x80
TOKEN_BITS = 8
TOKEN_MASK = (1 << (TOKEN_BITS - 1)) - 1


def encode_ident_entry(name: str) -> bytes:
    chars = [ord(ch) for ch in name]
    buf = bytearray(struct.pack("<I", len(chars)))
    for ch in chars:
        raw = struct.pack("<I", ch)
        buf.extend(bytes(b ^ IDENT_XOR for b in raw))
    return bytes(buf)


def decode_ident_entry(data: bytes, i: int) -> tuple[str, int]:
    if i + 4 > len(data):
        raise ValueError("truncated identifier length")
    nchars = struct.unpack_from("<I", data, i)[0]
    i += 4
    need = nchars * 4
    if i + need > len(data):
        raise ValueError("truncated identifier")
    chars: list[str] = []
    for _ in range(nchars):
        raw = bytes(b ^ IDENT_XOR for b in data[i : i + 4])
        chars.append(chr(struct.unpack("<I", raw)[0]))
        i += 4
    return "".join(chars), i


def encode_identifier_token(ident_index: int, start_line: int = 1) -> bytes:
    token_type = (TOKEN_IDENTIFIER & TOKEN_MASK) | (ident_index << TOKEN_BITS)
    token_type |= TOKEN_BYTE_MASK
    return struct.pack("<II", token_type, start_line)


def encode_gdsc(
    identifiers: list[str],
    *,
    nameless: bool = False,
    token_line_count: int = 0,
    token_count: int = 0,
    constants: list[tuple[int, object]] | None = None,
) -> bytes:
    """
    Minimal uncompressed GDSC blob with `token_line_count` line starts.

    nameless=True empties the stock identifier and line tables
    (identifier_count=0, token_line_count=0) and stores what the engine needs
    from them in an FGDN block *before* the token stream, the order the engine
    patch reads: the names, so _binary_to_token can resolve IDENTIFIER tokens,
    then each line start's (token index, line, column), from which the
    tokenizer rebuilds NEWLINE and INDENT tokens.

    ``constants`` are (Variant type, value) pairs for the constant table, encoded
    as encode_constant writes them; no token refers to them.
    """
    line_starts = [(i, i + 1, 1) for i in range(token_line_count)]
    if nameless:
        ident_count = 0
        ident_blob = b""
        lines = 0
    else:
        ident_count = len(identifiers)
        ident_blob = b"".join(encode_ident_entry(n) for n in identifiers)
        lines = token_line_count
    constants = constants or []
    contents = struct.pack("<IIII", ident_count, len(constants), lines, token_count) + ident_blob
    contents += b"".join(encode_constant(vtype, value) for vtype, value in constants)
    if lines:
        contents += b"".join(struct.pack("<II", index, line) for index, line, _col in line_starts)
        contents += b"".join(struct.pack("<II", index, col) for index, _line, col in line_starts)
    if nameless:
        trailer = bytearray(FGDN_MAGIC)
        trailer.extend(struct.pack("<I", len(identifiers)))
        for name in identifiers:
            trailer.extend(encode_ident_entry(name))
        trailer.extend(struct.pack("<I", len(line_starts)))
        for entry in line_starts:
            trailer.extend(struct.pack("<III", *entry))
        contents += bytes(trailer)
    if token_count > 0:
        if not identifiers:
            raise ValueError("identifier tokens require names")
        for i in range(token_count):
            contents += encode_identifier_token(i % len(identifiers))
    header = GDSC_MAGIC + struct.pack("<II", TOKENIZER_VERSION, 0)
    return header + contents


def parse_gdsc_engine_order(blob: bytes) -> tuple[list[str], int]:
    """
    Sequential parse matching patched GDScriptTokenizerBuffer::set_code_buffer.

    Stock identifier table first; if it and the line table are empty, load FGDN
    (names, then line starts) *before* walking tokens. IDENTIFIER tokens look up
    identifiers[] the same way _binary_to_token does — out of range is an error,
    not a skip.
    """
    blob = find_gdsc(blob) or blob
    if len(blob) < 12 or blob[:4] != GDSC_MAGIC:
        raise ValueError("not GDSC")
    if struct.unpack_from("<I", blob, 8)[0] != 0:
        raise ValueError("compressed GDSC")
    data = blob[12:]
    if len(data) < 16:
        raise ValueError("truncated GDSC contents")
    ident_count, const_count, line_count, token_count = struct.unpack_from("<IIII", data, 0)
    i = 16
    identifiers: list[str] = []
    for _ in range(ident_count):
        name, i = decode_ident_entry(data, i)
        identifiers.append(name)
    for _ in range(const_count):
        raise ValueError("constants not supported in this parser")
    i += line_count * 16
    if ident_count == 0 and line_count == 0 and i + 8 <= len(data) and data[i : i + 4] == FGDN_MAGIC:
        n = struct.unpack_from("<I", data, i + 4)[0]
        i += 8
        identifiers = []
        for _ in range(n):
            name, i = decode_ident_entry(data, i)
            identifiers.append(name)
        if i + 4 > len(data):
            raise ValueError("truncated FGDN line table")
        starts = struct.unpack_from("<I", data, i)[0]
        i += 4
        if i + starts * 12 > len(data):
            raise ValueError("truncated FGDN line table")
        i += starts * 12
    resolved = 0
    for _ in range(token_count):
        if i >= len(data):
            raise ValueError("truncated token")
        if data[i] & TOKEN_BYTE_MASK:
            if i + 8 > len(data):
                raise ValueError("truncated token")
            token_type = struct.unpack_from("<I", data, i)[0]
            i += 8
        else:
            token_type = data[i]
            i += 5
        ttype = token_type & TOKEN_MASK
        if ttype in (TOKEN_IDENTIFIER, TOKEN_ANNOTATION):
            pos = token_type >> TOKEN_BITS
            if pos >= len(identifiers):
                raise ValueError("Identifier index out of bounds.")
            resolved += 1
    return identifiers, resolved


def find_gdsc(data: bytes) -> bytes | None:
    """Return the GDSC blob inside `data`, or None."""
    if data.startswith(GDSC_MAGIC):
        return data
    idx = data.find(GDSC_MAGIC)
    if idx < 0:
        return None
    return data[idx:]


class CompressedGdscError(ValueError):
    """A compressed GDSC blob and no zstd decoder (Python < 3.14)."""


def _zstd_decompress(frame: bytes) -> bytes:
    try:
        from compression import zstd  # type: ignore[import-not-found]  # Python 3.14+
    except ImportError as exc:
        raise CompressedGdscError("compressed GDSC needs Python 3.14+ (compression.zstd)") from exc
    return zstd.decompress(frame)


def gdsc_debug_name_counts(blob: bytes) -> tuple[int, int] | None:
    """
    (identifier_count, token_line_count) from a GDSC header.

    None if this is not a GDSC we can parse. A compressed buffer
    (decompressed_size != 0, "Compressed binary tokens") is one ZSTD frame after
    the 12-byte header: it is decoded with compression.zstd on Python 3.14+, and
    raises CompressedGdscError otherwise so verify fails closed with a reason. A
    frame that does not decode to decompressed_size raises ValueError.
    """
    if len(blob) < 12 or blob[:4] != GDSC_MAGIC:
        return None
    decompressed = struct.unpack_from("<I", blob, 8)[0]
    if decompressed != 0:
        try:
            contents = _zstd_decompress(blob[12:])
        except CompressedGdscError:
            raise
        except Exception as exc:
            raise ValueError("corrupt compressed GDSC") from exc
        if len(contents) != decompressed:
            raise ValueError("compressed GDSC size mismatch")
    else:
        contents = blob[12:]
    if len(contents) < 16:
        return None
    ident_count, _const_count, line_count, _token_count = struct.unpack_from(
        "<IIII", contents, 0
    )
    return (ident_count, line_count)


def has_debug_name_tables(data: bytes) -> bool:
    """True if a GDSC blob in `data` still carries stock identifier/line tables."""
    blob = find_gdsc(data)
    if blob is None:
        return False
    counts = gdsc_debug_name_counts(blob)
    if counts is None:
        return False
    ident_count, line_count = counts
    return ident_count > 0 or line_count > 0


# ---------------------------------------------------------------- constant table
# Variant types (core/variant/variant.h) a GDScript constant table holds: the
# literals the tokenizer makes (null, bool, int, float, String, StringName,
# NodePath), and the PackedByteArray an encrypted string constant becomes (#19).
VARIANT_NIL = 0
VARIANT_BOOL = 1
VARIANT_INT = 2
VARIANT_FLOAT = 3
VARIANT_STRING = 4
VARIANT_STRING_NAME = 21
VARIANT_NODE_PATH = 22
VARIANT_PACKED_BYTE_ARRAY = 29
STRING_VARIANTS = (VARIANT_STRING, VARIANT_STRING_NAME, VARIANT_NODE_PATH)
_ENCODE_FLAG_64 = 1 << 16


def gdsc_contents(blob: bytes) -> bytes:
    """The token-buffer contents of a GDSC blob (after the 12-byte header),
    decompressed if needed. Raises CompressedGdscError or ValueError, like
    gdsc_debug_name_counts."""
    gdsc = find_gdsc(blob)
    if gdsc is None or len(gdsc) < 12:
        raise ValueError("not GDScript bytecode")
    decompressed = struct.unpack_from("<I", gdsc, 8)[0]
    if decompressed == 0:
        return gdsc[12:]
    try:
        contents = _zstd_decompress(gdsc[12:])
    except CompressedGdscError:
        raise
    except Exception as exc:
        raise ValueError("corrupt compressed GDSC") from exc
    if len(contents) != decompressed:
        raise ValueError("compressed GDSC size mismatch")
    return contents


def _read_u32(data: bytes, i: int) -> int:
    if i + 4 > len(data):
        raise ValueError("truncated constant table")
    return struct.unpack_from("<I", data, i)[0]


def _read_utf8(data: bytes, i: int) -> tuple[str, int]:
    """A marshalls.cpp string: u32 length, UTF-8 bytes, padding to 4."""
    n = _read_u32(data, i)
    i += 4
    if i + n > len(data):
        raise ValueError("truncated string constant")
    text = data[i : i + n].decode("utf-8")
    return text, i + n + (-n % 4)


def decode_constant(data: bytes, i: int) -> tuple[int, object, int]:
    """(Variant type, value, index after it) for the Variant encode_variant wrote at
    ``i``, objects excluded. Strings come back as text (a NodePath as Godot writes
    it as text), a PackedByteArray as bytes. Any other type raises ValueError, so a
    check never reads past a value it does not understand."""
    header = _read_u32(data, i)
    vtype = header & 0xFF
    flag64 = bool(header & _ENCODE_FLAG_64)
    i += 4
    if vtype == VARIANT_NIL:
        return vtype, None, i
    if vtype == VARIANT_BOOL:
        return vtype, bool(_read_u32(data, i)), i + 4
    if vtype in (VARIANT_INT, VARIANT_FLOAT):
        size = 8 if flag64 else 4
        if i + size > len(data):
            raise ValueError("truncated constant table")
        if vtype == VARIANT_INT:
            value: object = struct.unpack_from("<q" if flag64 else "<i", data, i)[0]
        else:
            value = struct.unpack_from("<d" if flag64 else "<f", data, i)[0]
        return vtype, value, i + size
    if vtype in (VARIANT_STRING, VARIANT_STRING_NAME):
        text, i = _read_utf8(data, i)
        return vtype, text, i
    if vtype == VARIANT_NODE_PATH:
        names = _read_u32(data, i)
        if not names & 0x80000000:
            raise ValueError("old NodePath format")
        names &= 0x7FFFFFFF
        subnames = _read_u32(data, i + 4)
        flags = _read_u32(data, i + 8)
        i += 12
        if flags & 2:
            subnames += 1
        parts = []
        for _ in range(names + subnames):
            part, i = _read_utf8(data, i)
            parts.append(part)
        text = ("/" if flags & 1 else "") + "/".join(parts[:names])
        text += "".join(":" + s for s in parts[names:])
        return vtype, text, i
    if vtype == VARIANT_PACKED_BYTE_ARRAY:
        n = _read_u32(data, i)
        i += 4
        if i + n > len(data):
            raise ValueError("truncated PackedByteArray constant")
        return vtype, bytes(data[i : i + n]), i + n + (-n % 4)
    raise ValueError("constant of Variant type {0} is not a GDScript literal".format(vtype))


def gdsc_constants(blob: bytes) -> list[tuple[int, object]]:
    """Every (Variant type, value) in a GDSC blob's constant table."""
    contents = gdsc_contents(blob)
    if len(contents) < 16:
        raise ValueError("truncated GDSC contents")
    ident_count, const_count = struct.unpack_from("<II", contents, 0)
    i = 16
    for _ in range(ident_count):
        n = _read_u32(contents, i)
        i += 4 + n * 4
        if i > len(contents):
            raise ValueError("truncated identifier table")
    out = []
    for _ in range(const_count):
        vtype, value, i = decode_constant(contents, i)
        out.append((vtype, value))
    return out


def _encode_utf8(text: str) -> bytes:
    raw = text.encode("utf-8")
    return struct.pack("<I", len(raw)) + raw + b"\0" * (-len(raw) % 4)


def encode_constant(vtype: int, value: object) -> bytes:
    """One constant as encode_variant writes it, for the types decode_constant reads.
    A NodePath is given as its text and split the way Godot's NodePath(String)
    splits a plain path (names on "/", subnames on ":")."""
    if vtype == VARIANT_NIL:
        return struct.pack("<I", vtype)
    if vtype == VARIANT_BOOL:
        return struct.pack("<II", vtype, 1 if value else 0)
    if vtype == VARIANT_INT:
        assert isinstance(value, int)
        if -(2**31) <= value < 2**31:
            return struct.pack("<Ii", vtype, value)
        return struct.pack("<Iq", vtype | _ENCODE_FLAG_64, value)
    if vtype == VARIANT_FLOAT:
        assert isinstance(value, float)
        return struct.pack("<Id", vtype | _ENCODE_FLAG_64, value)
    if vtype in (VARIANT_STRING, VARIANT_STRING_NAME):
        assert isinstance(value, str)
        return struct.pack("<I", vtype) + _encode_utf8(value)
    if vtype == VARIANT_NODE_PATH:
        assert isinstance(value, str)
        absolute = value.startswith("/")
        path, _, sub = value.lstrip("/").partition(":")
        names = [n for n in path.split("/") if n]
        subnames = sub.split(":") if sub else []
        out = struct.pack("<IIII", vtype, len(names) | 0x80000000, len(subnames), 1 if absolute else 0)
        return out + b"".join(_encode_utf8(p) for p in names + subnames)
    if vtype == VARIANT_PACKED_BYTE_ARRAY:
        assert isinstance(value, (bytes, bytearray))
        return struct.pack("<II", vtype, len(value)) + bytes(value) + b"\0" * (-len(value) % 4)
    raise ValueError("cannot encode Variant type {0}".format(vtype))
