"""The runtime messages FortressGD adds to Godot (DESIGN.md §18.3, #20).

The patched engine prints these when a pack fails to open or a signature check
fails. A template never stores them as text: fortressgd_gen.cpp decodes each one
from per-build data in fgd_message(), like the other generated values. A fixed
string would name the tool or, for the anchor messages, give KeyDot-class
scanners the anchor the patches exist to remove.

The order is the id order. ``FGD_MSG_*`` in patches/common/fortressgd_gen_api.h
and the editor's plain-text copies in fortressgd_editor_dialect.h must match this
list; tests/test_generator.py checks both.
"""

from __future__ import annotations

# Longest message plus its NUL must fit (FGD_MESSAGE_MAX in fortressgd_gen_api.h).
MESSAGE_MAX = 96

MESSAGES: tuple[tuple[str, str], ...] = (
    # Godot's own messages at the key-load sites, the KeyDot anchors.
    ("FGD_MSG_ENC_DIR", "Can't open encrypted pack directory."),
    ("FGD_MSG_ENC_FILE", 'Can\'t open encrypted pack-referenced file "%s" from pack "%s".'),
    ("FGD_MSG_ENC_FILE_ERR", 'Can\'t open encrypted pack-referenced file "%s" from pack "%s" due to error "%s".'),
    # Pack signatures (patches 0005 and 0006).
    ("FGD_MSG_SIG_SPARSE", "Pack signatures are not supported for encrypted sparse bundles."),
    ("FGD_MSG_SIG_NO_FIELD", "Pack signature required, but this pack format has no signature field."),
    ("FGD_MSG_SIG_MISSING", "Pack signature missing."),
    ("FGD_MSG_SIG_FAILED", "Pack signature check failed."),
    ("FGD_MSG_SIGNED_MD5", 'File "%s" does not match the signed index of pack "%s".'),
)

for _name, _text in MESSAGES:
    if len(_text.encode("utf-8")) >= MESSAGE_MAX:  # pragma: no cover - guarded by tests
        raise AssertionError("message {0} does not fit in {1} bytes".format(_name, MESSAGE_MAX))
