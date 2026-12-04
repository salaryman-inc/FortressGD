"""Generator v2 end-to-end: compiled fortressgd_gen.cpp reproduces the v1 values.

The API functions, compiled from a generated fortressgd_gen.cpp, must return
exactly what `fortressgd export` uses: the pack AES key FGD-KDF-1(secret, salt),
the dialect magic, the index permutation, the opcode tables, the public key and
the string key (#19).
If any differs, templates cannot open their own packs. fgd_message() must return
each message of generator/messages.py, and the binary must not hold their text.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from fortressgd.core.secret import SECRET_BYTES
from fortressgd.generator.generate import plaintext_values, render_gen_cpp
from fortressgd.generator.messages import MESSAGE_MAX, MESSAGES
from fortressgd.generator.opcode_map import FGD_OPCODE_COUNT

_API_HEADER = Path(__file__).resolve().parents[1] / "fortressgd" / "patches" / "common" / "fortressgd_gen_api.h"
_COMPILERS = [c for c in ("g++", "clang++") if shutil.which(c)]
# One statement of the load copy in a decode function: b[j] = enc[j];
_LOAD = re.compile(r"\bb\[(\d+)\] = enc\[\1\];")

_MAIN = """
#include <cstdio>
#include <cstdint>
#include <cstring>
#include "fortressgd_gen_api.h"
int main() {
\tuint8_t key[32];
\tfgd_derive_key(key);
\tfor (int i = 0; i < 32; i++) printf("%02x", key[i]);
\tprintf("\\n%08x\\n", (unsigned)fgd_pack_magic());
\tuint8_t perm[4];
\tfgd_index_perm(perm);
\tfor (int i = 0; i < 4; i++) printf("%d ", perm[i]);
\tprintf("\\n");
\tuint16_t m[FGD_OPCODE_COUNT];
\tuint16_t u[FGD_OPCODE_COUNT];
\tfgd_opcode_tables(m, u);
\tfor (int i = 0; i < FGD_OPCODE_COUNT; i++) printf("%d ", m[i]);
\tprintf("\\n");
\tfor (int i = 0; i < FGD_OPCODE_COUNT; i++) printf("%d ", u[i]);
\tprintf("\\n");
\tuint8_t pk[32];
\tfgd_pack_pubkey(pk);
\tfor (int i = 0; i < 32; i++) printf("%02x", pk[i]);
\tprintf("\\n");
\tfor (uint32_t id = 0; id <= FGD_MSG_SIGNED_MD5 + 1; id++) {
\t\tchar msg[FGD_MESSAGE_MAX];
\t\tmemset(msg, 'x', sizeof(msg));
\t\tfgd_message(id, msg);
\t\tprintf("[%s]\\n", msg);
\t}
\tuint8_t skey[32];
\tfgd_string_key(skey);
\tfor (int i = 0; i < 32; i++) printf("%02x", skey[i]);
\tprintf("\\n");
\treturn 0;
}
"""


class RenderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = bytes(range(SECRET_BYTES))

    def test_deterministic(self) -> None:
        self.assertEqual(render_gen_cpp(self.secret, "4.7.2"), render_gen_cpp(self.secret, "4.7.2"))

    def test_differs_by_secret_and_epoch(self) -> None:
        base = render_gen_cpp(self.secret, "4.7.2", None, 0)
        self.assertNotEqual(base, render_gen_cpp(bytes(range(1, SECRET_BYTES + 1)), "4.7.2", None, 0))
        self.assertNotEqual(base, render_gen_cpp(self.secret, "4.7.2", None, 1))

    def test_defines_the_api_functions(self) -> None:
        src = render_gen_cpp(self.secret, "4.7.2")
        for sig in ("void fgd_derive_key(", "uint32_t fgd_pack_magic(", "void fgd_index_perm(",
                    "void fgd_opcode_tables(", "void fgd_pack_pubkey(", "void fgd_string_key("):
            self.assertIn(sig, src)

    def test_source_has_no_raw_plaintext_values(self) -> None:
        # Neither key may appear verbatim in the generated source.
        src = render_gen_cpp(self.secret, "4.7.2").encode("utf-8")
        values = plaintext_values(self.secret, "4.7.2")
        for name in ("key", "string_key"):
            key = values[name]
            key_c = ", ".join("0x{0:02x}".format(b) for b in key).encode("ascii")
            self.assertNotIn(key_c, src, name)
            self.assertNotIn(key.hex().encode(), src, name)
            for i in range(0, len(key) - 7, 4):
                piece = ", ".join("0x{0:02x}".format(b) for b in key[i : i + 8]).encode("ascii")
                self.assertNotIn(piece, src, name)

    def test_source_holds_no_message_text(self) -> None:
        # #20: FortressGD's messages, the KeyDot anchors among them, are encoded
        # per build like the key, never written out as text or as plain bytes.
        src = render_gen_cpp(self.secret, "4.7.2")
        self.assertIn("void fgd_message(uint32_t p_id, char r_msg[FGD_MESSAGE_MAX]) {", src)
        for _name, text in MESSAGES:
            self.assertNotIn(text, src)
            self.assertNotIn(", ".join("0x{0:02x}".format(b) for b in text.encode("utf-8")[:8]), src)

    def test_messages_fit_and_match_both_headers(self) -> None:
        # The ids and texts in messages.py, fortressgd_gen_api.h and the editor's
        # plain-text copy in fortressgd_editor_dialect.h must agree.
        editor_header = _API_HEADER.parent / "fortressgd_editor_dialect.h"
        for header in (_API_HEADER, editor_header):
            text = header.read_text(encoding="utf-8")
            self.assertIn("#define FGD_MESSAGE_MAX {0}".format(MESSAGE_MAX), text, header.name)
            for i, (name, _text) in enumerate(MESSAGES):
                self.assertIn("\t{0} = {1},".format(name, i), text, header.name)
        listed = re.findall(r'^\t\t"(.*)",$', editor_header.read_text(encoding="utf-8"), re.M)
        self.assertEqual([m.replace('\\"', '"') for m in listed], [text for _name, text in MESSAGES])
        for _name, text in MESSAGES:
            self.assertLess(len(text.encode("utf-8")), MESSAGE_MAX)

    def test_the_generator_emits_every_code_form(self) -> None:
        # Across a sample of builds, each equal C++ form from emit.py (DESIGN.md
        # §18.3) is actually emitted: the forward, backward and unrolled loops, the
        # two xor and two add expressions, and both rotate operand orders. If a
        # form stopped being reachable, the diversity it buys would be lost.
        markers = {
            "forward loop": "i = 0; i <",
            "backward loop": ">= 0; i--",
            "unrolled loop": "i += 2",
            "xor direct": "^ k",
            "xor or/and/sub": ") - (b[i] & ",
            "add direct": "] = (uint8_t)(b[i] + k",
            "add sub of negation": "(uint8_t)(-k",
            "rotate shift-left first": "] << ",
            "rotate shift-right first": "] >> ",
            "sbox gather": "[b[i]];",
            "permute gather": "t[i] = b[",
        }
        seen: set[str] = set()
        for n in range(64):
            secret = bytes((n * 37 + i * 11) & 0xFF for i in range(SECRET_BYTES))
            src = render_gen_cpp(secret, "4.7.2", None, n % 3)
            for label, needle in markers.items():
                if needle in src:
                    seen.add(label)
            if seen == set(markers):
                break
        self.assertEqual(seen, set(markers), "forms never emitted: {0}".format(set(markers) - seen))

    @staticmethod
    def _key_piece_loads(src: str) -> list[list[int]]:
        """The order each key piece's decode function copies its stored bytes in
        (pack key and string key)."""
        orders: list[list[int]] = []
        current: list[int] | None = None
        for line in src.splitlines():
            if re.match(r"^static void fgd__[ks]\d+\(", line):
                current = []
                orders.append(current)
            elif line == "}":
                current = None
            elif current is not None:
                current.extend(int(j) for j in _LOAD.findall(line))
        return orders

    def test_every_load_copy_is_a_full_permutation(self) -> None:
        src = render_gen_cpp(self.secret, "4.7.2")
        for name, length in re.findall(r"^static void (fgd__\w+)\(uint8_t out\[(\d+)\]\) \{$", src, re.M):
            body = src.split("static void {0}(".format(name), 1)[1].split("\n}", 1)[0]
            order = [int(j) for j in _LOAD.findall(body)]
            self.assertEqual(sorted(order), list(range(int(length))), name)

    def test_builds_do_not_share_long_load_runs(self) -> None:
        # Regression for e2e run 47036105458: two builds of one secret (epochs 0
        # and 1) each had a 19-byte key piece copied in ascending order, and the
        # copies compiled to 38 identical instructions. Two instructions per byte,
        # so 10 bytes copied in the same order would exceed the e2e limit of 20.
        worst = 0
        for n in range(150):
            secret = bytes((n * 53 + i * 7 + 1) & 0xFF for i in range(SECRET_BYTES))
            a = self._key_piece_loads(render_gen_cpp(secret, "4.7.2", None, 0))
            a1 = self._key_piece_loads(render_gen_cpp(secret, "4.7.2", None, 1))
            for x in a:
                for y in a1:
                    if len(x) != len(y):
                        continue
                    for i in range(len(x)):
                        for j in range(len(y)):
                            k = 0
                            while i + k < len(x) and j + k < len(y) and x[i + k] == y[j + k]:
                                k += 1
                            worst = max(worst, k)
        self.assertLess(worst, 10)


class CompiledEndToEndTests(unittest.TestCase):
    def setUp(self) -> None:
        if not _COMPILERS:
            self.skipTest("no C++ compiler on PATH")

    def _run(self, cxx: str, opt: str, secret: bytes, tag: str, epoch: int) -> None:
        v = plaintext_values(secret, tag, None, epoch)
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            shutil.copy(_API_HEADER, work / "fortressgd_gen_api.h")
            (work / "fortressgd_gen.cpp").write_text(
                render_gen_cpp(secret, tag, None, epoch), encoding="utf-8"
            )
            (work / "main.cpp").write_text(_MAIN, encoding="utf-8")
            exe = work / "run"
            subprocess.run(
                [cxx, opt, "main.cpp", "fortressgd_gen.cpp", "-o", str(exe)],
                cwd=work, check=True, capture_output=True, timeout=180,
            )
            out = subprocess.run([str(exe)], capture_output=True, text=True, check=True, timeout=30).stdout
            # #20: the optimizer must not fold a message back into text. main.cpp
            # prints them through "%s", so any 16-byte piece in the binary came
            # from the generated code. (The v1 fixed-XOR messages were folded into
            # 16-byte vector constants this way.)
            binary = exe.read_bytes()
            for _name, text in MESSAGES:
                plain = text.encode("utf-8")
                for i in range(0, len(plain) - 15):
                    self.assertNotIn(plain[i : i + 16], binary, "{0} {1}: message text in the binary".format(cxx, opt))
        lines = out.splitlines()
        self.assertEqual(lines[0], v["key"].hex(), "pack key mismatch")
        self.assertEqual(lines[1], "{0:08x}".format(v["magic"]), "magic mismatch")
        self.assertEqual([int(x) for x in lines[2].split()], list(v["index_perm"]), "index perm mismatch")
        self.assertEqual([int(x) for x in lines[3].split()], list(v["opcode_map"]), "opcode map mismatch")
        self.assertEqual([int(x) for x in lines[4].split()], list(v["opcode_unmap"]), "opcode unmap mismatch")
        self.assertEqual(lines[5], v["pubkey"].hex(), "pubkey mismatch")
        # Each message in id order, then "" for an id past the last.
        expected = ["[{0}]".format(text) for _name, text in MESSAGES] + ["[]"]
        self.assertEqual(lines[6 : 6 + len(expected)], expected, "message mismatch")
        self.assertEqual(lines[6 + len(expected)], v["string_key"].hex(), "string key mismatch")
        self.assertEqual(len(v["opcode_map"]), FGD_OPCODE_COUNT)

    def test_values_match_v1_across_compilers(self) -> None:
        # Several secrets, so the full pipeline compiles a variety of the per-op
        # forms end to end, on every compiler.
        secrets = [os.urandom(SECRET_BYTES) for _ in range(3)]
        for cxx in _COMPILERS:
            for opt in ("-O2", "-O3"):
                for i, secret in enumerate(secrets):
                    with self.subTest(compiler=cxx, opt=opt, secret=i):
                        self._run(cxx, opt, secret, "4.6.2", 0)

    def test_key_epoch_changes_only_the_keys(self) -> None:
        secret = os.urandom(SECRET_BYTES)
        v0 = plaintext_values(secret, "4.7.2", None, 0)
        v1 = plaintext_values(secret, "4.7.2", None, 1)
        self.assertNotEqual(v0["key"], v1["key"])
        self.assertNotEqual(v0["string_key"], v1["string_key"])
        self.assertNotEqual(v0["key"], v0["string_key"])
        self.assertEqual(v0["magic"], v1["magic"])
        self.assertEqual(v0["opcode_map"], v1["opcode_map"])
        self.assertEqual(v0["pubkey"], v1["pubkey"])
        # And the compiled epoch-1 build really yields the epoch-1 keys.
        self._run(_COMPILERS[0], "-O2", secret, "4.7.2", 1)


if __name__ == "__main__":
    unittest.main()
