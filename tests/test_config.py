"""Direct tests of the shared toml parse/validate helpers."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from fortressgd.core.config import ConfigError, default_toml_text, load_path, parse_toml, validate
from fortressgd.core.errors import NEXT_DOCTOR
from tests.support import PKG, ROOT


class ConfigTests(unittest.TestCase):
    def test_example_round_trip_validate(self) -> None:
        text = default_toml_text()
        data = validate(parse_toml(text))
        self.assertEqual(data["schema"], 1)
        self.assertIsInstance(data["godot"], str)
        self.assertTrue(data["production"]["verify_on_export"])
        self.assertEqual(data["filters"]["include"], [])
        self.assertIn("windows", data["platforms"]["build"])

    def test_unknown_key_is_error_with_next_command(self) -> None:
        data = parse_toml(default_toml_text())
        data["not_a_real_key"] = 1
        with self.assertRaises(ConfigError) as ctx:
            validate(data)
        self.assertIn("not_a_real_key", str(ctx.exception))
        self.assertEqual(ctx.exception.next_command, NEXT_DOCTOR)
        self.assertIn("Run: fortressgd doctor", ctx.exception.format())

    def test_encrypt_strings_and_plain_strings(self) -> None:
        # #19: off by default; plain_strings is a list of whole literals.
        data = validate(parse_toml(default_toml_text()))
        self.assertIs(data["production"]["encrypt_strings"], False)
        self.assertEqual(data["production"]["plain_strings"], [])
        data = parse_toml(default_toml_text())
        data["production"]["encrypt_strings"] = True
        data["production"]["plain_strings"] = ["on_hit", "res://levels/one.tscn"]
        self.assertEqual(validate(data)["production"]["plain_strings"], ["on_hit", "res://levels/one.tscn"])
        for bad in ("on_hit", [""], [1], ["ok", True], True):
            data = parse_toml(default_toml_text())
            data["production"]["plain_strings"] = bad
            with self.subTest(value=bad), self.assertRaises(ConfigError) as ctx:
                validate(data)
            self.assertIn("production.plain_strings must be an array of non-empty strings", str(ctx.exception))
        data = parse_toml(default_toml_text())
        data["production"]["encrypt_strings"] = "yes"
        with self.assertRaises(ConfigError) as ctx:
            validate(data)
        self.assertIn("production.encrypt_strings must be a boolean", str(ctx.exception))

    def test_unknown_nested_key_is_error(self) -> None:
        data = parse_toml(default_toml_text())
        data["production"]["explode"] = True
        with self.assertRaises(ConfigError) as ctx:
            validate(data)
        self.assertIn("production.explode", str(ctx.exception))

    def test_load_path_rejects_unknown_key_in_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ".fortressgd.toml"
            path.write_text(default_toml_text() + "\nnope = 1\n", encoding="utf-8")
            with self.assertRaises(ConfigError) as ctx:
                load_path(path)
            self.assertIn("nope", str(ctx.exception))

    def test_duplicate_key_in_table_is_error(self) -> None:
        text = 'schema = 1\ngodot = "4.6.2"\n[production]\ndialect = true\nmangle_scripts = true\ndialect = false\n'
        with self.assertRaises(ConfigError) as ctx:
            parse_toml(text)
        self.assertEqual(str(ctx.exception), "duplicate key production.dialect in .fortressgd.toml")
        self.assertIn("Run: fortressgd doctor", ctx.exception.format())

    def test_duplicate_root_key_is_error(self) -> None:
        with self.assertRaises(ConfigError) as ctx:
            parse_toml('schema = 1\ngodot = "4.6.2"\ngodot = "4.7.2"\n')
        self.assertEqual(str(ctx.exception), "duplicate key godot in .fortressgd.toml")

    def test_same_key_in_different_tables_is_allowed(self) -> None:
        data = parse_toml("[a]\nx = 1\n[b]\nx = 2\n")
        self.assertEqual(data, {"a": {"x": 1}, "b": {"x": 2}})

    def test_godot_is_supported_matches_patch_dirs(self) -> None:
        from fortressgd.core.config import godot_is_supported, supported_godot_message

        for version in ("4.6.2", "4.7", "4.7.x", "4.7.2"):
            self.assertTrue(godot_is_supported(version), version)
        for version in ("4.7.3", "4.6.1", "5.0", "common", "", "../4.6.2"):
            self.assertFalse(godot_is_supported(version), version)
        self.assertEqual(supported_godot_message(), "4.6.2, 4.7.2 (4.7 and 4.7.x mean 4.7.2)")

    def test_parser_matches_stdlib_tomllib_on_example(self) -> None:
        try:
            import tomllib
        except ImportError:
            self.skipTest("tomllib not available")
        raw = (PKG / "fortressgd.example.toml").read_text(encoding="utf-8")
        std = tomllib.loads(raw)
        ours = parse_toml(raw)
        self.assertEqual(ours, std)


if __name__ == "__main__":
    unittest.main()
