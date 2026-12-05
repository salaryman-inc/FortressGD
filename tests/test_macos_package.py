"""`fortressgd package`: a checked macOS app signed and wrapped in a .dmg or .pkg (#92).

Apple's tools are fakes on PATH (written by `_write_fake_tools`), each logging its
arguments to FAKE_MAC_LOG:

- codesign signs a bundle by writing Contents/_CodeSignature/fake.json with the
  identity, the entitlements and the pack's SHA-256; `--verify` fails when that
  file is missing or the pack changed since; `-dv` reports the identity.
- hdiutil "images" are tar files: create tars the source folder, attach unpacks one
  at the mount point (FAKE_HDIUTIL_CORRUPT=1 changes the pack on the way), detach
  deletes it.
- xcrun productbuild writes a tar holding <name>.pkg/Payload/<app>; pkgutil
  --expand-full unpacks it. xcrun notarytool prints FAKE_NOTARY_STATUS (default
  Accepted) as JSON; xcrun stapler only logs.
"""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
import stat
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from fortressgd.core import macos_package
from fortressgd.core.errors import ToolError, UserError, VerifyError
from fortressgd.core.macos_bundle import MacBundle
from tests.test_macos import MacProjectMixin

FAKE_TOOL = r'''#!{python}
import hashlib, json, os, shutil, sys, tarfile
from pathlib import Path

name = Path(sys.argv[0]).name
args = sys.argv[1:]
with open(os.environ["FAKE_MAC_LOG"], "a", encoding="utf-8") as fh:
    fh.write(json.dumps([name] + args) + "\n")


def pack_sha(app):
    packs = sorted((Path(app) / "Contents" / "Resources").glob("*.pck"))
    return hashlib.sha256(packs[0].read_bytes()).hexdigest() if packs else ""


def tar_dir(src, out, prefix=""):
    with tarfile.open(out, "w") as tf:
        for entry in sorted(Path(src).iterdir()):
            tf.add(entry, arcname=prefix + entry.name)


def untar(src, dest):
    Path(dest).mkdir(parents=True, exist_ok=True)
    with tarfile.open(src) as tf:
        tf.extractall(dest)


if name == "codesign":
    target = Path(args[-1])
    marker = target / "Contents" / "_CodeSignature" / "fake.json"
    if "--verify" in args:
        if not target.is_dir():
            sys.exit(0)
        if not marker.is_file():
            sys.stderr.write("code object is not signed at all\n")
            sys.exit(1)
        if json.loads(marker.read_text())["pack"] != pack_sha(target):
            sys.stderr.write("a sealed resource is missing or invalid\n")
            sys.exit(1)
        sys.exit(0)
    if "-dv" in args:
        if not target.is_dir() or not marker.is_file():
            sys.stderr.write("code object is not signed at all\n")
            sys.exit(1)
        ident = json.loads(marker.read_text())["identity"]
        if ident == "-":
            sys.stderr.write("Executable=x\nSignature=adhoc\n")
        else:
            sys.stderr.write("Executable=x\nAuthority=" + ident + "\nAuthority=Developer ID Certification Authority\n")
        sys.exit(0)
    identity = args[args.index("--sign") + 1]
    if target.is_dir() and target.suffix == ".app":
        ents = ""
        if "--entitlements" in args:
            ents = Path(args[args.index("--entitlements") + 1]).read_text()
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text(json.dumps({{"identity": identity, "entitlements": ents, "pack": pack_sha(target)}}))
    sys.exit(0)

if name == "hdiutil":
    verb = args[0]
    if verb == "create":
        out = args[1]
        src = args[args.index("-srcfolder") + 1]
        tar_dir(src, out)
    elif verb == "attach":
        mount = args[args.index("-mountpoint") + 1]
        untar(args[-1], mount)
        if os.environ.get("FAKE_HDIUTIL_CORRUPT") == "1":
            for pck in Path(mount).glob("*.app/Contents/Resources/*.pck"):
                pck.write_bytes(pck.read_bytes() + b"x")
    elif verb == "detach":
        shutil.rmtree(args[-1], ignore_errors=True)
        Path(args[-1]).mkdir(exist_ok=True)
    sys.exit(0)

if name == "pkgutil":
    untar(args[1], args[2])
    sys.exit(0)

if name == "security":
    # find-identity: the names in FAKE_IDENTITIES, one per line.
    names = [n for n in os.environ.get("FAKE_IDENTITIES", "").splitlines() if n]
    for i, n in enumerate(names, 1):
        print('  {{0}}) {{1}} "{{2}}"'.format(i, "%040X" % i, n))
    print("     {{0}} valid identities found".format(len(names)))
    sys.exit(0)

if name == "xcrun":
    tool = args[0]
    if tool == "productbuild":
        app = Path(args[args.index("--component") + 1])
        out = args[-1]
        with tarfile.open(out, "w") as tf:
            tf.add(app, arcname="Game.pkg/Payload/" + app.name)
    elif tool == "notarytool":
        print(json.dumps({{"id": "req-1", "status": os.environ.get("FAKE_NOTARY_STATUS", "Accepted")}}))
    sys.exit(0)
sys.exit(2)
'''


def _write_fake_tools(bindir: Path) -> None:
    bindir.mkdir(parents=True, exist_ok=True)
    script = FAKE_TOOL.format(python=sys.executable)
    for tool in ("codesign", "hdiutil", "pkgutil", "security", "xcrun"):
        path = bindir / tool
        path.write_text(script, encoding="utf-8")
        path.chmod(0o755)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class PackageTests(MacProjectMixin, unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)
        host = mock.patch("fortressgd.core.macos.host_is_macos", return_value=True)
        host.start()
        self.addCleanup(host.stop)

    def _exported(self, *, path: str = "game.zip", dialect: bool = False, sign_packs: bool = False,
                  extra_options: str = "") -> Path:
        root = self._project(str(self.tmp), path=path, dialect=dialect, sign_packs=sign_packs,
                             extra_options=extra_options)
        proc = self._export(root)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        _write_fake_tools(root / "apple-bin")
        self.log = root / "apple.log"
        return root

    def _env(self, root: Path, **extra: str) -> dict:
        env = {
            "PATH": str(root / "apple-bin") + os.pathsep + os.environ.get("PATH", ""),
            "HOME": str(root),
            "FAKE_MAC_LOG": str(self.log),
        }
        env.update(extra)
        return env

    def _package(self, root: Path, out: str = "build/Game.dmg", env_extra: dict | None = None, **kwargs):
        return macos_package.package_preset(
            preset_name="macOS", out=out, cwd=root, environ=self._env(root, **(env_extra or {})), **kwargs
        )

    def _calls(self, tool: str) -> list[list[str]]:
        if not self.log.is_file():
            return []
        calls = [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]
        return [c[1:] for c in calls if c[0] == tool]

    def _signed_app_calls(self) -> list[list[str]]:
        return [c for c in self._calls("codesign") if "--sign" in c and c[-1].endswith(".app")]

    def _image_app(self, image: Path, dest: Path, prefix: str = "") -> Path:
        with tarfile.open(image) as tf:
            tf.extractall(dest)
        return dest / prefix / "Game.app"

    def _export_pack(self, root: Path) -> bytes:
        with MacBundle(root / "build" / "game.zip") as bundle:
            return bundle.pack.read_bytes()

    # --- .dmg ---------------------------------------------------------------

    def test_ad_hoc_dmg_holds_the_verified_pack(self) -> None:
        root = self._exported()
        export_zip = (root / "build" / "game.zip").read_bytes()
        result = self._package(root)
        self.assertEqual(result.signing, "adhoc")
        self.assertTrue(any("ad hoc" in w for w in result.warnings))
        out = root / "build" / "Game.dmg"
        self.assertTrue(out.is_file())
        # The export is left as it was.
        self.assertEqual((root / "build" / "game.zip").read_bytes(), export_zip)
        (create,) = [c for c in self._calls("hdiutil") if c[0] == "create"]
        self.assertEqual(create[create.index("-fs") + 1], "HFS+")
        self.assertEqual(create[create.index("-volname") + 1], "Game")
        (sign,) = self._signed_app_calls()
        self.assertEqual(sign[sign.index("--sign") + 1], "-")
        self.assertNotIn("--options", sign, "ad-hoc signing has no hardened runtime, as in Godot")
        app = self._image_app(out, self.tmp / "image")
        self.assertEqual(_sha((app / "Contents/Resources/Game.pck").read_bytes()), result.pack_sha256)
        self.assertEqual((app / "Contents/Resources/Game.pck").read_bytes(), self._export_pack(root))
        self.assertTrue(os.access(app / "Contents/MacOS/Game", os.X_OK))
        # The image was opened read-only and closed again.
        attach = [c for c in self._calls("hdiutil") if c[0] == "attach"][0]
        self.assertIn("-readonly", attach)
        self.assertTrue([c for c in self._calls("hdiutil") if c[0] == "detach"])
        # No dmg signature without an identity, as in Godot.
        self.assertFalse([c for c in self._calls("codesign") if c[-1].endswith(".dmg")])
        self.assertEqual(sorted(p.name for p in (root / "build").iterdir()), ["Game.dmg", "game.zip"])

    def test_identity_signs_with_hardened_runtime_and_the_preset_entitlements(self) -> None:
        extra = (
            "codesign/identity=\"Developer ID Application: Example (TEAM123)\"\n"
            "codesign/entitlements/camera=true\n"
            "codesign/entitlements/app_sandbox/enabled=true\n"
            "codesign/entitlements/app_sandbox/files_downloads=2\n"
            'codesign/entitlements/additional="<key>com.example.extra</key>\n<string>a \\"b\\"</string>"\n'
            'codesign/custom_options=PackedStringArray("--verbose")\n'
        )
        root = self._exported(extra_options=extra)
        result = self._package(root)
        self.assertEqual(result.signing, "identity")
        self.assertEqual(result.authority, "Developer ID Application: Example (TEAM123)")
        self.assertEqual(result.warnings, [])
        (sign,) = self._signed_app_calls()
        for flag in ("--timestamp", "--options", "runtime", "--force", "--verbose"):
            self.assertIn(flag, sign)
        app = self._image_app(root / "build" / "Game.dmg", self.tmp / "image")
        marker = json.loads((app / "Contents/_CodeSignature/fake.json").read_text(encoding="utf-8"))
        ents = plistlib.loads(marker["entitlements"].encode("utf-8"))
        self.assertEqual(ents, {
            "com.apple.security.device.camera": True,
            "com.apple.security.app-sandbox": True,
            "com.apple.security.files.downloads.read-write": True,
            "com.example.extra": 'a "b"',
        })
        dmg_signs = [c for c in self._calls("codesign") if c[-1].endswith(".dmg")]
        self.assertEqual(len(dmg_signs), 1)
        self.assertIn("Developer ID Application: Example (TEAM123)", dmg_signs[0])

    def test_identity_flag_wins_and_an_entitlements_file_is_used_as_is(self) -> None:
        root = self._exported(extra_options='codesign/identity="Developer ID Application: Preset"\n')
        ents = root / "my.entitlements"
        ents.write_text('<?xml version="1.0"?><plist version="1.0"><dict><key>k</key><true/></dict></plist>',
                        encoding="utf-8")
        self._package(root, identity="Developer ID Application: Flag", entitlements=str(ents))
        (sign,) = self._signed_app_calls()
        self.assertEqual(sign[sign.index("--sign") + 1], "Developer ID Application: Flag")
        app = self._image_app(root / "build" / "Game.dmg", self.tmp / "image")
        marker = json.loads((app / "Contents/_CodeSignature/fake.json").read_text(encoding="utf-8"))
        self.assertEqual(marker["entitlements"], ents.read_text(encoding="utf-8"))

    def _presigned(self, authority: str = "Developer ID Application: Godot (T1)") -> Path:
        root = self._exported(path="Game.app")
        app = root / "build" / "Game.app"
        pack = (app / "Contents/Resources/Game.pck").read_bytes()
        marker = app / "Contents/_CodeSignature/fake.json"
        marker.parent.mkdir(parents=True)
        marker.write_text(json.dumps({"identity": authority, "entitlements": "", "pack": _sha(pack)}),
                          encoding="utf-8")
        return root

    def test_keeps_a_valid_developer_id_signature(self) -> None:
        root = self._presigned()
        result = self._package(root, env_extra={"FAKE_IDENTITIES": "Developer ID Application: Godot (T1)"})
        self.assertEqual(result.signing, "kept")
        self.assertEqual(self._signed_app_calls(), [])
        dmg_signs = [c for c in self._calls("codesign") if c[-1].endswith(".dmg")]
        self.assertIn("Developer ID Application: Godot (T1)", dmg_signs[0])
        self.assertTrue(any("kept the app's signature" in w for w in result.warnings))

    def test_a_kept_signature_from_elsewhere_leaves_the_image_unsigned(self) -> None:
        root = self._presigned()
        result = self._package(root)
        self.assertEqual(result.signing, "kept")
        self.assertEqual([c for c in self._calls("codesign") if c[-1].endswith(".dmg")], [])
        self.assertTrue(any("the .dmg is not signed" in w for w in result.warnings))

    def test_a_kept_signature_refuses_entitlements(self) -> None:
        root = self._presigned()
        ents = root / "my.entitlements"
        ents.write_text("<plist/>", encoding="utf-8")
        with self.assertRaisesRegex(UserError, "--entitlements needs the app signed again"):
            self._package(root, entitlements=str(ents))

    def test_a_kept_non_developer_id_signature_is_not_notarized(self) -> None:
        root = self._presigned("Apple Development: Someone (T2)")
        with self.assertRaisesRegex(UserError, "cannot be notarized"):
            self._package(root, notarize_it=True, keychain_profile="p")
        self.assertFalse((root / "build" / "Game.dmg").exists())

    def test_app_store_preset_embeds_its_provisioning_profile(self) -> None:
        root = self._exported(extra_options='export/distribution_type=2\n'
                                            'codesign/provisioning_profile="certs/game.provisionprofile"\n'
                                            'codesign/apple_team_id="TEAM"\n')
        (root / "certs").mkdir()
        (root / "certs" / "game.provisionprofile").write_bytes(b"profile")
        self._package(root, identity="3rd Party Mac Developer Application: Example (TEAM)")
        app = self._image_app(root / "build" / "Game.dmg", self.tmp / "image")
        self.assertEqual((app / "Contents/embedded.provisionprofile").read_bytes(), b"profile")
        (root / "certs" / "game.provisionprofile").unlink()
        with self.assertRaisesRegex(UserError, "cannot read the provisioning profile"):
            self._package(root, identity="3rd Party Mac Developer Application: Example (TEAM)")

    def test_sign_packs_app_is_signed_again_and_still_verifies(self) -> None:
        root = self._exported(sign_packs=True)
        result = self._package(root, identity="Developer ID Application: Example (TEAM123)")
        self.assertEqual(result.signing, "identity")
        app = self._image_app(root / "build" / "Game.dmg", self.tmp / "image")
        # The signed pack, unchanged: verify (with sign_packs) ran on it in the image.
        self.assertEqual((app / "Contents/Resources/Game.pck").read_bytes(), self._export_pack(root))

    def test_dialect_app(self) -> None:
        root = self._exported(dialect=True)
        result = self._package(root)
        self.assertTrue((root / "build" / "Game.dmg").is_file())
        self.assertEqual(result.signing, "adhoc")

    # --- .pkg and notarization ----------------------------------------------------

    def test_pkg_signed_notarized_and_stapled(self) -> None:
        extra = ('codesign/identity="Developer ID Application: Example (TEAM123)"\n'
                 'codesign/installer_identity="Developer ID Installer: Example (TEAM123)"\n'
                 'codesign/apple_team_id="TEAM123"\n')
        root = self._exported(extra_options=extra)
        result = self._package(root, out="build/Game.pkg", notarize_it=True, keychain_profile="fgd-notary")
        self.assertTrue(result.notarized)
        (build,) = [c for c in self._calls("xcrun") if c[0] == "productbuild"]
        self.assertEqual(build[build.index("--sign") + 1], "Developer ID Installer: Example (TEAM123)")
        self.assertIn("/Applications", build)
        (submit,) = [c for c in self._calls("xcrun") if c[0] == "notarytool"]
        self.assertEqual(submit[submit.index("--keychain-profile") + 1], "fgd-notary")
        self.assertIn("--wait", submit)
        self.assertNotIn("--password", submit)
        self.assertNotIn("--team-id", submit, "a keychain profile carries the team")
        staples = [c for c in self._calls("xcrun") if c[0] == "stapler"]
        self.assertEqual([c[1] for c in staples], ["staple", "validate"])
        self.assertTrue([c for c in self._calls("pkgutil") if c[0] == "--expand-full"])
        app = self._image_app(root / "build" / "Game.pkg", self.tmp / "pkg", "Game.pkg/Payload")
        self.assertEqual(_sha((app / "Contents/Resources/Game.pck").read_bytes()), result.pack_sha256)

    def test_unsigned_pkg_warns(self) -> None:
        root = self._exported()
        result = self._package(root, out="build/Game.pkg")
        self.assertTrue(any("not signed" in w for w in result.warnings))
        (build,) = [c for c in self._calls("xcrun") if c[0] == "productbuild"]
        self.assertNotIn("--sign", build)

    def test_notarizes_with_an_api_key_from_the_environment(self) -> None:
        root = self._exported(extra_options='codesign/identity="Developer ID Application: E (T)"\n')
        key = root / "AuthKey_ABC.p8"
        key.write_text("key", encoding="utf-8")
        self._package(root, notarize_it=True, env_extra={
            macos_package.ENV_NOTARY_API_UUID: "issuer-uuid",
            macos_package.ENV_NOTARY_API_KEY: str(key),
            macos_package.ENV_NOTARY_API_KEY_ID: "ABC",
        })
        (submit,) = [c for c in self._calls("xcrun") if c[0] == "notarytool"]
        self.assertEqual(submit[submit.index("--issuer") + 1], "issuer-uuid")
        self.assertEqual(submit[submit.index("--key") + 1], str(key))
        self.assertEqual(submit[submit.index("--key-id") + 1], "ABC")

    def test_rejected_notarization_fails_and_writes_nothing(self) -> None:
        root = self._exported(extra_options='codesign/identity="Developer ID Application: E (T)"\n')
        with self.assertRaises(ToolError) as ctx:
            self._package(root, notarize_it=True, keychain_profile="p", env_extra={"FAKE_NOTARY_STATUS": "Invalid"})
        self.assertIn("Invalid", str(ctx.exception))
        self.assertIn("notarytool log req-1", ctx.exception.format())
        self.assertFalse((root / "build" / "Game.dmg").exists())
        self.assertEqual(sorted(p.name for p in (root / "build").iterdir()), ["game.zip"])

    def test_notarization_refusals(self) -> None:
        root = self._exported()
        with self.assertRaisesRegex(UserError, "ad-hoc signed app cannot be notarized"):
            self._package(root, notarize_it=True, keychain_profile="p")
        with self.assertRaisesRegex(UserError, "store-credentials"):
            self._package(root, identity="Developer ID Application: E (T)", notarize_it=True,
                          env_extra={macos_package.ENV_NOTARY_APPLE_ID: "me@example.com"})
        with self.assertRaisesRegex(UserError, "--notarize needs credentials"):
            self._package(root, identity="Developer ID Application: E (T)", notarize_it=True)
        with self.assertRaisesRegex(UserError, "Developer ID Installer"):
            self._package(root, out="build/Game.pkg", identity="Developer ID Application: E (T)",
                          notarize_it=True, keychain_profile="p")

    # --- checks -------------------------------------------------------------------

    def test_refuses_an_app_that_fails_verify(self) -> None:
        root = self._exported()
        export_zip = root / "build" / "game.zip"
        with zipfile.ZipFile(export_zip) as zf:
            entries = [(info, zf.read(info)) for info in zf.infolist()]
        with zipfile.ZipFile(export_zip, "w") as zf:
            for info, data in entries:
                if info.filename.endswith("MacOS/Game"):
                    data += b" FortressGD"
                zf.writestr(info, data)
        with self.assertRaises(VerifyError):
            self._package(root)
        self.assertEqual(self._calls("hdiutil"), [])

    def test_fails_when_the_image_does_not_hold_the_verified_pack(self) -> None:
        root = self._exported()
        with self.assertRaisesRegex(ToolError, "does not hold the verified pack"):
            self._package(root, env_extra={"FAKE_HDIUTIL_CORRUPT": "1"})
        self.assertFalse((root / "build" / "Game.dmg").exists())
        self.assertTrue([c for c in self._calls("hdiutil") if c[0] == "detach"], "the image is detached")

    def test_secret_never_reaches_apple_tools(self) -> None:
        root = self._exported()
        secret = (root / ".fortressgd.secret").read_text(encoding="utf-8").strip()
        seen = []
        real = macos_package.subprocess.run

        def spy(cmd, *a, **kw):
            seen.append(kw.get("env") or {})
            return real(cmd, *a, **kw)

        with mock.patch.object(macos_package.subprocess, "run", side_effect=spy):
            self._package(root, env_extra={"FORTRESSGD_SECRET": secret, "GODOT_SCRIPT_ENCRYPTION_KEY": "k"})
        self.assertTrue(seen)
        for env in seen:
            self.assertNotIn("FORTRESSGD_SECRET", env)
            self.assertNotIn("GODOT_SCRIPT_ENCRYPTION_KEY", env)
            self.assertNotIn(secret, json.dumps(env))

    def test_refusals_before_any_tool_runs(self) -> None:
        root = self._exported()
        with self.assertRaisesRegex(UserError, "must end in .dmg or .pkg"):
            self._package(root, out="build/Game.zip")
        with self.assertRaisesRegex(UserError, "on a Mac"), \
                mock.patch("fortressgd.core.macos.host_is_macos", return_value=False):
            self._package(root)
        (root / "build" / "game.zip").unlink()
        with self.assertRaises(UserError) as ctx:
            self._package(root)
        self.assertIn("fortressgd export", ctx.exception.format())
        self.assertEqual(self._calls("codesign"), [])

    def test_cli_refuses_off_a_mac(self) -> None:
        from tests.support import base_env, run_fortressgd

        if sys.platform == "darwin":
            self.skipTest("runs off a Mac")
        root = self._exported()
        proc = run_fortressgd("package", "--preset", "macOS", "--out", "build/Game.dmg", cwd=root, env=base_env())
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("on a Mac", proc.stderr)


class PackageHelperTests(unittest.TestCase):
    def test_preset_options_reads_multiline_strings(self) -> None:
        text = (
            "[preset.0]\nname=\"macOS\"\n[preset.0.options]\n"
            'a="one"\n'
            'codesign/entitlements/additional="<key>x</key>\n<string>q \\" \\\\ </string>"\n'
            "b=2\n[preset.1.options]\na=\"other\"\n"
        )
        opts = macos_package.preset_options(text, "0")
        self.assertEqual(opts["a"], "one")
        self.assertEqual(opts["codesign/entitlements/additional"], '<key>x</key>\n<string>q " \\ </string>')
        self.assertEqual(opts["b"], "2")

    def test_entitlements_follow_godot(self) -> None:
        empty = plistlib.loads(macos_package.entitlements_for_preset({}, ad_hoc=False, has_libraries=False))
        self.assertEqual(empty, {})
        ad_hoc_libs = plistlib.loads(macos_package.entitlements_for_preset({}, ad_hoc=True, has_libraries=True))
        self.assertEqual(ad_hoc_libs, {"com.apple.security.cs.disable-library-validation": True})
        store = plistlib.loads(macos_package.entitlements_for_preset({
            "export/distribution_type": "2",
            "codesign/provisioning_profile": "/p.provisionprofile",
            "codesign/apple_team_id": "TEAM",
            "application/bundle_identifier": "com.example.game",
            "codesign/entitlements/app_sandbox/files_user_selected": "1",
        }, ad_hoc=False, has_libraries=False))
        self.assertEqual(store, {
            "com.apple.developer.team-identifier": "TEAM",
            "com.apple.application-identifier": "TEAM.com.example.game",
        }, "sandbox file options apply only with the sandbox on")
        with self.assertRaisesRegex(UserError, "not valid plist"):
            macos_package.entitlements_for_preset({"codesign/entitlements/additional": "<key>x"},
                                                  ad_hoc=False, has_libraries=False)

    def _zip(self, path: Path, entries: list[tuple[str, bytes, int]]) -> None:
        with zipfile.ZipFile(path, "w") as zf:
            for name, data, mode in entries:
                info = zipfile.ZipInfo(name)
                info.create_system = 3
                info.external_attr = mode << 16
                zf.writestr(info, data)

    def test_extract_keeps_modes_and_links(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            self._zip(base / "a.zip", [
                ("G.app/Contents/MacOS/G", b"\xcf\xfa\xed\xfe", 0o100755),
                ("G.app/Contents/Resources/G.pck", b"pack", 0o100644),
                ("G.app/Contents/Frameworks/L.framework/Versions/A/L", b"\xcf\xfa\xed\xfe", 0o100755),
                ("G.app/Contents/Frameworks/L.framework/L", b"Versions/A/L", 0o120777),
                ("__MACOSX/junk", b"x", 0o100644),
            ])
            (base / "out").mkdir()
            app = macos_package.extract_app(base / "a.zip", base / "out")
            self.assertEqual(app, base / "out" / "G.app")
            self.assertTrue(os.access(app / "Contents/MacOS/G", os.X_OK))
            self.assertEqual(stat.S_IMODE((app / "Contents/Resources/G.pck").stat().st_mode), 0o644)
            link = app / "Contents/Frameworks/L.framework/L"
            self.assertTrue(link.is_symlink())
            self.assertEqual(os.readlink(link), "Versions/A/L")
            self.assertFalse((base / "out" / "__MACOSX").exists())

    def test_extract_refuses_escapes(self) -> None:
        cases = [
            [("G.app/Contents/Resources/G.pck", b"p", 0o100644), ("G.app/../evil", b"x", 0o100644)],
            [("G.app/Contents/Resources/G.pck", b"p", 0o100644), ("G.app/Contents/x", b"../../../etc", 0o120777)],
            [("G.app/Contents/Resources/G.pck", b"p", 0o100644), ("G.app/Contents/y", b"/etc/passwd", 0o120777)],
            # Each link stays in the app when made; together they leave it.
            [("G.app/a", b"x/y/../..", 0o120777), ("G.app/x", b".", 0o120777), ("G.app/y", b".", 0o120777),
             ("G.app/a/evil", b"x", 0o100644)],
            [("G.app/x", b".", 0o120777), ("G.app/a", b"x/x/x/../../..", 0o120777)],
            [("G.app/l", b"Contents", 0o120777), ("G.app/l", b"Contents", 0o120777)],
        ]
        for entries in cases:
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                self._zip(base / "a.zip", entries)
                (base / "out").mkdir()
                with self.assertRaises(UserError):
                    macos_package.extract_app(base / "a.zip", base / "out")
                self.assertFalse((base / "evil").exists())


if __name__ == "__main__":
    unittest.main()
