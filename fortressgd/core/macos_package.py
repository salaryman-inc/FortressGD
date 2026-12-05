"""Package a checked macOS app as a .dmg or .pkg, on a Mac (DESIGN.md §18.9, #92).

`fortressgd export` writes a macOS game as a .zip or .app, from the shared export
editor, which is a Linux build: Godot makes .dmg and .pkg only in a macOS editor.
`fortressgd package` takes that app and does what Godot's macOS exporter does after
writing the pack, with Apple's own tools:

1. verify the app against .fortressgd.toml, as `fortressgd verify` does;
2. sign a copy of it, inside out, with the preset's identity and entitlements
   (mapped from the preset as Godot maps them), unless it already carries a valid
   Developer ID signature and no identity was asked for;
3. make the .dmg (hdiutil) or .pkg (productbuild), and sign it;
4. notarize and staple it when asked;
5. open the result read-only, and check that it holds the verified pack, byte for
   byte, that the app in it verifies, and that its code signature is valid.

The export itself is never changed. No password is put on a command line:
notarization takes a keychain profile (``xcrun notarytool store-credentials``) or
an App Store Connect API key file.
"""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Iterator, Sequence

from fortressgd.core.errors import NEXT_EXPORT, NEXT_HELP, ToolError, UserError

PACKAGE_SUFFIXES = (".dmg", ".pkg")

# Godot's environment variables for the preset's notarization options
# (platform/macos/export/export_plugin.h), read the same way: the preset first.
ENV_NOTARY_API_UUID = "GODOT_MACOS_NOTARIZATION_API_UUID"
ENV_NOTARY_API_KEY = "GODOT_MACOS_NOTARIZATION_API_KEY"
ENV_NOTARY_API_KEY_ID = "GODOT_MACOS_NOTARIZATION_API_KEY_ID"
ENV_NOTARY_APPLE_ID = "GODOT_MACOS_NOTARIZATION_APPLE_ID_NAME"
ENV_PROVISIONING_PROFILE = "GODOT_MACOS_CODESIGN_PROVISIONING_PROFILE"
DEVELOPER_ID_APP = "Developer ID Application:"

# Never handed to Apple's tools.
_DROPPED_ENV = ("FORTRESSGD_SECRET", "GODOT_SCRIPT_ENCRYPTION_KEY", "SCRIPT_AES256_ENCRYPTION_KEY",
                "GODOT_MACOS_NOTARIZATION_APPLE_ID_PASSWORD")

_MACHO_MAGIC = {
    b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
}

# codesign/entitlements/<option> → entitlement key, as Godot 4.7's macOS exporter
# writes them (EditorExportPlatformMacOS::export_project).
_BOOL_ENTITLEMENTS = (
    ("allow_jit_code_execution", "com.apple.security.cs.allow-jit"),
    ("allow_unsigned_executable_memory", "com.apple.security.cs.allow-unsigned-executable-memory"),
    ("allow_dyld_environment_variables", "com.apple.security.cs.allow-dyld-environment-variables"),
    ("disable_library_validation", "com.apple.security.cs.disable-library-validation"),
    ("audio_input", "com.apple.security.device.audio-input"),
    ("camera", "com.apple.security.device.camera"),
    ("location", "com.apple.security.personal-information.location"),
    ("address_book", "com.apple.security.personal-information.addressbook"),
    ("calendars", "com.apple.security.personal-information.calendars"),
    ("photos_library", "com.apple.security.personal-information.photos-library"),
    ("apple_events", "com.apple.security.automation.apple-events"),
    ("debugging", "com.apple.security.get-task-allow"),
)
_SANDBOX_BOOL_ENTITLEMENTS = (
    ("network_server", "com.apple.security.network.server"),
    ("network_client", "com.apple.security.network.client"),
    ("device_usb", "com.apple.security.device.usb"),
    ("device_bluetooth", "com.apple.security.device.bluetooth"),
)
_SANDBOX_FILE_ENTITLEMENTS = ("downloads", "pictures", "music", "movies", "user_selected")


def package_command(preset: str, out: str) -> str:
    return 'fortressgd package --preset "{0}" --out {1}'.format(preset, out)


# --- the preset ---------------------------------------------------------------


def _unescape(value: str) -> str:
    out, i = [], 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value):
            nxt = value[i + 1]
            out.append({"n": "\n", "t": "\t", '"': '"', "\\": "\\"}.get(nxt, "\\" + nxt))
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def preset_options(presets_text: str, index: str) -> dict[str, str]:
    """The [preset.<index>.options] values, with quoted strings that span lines (as
    Godot writes codesign/entitlements/additional) read whole and unescaped."""
    want = "[preset.{0}.options]".format(index)
    options: dict[str, str] = {}
    lines = presets_text.splitlines()
    inside = False
    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        i += 1
        if stripped.startswith("[") and stripped.endswith("]"):
            inside = stripped == want
            continue
        if not inside or "=" not in stripped or stripped.startswith(";"):
            continue
        key, _, rest = stripped.partition("=")
        rest = rest.strip()
        if rest.startswith('"'):
            text = rest[1:]
            # A closing quote is one not escaped by an odd run of backslashes.
            while not re.search(r'(?<!\\)(\\\\)*"\s*$', text) and i < len(lines):
                text += "\n" + lines[i]
                i += 1
            text = re.sub(r'"\s*$', "", text, count=1)
            options[key.strip()] = _unescape(text)
        else:
            options[key.strip()] = rest
    return options


def _bool(options: dict[str, str], key: str) -> bool:
    return options.get(key, "false").strip().lower() == "true"


def _int(options: dict[str, str], key: str) -> int:
    try:
        return int(options.get(key, "0").strip())
    except ValueError:
        return 0


def _string_array(value: str) -> list[str]:
    """PackedStringArray("a", "b") → ["a", "b"]."""
    return [_unescape(m) for m in re.findall(r'"((?:[^"\\]|\\.)*)"', value or "")]


def entitlements_for_preset(options: dict[str, str], *, ad_hoc: bool, has_libraries: bool) -> bytes:
    """The entitlements plist Godot 4.7 writes for these preset options."""
    keys: list[tuple[str, str | None]] = []
    for option, key in _BOOL_ENTITLEMENTS:
        on = _bool(options, "codesign/entitlements/" + option)
        if option == "disable_library_validation" and has_libraries and ad_hoc:
            # Godot: ad-hoc signed apps need it to load dynamic libraries.
            on = True
        if on:
            keys.append((key, None))
    if _int(options, "export/distribution_type") == 2:
        profile = options.get("codesign/provisioning_profile", "")
        team = options.get("codesign/apple_team_id", "")
        bundle_id = options.get("application/bundle_identifier", "")
        if profile and team:
            keys.append(("com.apple.developer.team-identifier", team))
            keys.append(("com.apple.application-identifier", "{0}.{1}".format(team, bundle_id)))
    if _bool(options, "codesign/entitlements/app_sandbox/enabled"):
        keys.append(("com.apple.security.app-sandbox", None))
        for option, key in _SANDBOX_BOOL_ENTITLEMENTS:
            if _bool(options, "codesign/entitlements/app_sandbox/" + option):
                keys.append((key, None))
        # Godot 4.6.2 and 4.7.2 write com.apple.security.files.<kind>.*, also for pictures,
        # music and movies (Apple documents com.apple.security.assets.* for those).
        for kind in _SANDBOX_FILE_ENTITLEMENTS:
            level = _int(options, "codesign/entitlements/app_sandbox/files_" + kind)
            name = kind.replace("_", "-")
            if level == 1:
                keys.append(("com.apple.security.files.{0}.read-only".format(name), None))
            elif level == 2:
                keys.append(("com.apple.security.files.{0}.read-write".format(name), None))
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
        '<plist version="1.0">',
        "<dict>",
    ]
    for key, value in keys:
        lines.append("<key>{0}</key>".format(key))
        lines.append("<true/>" if value is None else "<string>{0}</string>".format(_xml(value)))
    additional = options.get("codesign/entitlements/additional", "")
    if additional.strip():
        lines.append(additional)
    lines += ["</dict>", "</plist>", ""]
    data = "\n".join(lines).encode("utf-8")
    try:
        plistlib.loads(data)
    except Exception as exc:  # malformed additional entitlements
        raise UserError(
            "the preset's codesign/entitlements/additional is not valid plist XML: {0}".format(exc),
            NEXT_EXPORT,
        ) from exc
    return data


def _xml(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


# --- Apple's tools ---------------------------------------------------------------


def _tool_env(environ: dict[str, str]) -> dict[str, str]:
    from fortressgd.core.macos import tool_environ

    env = tool_environ(environ)
    for name in _DROPPED_ENV:
        env.pop(name, None)
    return env


def _run(cmd: Sequence[str], env: dict[str, str], what: str) -> str:
    try:
        proc = subprocess.run(list(cmd), capture_output=True, text=True, env=env)
    except OSError as exc:
        raise ToolError("{0}: cannot run {1}: {2}".format(what, cmd[0], exc), "xcode-select --install") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise ToolError(
            "{0} failed (exit {1}){2}".format(what, proc.returncode, ":\n" + detail if detail else ""),
            "fix the error above, then: fortressgd package",
        )
    return (proc.stdout or "") + (proc.stderr or "")


def _require_tools(env: dict[str, str], tools: Sequence[str]) -> None:
    missing = [t for t in tools if shutil.which(t, path=env.get("PATH", "")) is None]
    if missing:
        raise ToolError(
            "packaging a macOS app needs {0} on PATH".format(", ".join(missing)),
            "xcode-select --install",
        )


def _signature(path: Path, env: dict[str, str]) -> tuple[bool, str]:
    """(valid, authority): authority is "adhoc", a Developer ID name, or "" when unsigned."""
    try:
        verify = subprocess.run(["codesign", "--verify", "--strict", "--deep", str(path)],
                                capture_output=True, text=True, env=env)
        show = subprocess.run(["codesign", "-dv", "--verbose=2", str(path)],
                              capture_output=True, text=True, env=env)
    except OSError as exc:
        raise ToolError("cannot run codesign: {0}".format(exc), "xcode-select --install") from exc
    text = (show.stdout or "") + (show.stderr or "")
    authority = ""
    if show.returncode == 0:
        if re.search(r"^Signature=adhoc", text, re.M):
            authority = "adhoc"
        else:
            m = re.search(r"^Authority=(.+)$", text, re.M)
            authority = m.group(1).strip() if m else "adhoc"
    return verify.returncode == 0, authority


def _has_identity(name: str, env: dict[str, str]) -> bool:
    """Whether exactly one valid code signing identity of that name is in the keychains."""
    try:
        proc = subprocess.run(["security", "find-identity", "-v", "-p", "codesigning"], capture_output=True,
                              text=True, env=env)
    except OSError:
        return False
    if proc.returncode != 0:
        return False
    names = re.findall(r'^\s*\d+\)\s+[0-9A-F]{40}\s+"(.*)"', proc.stdout, re.M)
    return names.count(name) == 1


# --- the app ---------------------------------------------------------------------


def _safe_member(name: str, app_dir: str) -> PurePosixPath | None:
    rel = PurePosixPath(name)
    if rel.is_absolute() or ".." in rel.parts:
        raise UserError("unsafe path in the exported app: {0}".format(name), NEXT_EXPORT)
    if not rel.parts or rel.parts[0] != app_dir:
        return None
    return rel


def extract_app(zip_path: Path, dest_dir: Path) -> Path:
    """Unpack the one app bundle in a Godot .zip export into dest_dir, keeping file
    modes and symlinks (frameworks use them). Refuses paths and links that leave it."""
    from fortressgd.core.macos_bundle import _zip_pack_entries

    with zipfile.ZipFile(zip_path) as zf:
        found = _zip_pack_entries(zf.namelist())
        if len(found) != 1:
            raise UserError("{0} does not hold one app bundle".format(zip_path.name), NEXT_EXPORT)
        app_dir = found[0].group(1)
        root = (dest_dir / app_dir).resolve()

        def inside(path: Path) -> bool:
            real = Path(os.path.realpath(path))
            return real == root or root in real.parents

        def refuse(info: zipfile.ZipInfo, why: str) -> UserError:
            return UserError("{0} in {1}: {2}".format(why, zip_path.name, info.filename), NEXT_EXPORT)

        # Directories and files first, symlinks last: no link exists yet while
        # anything is written, so no chain of links can redirect a write.
        links: list[tuple[zipfile.ZipInfo, Path, str]] = []
        seen: set[PurePosixPath] = set()
        for info in zf.infolist():
            rel = _safe_member(info.filename, app_dir)
            if rel is None:
                continue
            if rel in seen:
                raise refuse(info, "a duplicate entry")
            seen.add(rel)
            target = dest_dir.joinpath(*rel.parts)
            mode = info.external_attr >> 16
            if info.is_dir() or info.filename.endswith("/"):
                target.mkdir(parents=True, exist_ok=True)
                continue
            if stat.S_ISLNK(mode):
                link = zf.read(info).decode("utf-8")
                if os.path.isabs(link):
                    raise refuse(info, "a symlink leaving the app")
                links.append((info, target, link))
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            if not inside(target.parent) or target.exists():
                raise refuse(info, "an unexpected entry")
            with zf.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out, 1 << 20)
            perm = stat.S_IMODE(mode)
            os.chmod(target, perm if perm else 0o644)
        for info, target, link in links:
            target.parent.mkdir(parents=True, exist_ok=True)
            if not inside(target.parent) or os.path.lexists(target):
                raise refuse(info, "an unexpected entry")
            os.symlink(link, target)
        # Now that every link exists, each must still resolve inside the app.
        for info, target, link in links:
            if not inside(target):
                raise refuse(info, "a symlink leaving the app")
    return dest_dir / app_dir


def _copy_app(artifact: Path, dest_dir: Path) -> Path:
    if artifact.is_dir():
        dest = dest_dir / artifact.name
        shutil.copytree(artifact, dest, symlinks=True)
        return dest
    return extract_app(artifact, dest_dir)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_macho(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(4) in _MACHO_MAGIC
    except OSError:
        return False


def _nested_code(app: Path) -> list[Path]:
    """Libraries and frameworks inside the app, signed before the app itself."""
    found: list[Path] = []
    for sub in ("Frameworks", "PlugIns"):
        folder = app / "Contents" / sub
        if not folder.is_dir():
            continue
        for entry in sorted(folder.iterdir()):
            if entry.is_symlink():
                continue
            if entry.is_dir() and entry.suffix in (".framework", ".bundle", ".plugin"):
                found.append(entry)
            elif entry.is_file() and _is_macho(entry):
                found.append(entry)
    return found


@dataclass
class SignPlan:
    identity: str  # "-" for ad hoc
    entitlements: bytes | None
    custom_options: list[str] = field(default_factory=list)
    keep_existing: bool = False
    authority: str = ""

    @property
    def ad_hoc(self) -> bool:
        return self.identity in ("", "-")


def _codesign_args(plan: SignPlan, ent_path: Path | None) -> list[str]:
    args = ["codesign", "--force"]
    if not plan.ad_hoc:
        args += ["--timestamp", "--options", "runtime"]
    if ent_path is not None:
        args += ["--entitlements", str(ent_path)]
    args += [a for a in (s.strip() for s in plan.custom_options) if a]
    args += ["--sign", "-" if plan.ad_hoc else plan.identity]
    return args


def sign_app(app: Path, plan: SignPlan, work: Path, env: dict[str, str]) -> None:
    ent_path = None
    if plan.entitlements is not None:
        ent_path = work / "entitlements.plist"
        ent_path.write_bytes(plan.entitlements)
    base = _codesign_args(plan, ent_path)
    for nested in _nested_code(app):
        _run(base + [str(nested)], env, "codesign {0}".format(nested.name))
    _run(base + [str(app)], env, "codesign {0}".format(app.name))


# --- containers ------------------------------------------------------------------


def make_dmg(app: Path, out: Path, volume: str, env: dict[str, str]) -> None:
    # As Godot: an HFS+ image of a folder that holds the app.
    _run(["hdiutil", "create", str(out), "-volname", volume, "-fs", "HFS+", "-srcfolder", str(app.parent)],
         env, "hdiutil create")


def make_pkg(app: Path, out: Path, installer_identity: str, env: dict[str, str]) -> None:
    args = ["xcrun", "productbuild", "--component", str(app), "/Applications"]
    if installer_identity:
        args += ["--timestamp", "--sign", installer_identity]
    args += ["--quiet", str(out)]
    _run(args, env, "productbuild")


@contextmanager
def opened_container(path: Path, work: Path, env: dict[str, str]) -> Iterator[Path]:
    """The app inside a .dmg (mounted read-only) or a .pkg (expanded)."""
    if path.suffix == ".dmg":
        # Outside `work`: if the image cannot be detached, removing `work` must not
        # walk into the mounted volume and hide the error that got us here.
        mount = Path(tempfile.mkdtemp(prefix="fortressgd-mount-"))
        try:
            _run(["hdiutil", "attach", "-readonly", "-nobrowse", "-noautoopen", "-mountpoint", str(mount),
                  str(path)], env, "hdiutil attach")
        except BaseException:
            shutil.rmtree(mount, ignore_errors=True)
            raise
        try:
            apps = sorted(p for p in mount.iterdir() if p.suffix == ".app" and p.is_dir())
            if len(apps) != 1:
                raise ToolError("{0} holds {1} apps, expected one".format(path.name, len(apps)), NEXT_HELP)
            yield apps[0]
        finally:
            detach = subprocess.run(["hdiutil", "detach", str(mount)], capture_output=True, text=True, env=env)
            if detach.returncode != 0:
                detach = subprocess.run(["hdiutil", "detach", "-force", str(mount)], capture_output=True, text=True,
                                        env=env)
            if detach.returncode == 0:
                shutil.rmtree(mount, ignore_errors=True)
            else:
                sys.stderr.write("fortressgd: warning: could not detach {0} from {1}; run `hdiutil detach -force "
                                 "{1}`\n".format(path.name, mount))
    else:
        expanded = work / "expanded"
        _run(["pkgutil", "--expand-full", str(path), str(expanded)], env, "pkgutil --expand-full")
        apps = sorted(p for p in expanded.rglob("*.app") if p.parent.name == "Payload" and p.is_dir())
        if len(apps) != 1:
            raise ToolError("{0} holds {1} apps, expected one".format(path.name, len(apps)), NEXT_HELP)
        yield apps[0]


# --- notarization ----------------------------------------------------------------


def _preset_or_env(options: dict[str, str], key: str, env_name: str, environ: dict[str, str]) -> str:
    return (options.get(key) or "").strip() or (environ.get(env_name) or "").strip()


def notary_credentials(options: dict[str, str], environ: dict[str, str], keychain_profile: str | None) -> list[str]:
    if keychain_profile:
        return ["--keychain-profile", keychain_profile]
    issuer = _preset_or_env(options, "notarization/api_uuid", ENV_NOTARY_API_UUID, environ)
    key = _preset_or_env(options, "notarization/api_key", ENV_NOTARY_API_KEY, environ)
    key_id = _preset_or_env(options, "notarization/api_key_id", ENV_NOTARY_API_KEY_ID, environ)
    if issuer and key and key_id:
        if not Path(key).is_file():
            raise UserError("the App Store Connect API key file does not exist: {0}".format(key), NEXT_HELP)
        return ["--issuer", issuer, "--key", key, "--key-id", key_id]
    if _preset_or_env(options, "notarization/apple_id_name", ENV_NOTARY_APPLE_ID, environ):
        raise UserError(
            "notarizing with an Apple ID would put its password on a command line; store it in the "
            "keychain once with `xcrun notarytool store-credentials NAME`, then pass --keychain-profile NAME",
            NEXT_HELP,
        )
    raise UserError(
        "--notarize needs credentials: --keychain-profile NAME (from `xcrun notarytool "
        "store-credentials`), or an App Store Connect API key in the preset's notarization/api_uuid, "
        "notarization/api_key and notarization/api_key_id (or {0}, {1}, {2})".format(
            ENV_NOTARY_API_UUID, ENV_NOTARY_API_KEY, ENV_NOTARY_API_KEY_ID
        ),
        NEXT_HELP,
    )


def notarize(path: Path, credentials: list[str], team_id: str, env: dict[str, str]) -> str:
    args = ["xcrun", "notarytool", "submit", str(path), "--wait", "--no-progress", "--output-format", "json"]
    args += credentials
    # As Godot 4.6.2 and 4.7.2 do, with an API key too.
    if team_id and "--keychain-profile" not in credentials:
        args += ["--team-id", team_id]
    out = _run(args, env, "notarytool submit")
    status, request = "", ""
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                data = json.loads(line)
            except ValueError:
                continue
            status, request = str(data.get("status", "")), str(data.get("id", ""))
    if status != "Accepted":
        raise ToolError(
            "notarization of {0} ended with status {1!r}".format(path.name, status or "unknown"),
            "xcrun notarytool log {0} (with the same credentials)".format(request or "<request id>"),
        )
    _run(["xcrun", "stapler", "staple", str(path)], env, "stapler staple")
    _run(["xcrun", "stapler", "validate", str(path)], env, "stapler validate")
    return request


# --- the command -----------------------------------------------------------------


@dataclass
class PackageResult:
    out: Path
    app_name: str
    pack_sha256: str
    signing: str  # "kept", "identity" or "adhoc"
    authority: str
    notarized: bool
    warnings: list[str] = field(default_factory=list)


def _load_secret(cfg: dict, secret_file: str | None, environ: dict[str, str], root: Path) -> bytes | None:
    from fortressgd.core.secret import load_secret_hex, secret_bytes_from_hex, secret_status
    from fortressgd.core.verify import config_needs_secret

    present = secret_status(secret_file=secret_file, environ=environ, cwd=root)
    if config_needs_secret(cfg) or present["state"] == "present":
        return secret_bytes_from_hex(load_secret_hex(secret_file=secret_file, environ=environ, cwd=root))
    return None


def package_preset(
    *,
    preset_name: str,
    out: str,
    cwd: Path | None = None,
    secret_file: str | None = None,
    environ: dict[str, str] | None = None,
    identity: str | None = None,
    installer_identity: str | None = None,
    entitlements: str | None = None,
    notarize_it: bool = False,
    keychain_profile: str | None = None,
) -> PackageResult:
    from fortressgd.core.export import (
        PRESETS_NAME,
        fgd_platform_for_preset,
        find_preset,
        load_project_config,
        parse_export_presets,
    )
    from fortressgd.core.macos import host_is_macos
    from fortressgd.core.macos_bundle import MacBundle, is_macos_bundle
    from fortressgd.core.project import require_godot_root
    from fortressgd.core.verify import find_source_map, verify_with_config

    env_in = dict(os.environ if environ is None else environ)
    root = require_godot_root(cwd if cwd is not None else Path.cwd())
    out_path = Path(out)
    if not out_path.is_absolute():
        out_path = (cwd if cwd is not None else Path.cwd()) / out_path
    if out_path.suffix.lower() not in PACKAGE_SUFFIXES:
        raise UserError("--out must end in .dmg or .pkg: {0}".format(out), NEXT_HELP)
    suffix = out_path.suffix.lower()
    if not host_is_macos():
        raise UserError(
            "a .dmg or .pkg is made with Apple's tools (hdiutil, productbuild, codesign), on a Mac; "
            "export the app anywhere, then package it on a Mac",
            "on a Mac: " + package_command(preset_name, out),
        )
    cfg = load_project_config(root)
    presets_path = root / PRESETS_NAME
    if not presets_path.is_file():
        raise UserError("missing {0}".format(PRESETS_NAME), NEXT_EXPORT)
    text = presets_path.read_text(encoding="utf-8")
    preset = find_preset(parse_export_presets(text), preset_name)
    if fgd_platform_for_preset(preset) != "macos":
        raise UserError('export preset "{0}" is not a macOS preset'.format(preset_name), NEXT_HELP)
    options = preset_options(text, preset["_index"])
    artifact = root / str(preset.get("export_path") or "")
    if not str(preset.get("export_path") or "").strip() or not is_macos_bundle(artifact):
        raise UserError(
            'no exported macOS app at {0}; export it first'.format(preset.get("export_path") or "(no export path)"),
            'fortressgd export --preset "{0}"'.format(preset_name),
        )
    if options.get("codesign/entitlements/app_sandbox/helper_executables", "").strip() not in ("", "[]", "Array[String]([])"):
        raise UserError(
            "the preset embeds sandbox helper executables, which `fortressgd package` does not sign yet; "
            "package this app by hand",
            NEXT_HELP,
        )

    env = _tool_env(env_in)
    _require_tools(env, ["codesign", "xcrun", "hdiutil" if suffix == ".dmg" else "pkgutil"])

    # 1. The app must verify as it is.
    secret = _load_secret(cfg, secret_file, env_in, root)
    source_map = find_source_map(root, artifact)
    verify_with_config(artifact, cfg, secret, source_map=source_map, project_root=root)
    with MacBundle(artifact) as bundle:
        pack_sha = _sha256(bundle.pack)
        pack_name = bundle.pack.name

    # 2. Signing.
    requested = (identity if identity is not None else options.get("codesign/identity", "")).strip()
    warnings: list[str] = []
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="fortressgd-package-") as work_name:
        work = Path(work_name)
        stage = work / "stage"
        stage.mkdir()
        app = _copy_app(artifact, stage)
        with MacBundle(app) as copied:
            if _sha256(copied.pack) != pack_sha:
                raise ToolError("the copied app's pack differs from the verified one", NEXT_HELP)

        valid, authority = _signature(app, env)
        plan = SignPlan(identity=requested or "-", entitlements=None,
                        custom_options=_string_array(options.get("codesign/custom_options", "")))
        if identity is None and valid and authority not in ("", "adhoc"):
            if entitlements:
                raise UserError("--entitlements needs the app signed again: pass --identity too (the app "
                                "keeps its signature by {0} otherwise)".format(authority), NEXT_HELP)
            if notarize_it and not authority.startswith(DEVELOPER_ID_APP):
                raise UserError("the app is signed by {0}, which cannot be notarized: pass --identity "
                                "\"{1} ...\"".format(authority, DEVELOPER_ID_APP), NEXT_HELP)
            plan.keep_existing = True
            plan.authority = authority
            warnings.append("kept the app's signature by {0}; the preset's entitlements and provisioning profile "
                            "are not applied (pass --identity to sign it again)".format(authority))
        else:
            if entitlements:
                ent = Path(entitlements)
            elif options.get("codesign/entitlements/custom_file", "").strip():
                ent = Path(options["codesign/entitlements/custom_file"].strip())
                if not ent.is_absolute():
                    ent = root / ent
            else:
                ent = None
            if ent is not None:
                try:
                    plan.entitlements = ent.read_bytes()
                except OSError as exc:
                    raise UserError("cannot read the entitlements file {0}: {1}".format(ent, exc), NEXT_HELP) from exc
            else:
                plan.entitlements = entitlements_for_preset(
                    options, ad_hoc=plan.ad_hoc, has_libraries=bool(_nested_code(app))
                )
            if _int(options, "export/distribution_type") == 2:
                profile = _preset_or_env(options, "codesign/provisioning_profile", ENV_PROVISIONING_PROFILE, env_in)
                if profile:
                    src = Path(profile).expanduser()
                    if not src.is_absolute():
                        src = root / src
                    try:
                        shutil.copyfile(src, app / "Contents" / "embedded.provisionprofile")
                    except OSError as exc:
                        raise UserError("cannot read the provisioning profile {0}: {1}".format(src, exc),
                                        NEXT_HELP) from exc
            sign_app(app, plan, work, env)
            plan.authority = "adhoc" if plan.ad_hoc else plan.identity
            if plan.ad_hoc:
                warnings.append(
                    "signed ad hoc: Gatekeeper blocks an ad-hoc signed app downloaded from the internet, and "
                    "it cannot be notarized; pass --identity \"Developer ID Application: ...\" (or set the "
                    "preset's codesign/identity) for a release"
                )
        valid, authority = _signature(app, env)
        if not valid:
            raise ToolError("the signed app does not pass codesign --verify --strict --deep", NEXT_HELP)

        if notarize_it and authority in ("", "adhoc"):
            raise UserError("an ad-hoc signed app cannot be notarized; sign it with a Developer ID identity",
                            NEXT_HELP)
        installer = (installer_identity if installer_identity is not None
                     else options.get("codesign/installer_identity", "")).strip()
        if suffix == ".pkg" and notarize_it and not installer:
            raise UserError("notarizing a .pkg needs it signed with a Developer ID Installer identity "
                            "(--installer-identity or the preset's codesign/installer_identity)", NEXT_HELP)
        credentials = notary_credentials(options, env_in, keychain_profile) if notarize_it else []

        # 3. The container, written next to the output and moved into place at the end.
        tmp_dir = Path(tempfile.mkdtemp(prefix=".fortressgd-package-", dir=str(out_path.parent)))
        try:
            built = tmp_dir / out_path.name
            if suffix == ".dmg":
                make_dmg(app, built, app.stem, env)
                if authority not in ("", "adhoc"):
                    # As Godot: a signed app's image is signed with the same identity,
                    # when this Mac has it (a kept signature may come from elsewhere).
                    dmg_identity = plan.authority if plan.keep_existing else plan.identity
                    if not plan.keep_existing or _has_identity(dmg_identity, env):
                        _run(["codesign", "--force", "--timestamp", "--sign", dmg_identity, str(built)],
                             env, "codesign {0}".format(built.name))
                    else:
                        warnings.append("the .dmg is not signed: no identity {0} in this Mac's keychains "
                                        "(pass --identity to sign the app and the image)".format(dmg_identity))
            else:
                make_pkg(app, built, installer, env)
                if not installer:
                    warnings.append("the .pkg is not signed: set --installer-identity "
                                    "(\"Developer ID Installer: ...\" or \"3rd Party Mac Developer Installer: ...\")")

            # 4. Notarization.
            if notarize_it:
                notarize(built, credentials, options.get("codesign/apple_team_id", "").strip(), env)

            # 5. Check what will ship.
            check = work / "check"
            check.mkdir()
            with opened_container(built, check, env) as shipped:
                with MacBundle(shipped) as inside:
                    if inside.pack.name != pack_name or _sha256(inside.pack) != pack_sha:
                        raise ToolError("{0} does not hold the verified pack".format(built.name), NEXT_HELP)
                verify_with_config(shipped, cfg, secret, source_map=source_map, project_root=root)
                ok, _auth = _signature(shipped, env)
                if not ok:
                    raise ToolError("the app in {0} does not pass codesign --verify".format(built.name), NEXT_HELP)
            os.replace(built, out_path)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    return PackageResult(
        out=out_path,
        app_name=app.name,
        pack_sha256=pack_sha,
        signing="kept" if plan.keep_existing else ("adhoc" if authority == "adhoc" else "identity"),
        authority=authority,
        notarized=notarize_it,
        warnings=warnings,
    )


def format_package_ok(result: PackageResult, cwd: Path) -> str:
    try:
        shown = result.out.resolve().relative_to(cwd.resolve()).as_posix()
    except ValueError:
        shown = str(result.out)
    signing = {
        "kept": "kept the app's signature ({0})".format(result.authority),
        "identity": "signed with {0}".format(result.authority),
        "adhoc": "signed ad hoc",
    }[result.signing]
    lines = [
        "Wrote {0}: {1}, {2}{3}".format(shown, result.app_name, signing,
                                        ", notarized and stapled" if result.notarized else ""),
        "It holds the verified pack (sha256 {0}).".format(result.pack_sha256[:16]),
    ]
    lines += ["warning: " + w for w in result.warnings]
    return "\n".join(lines)
