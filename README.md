# FortressGD

[![Unpacker canary](https://github.com/salaryman-inc/FortressGD/actions/workflows/canary.yml/badge.svg?branch=main)](https://github.com/salaryman-inc/FortressGD/actions/workflows/canary.yml)

Open-source **release toolchain** for Godot 4. Not a fork. Not DRM. Not anti-cheat.

> Export a Godot game that stock GDRE/KeyDot cannot one-click recover, without maintaining a fork. This raises the cost of automated recovery. It does not make a local client unextractable.

Designers keep the official Godot editor. Custom **export templates** are built in Docker or CI from a pinned Godot tag plus a small patch quilt. Production exports refuse to ship source, and `fortressgd verify` fails CI if they did.

Supported engine tags: **Godot 4.6.2** and **4.7.2** stable (`4.7` and `4.7.x` in config mean 4.7.2). Other 4.7 patch releases are not supported until they have a patch folder. See [`DESIGN.md`](DESIGN.md) §4.

Start with leak checks on the official editor — no Docker, no custom templates. Add derived-key encryption, pack dialect, and mangling when you are ready to ship a Release PCK.

---

## Features

**Export hygiene**

- Production presets skip GDScript **text**, C# source files, .NET `.pdb` symbols, DCC work files, plugin internals, and source maps unless you allowlist a path
- **Shaders:** Godot ships `.gdshader` / `.gdshaderinc` as text, since the runtime compiles them. `verify` fails if a packed shader still contains `//` or `/* */` comments. Turn on `[production].minify_shaders` and export strips comments, indentation and needless spaces (your files are left as they are), or list the path in `[filters].include` to accept it. Identifiers are not renamed, and shader code embedded in scenes and resources is not minified or checked yet
- **C# projects are not supported yet.** `doctor` and `export` refuse a Godot .NET project (a `*.csproj` at the root, or `.godot/mono`). FortressGD templates have no .NET module, so C# scripts would not run; the managed assemblies ship outside the encrypted, signed pack; and they decompile to near-original C#. Support is tracked in [#44](https://github.com/salaryman-inc/FortressGD/issues/44); see also [`THREAT_MODEL.md`](THREAT_MODEL.md)
- Official-editor workflow: add the `fortressgd_production` feature tag and export as usual
- `fortressgd verify` lists packed paths and fails CI if excluded files leaked. It also fails on bytes that must not ship: the secret or a key derived from it, and on protected builds strings naming FortressGD, the stock strings KeyDot searches for, and a stock pack header in a dialect build. `--executable PATH` scans the game executable too

**Derived encryption key**

- PCK AES-256 key is derived from the project secret (`FGD-KDF-1`, HKDF-SHA256) when the template is built. The template never holds it as a raw 32-byte blob next to a known error string
- **Per-build code:** the code that stores and decodes the key and the dialect values is generated per `(secret, Godot version, key_epoch)`. The key is split into 3–8 pieces of random sizes, each stored under its own chain of operations and decoded by its own routine, with each operation emitted in one of several equal code forms chosen per build (DESIGN.md §18.3). A tool written to read the key out of one build without running it should not work on a build with another secret or epoch; the e2e workflow checks this with a reference extractor and a machine-code comparison. That shows builds differ. It does not show that no static extractor for FortressGD builds in general can be written
- The project secret itself never ships: no template or pack contains it, so extracting a build's key does not reveal the secret or the signing seed. That key does open every build of the project for the same Godot version and key epoch, until you bump `key_epoch` or rotate the secret
- Custom `template_release` binaries, relinked per project in a prebuilt build image: `templates build` compiles one generated file and relinks instead of compiling Godot (see [Templates](#templates-and-build-images))
- CLI injects the derived key for one export process only; it is never written to `export_presets.cfg`
- **Small updates:** export sets the preset's IV seed (derived from the secret), so an unchanged file encrypts to the same bytes in every export and Steam or another delta updater only sends what changed. `verify` fails on a pack with random IVs. See [Steam and other delta updates](#steam-and-other-delta-updates)

**Per-project pack dialect** (optional, on by default in the example config)

- Pack magic and index field order come from the project secret
- Stock GDPC parsers cannot list the pack; `verify` requires that they fail
- Export uses the shared FortressGD export editor (`--export-pack`), built once per Godot tag; designers still use the official editor day-to-day

**GDScript mangling** (optional, on by default in the example config)

- Strips comments, `assert`, `print_debug`, and `breakpoint`
- Renames user identifiers with an HMAC keyed from the project secret, so names cannot be reversed without it (not from `secret_hash`, which appears in logs and cache keys)
- Unmarked `call("name")` / `rpc("name")` / `set("prop")` **fail the export** — use Callables
- Never rewrites scripts under `addons/`; names an addon mentions stay unmangled in your scripts
- Leaves names alone that it cannot follow: members accessed on other objects, names in string literals, `@export` vars, and names used in scenes, resources and `project.godot`
- With `[production].rewrite_scenes` (opt-in, CLI exports only) it also renames `@export` vars, editor-connected signals and methods, animation tracks and autoloads, and rewrites the `.tscn`, `.tres` and `project.godot` that use them for Godot's run. Names it cannot trace to a script (in strings, on engine nodes, in binary resources) stay. Export and `verify` check that no renamed name is left in a packed scene. Renamed `@export` vars change the keys of custom resources the game saves with `ResourceSaver`, so saves from builds with other names lose those fields (DESIGN.md §9.2)
- Never renames a name the engine also defines (members such as `velocity`, `text`, `play`; globals such as `OK`, `smoothstep`), since a script may use the engine's by bare name. Common names such as `delta` and `value` therefore stay readable. The same goes for the classes and members your project's GDExtensions register: export asks the editor that exports to load each `.gdextension` and list them first, and warns, naming the extension, when one does not load there (no library for that OS, for example)
- `fortressgd mangle-report` lists every name left readable, the rule that kept it and the file that triggered it (no secret needed; for GDExtension names it runs a Godot editor unless given `--no-godot`); `export` prints a one-line summary
- Writes the source map (`*.fortressgd.map.json`) to `.fortressgd/maps/` in the project, never inside the pack or next to the artifact: the map reverses all mangling, and build folders get uploaded whole. `fortressgd init` suggests git-ignoring `.fortressgd/`, and `verify` fails if a map sits next to an artifact

**Nameless bytecode** (off by default)

- Packed `.gdc` has empty stock identifier and line tables; the names and line starts the engine needs live in an `FGDN` block that stock tools do not read
- Written by the shared FortressGD export editor, with or without the dialect; `export` and `verify` fail if the stock tables are still present

**Encrypted string literals** (off by default)

- Every string, `StringName` and `NodePath` literal in packed `.gdc` is stored encrypted with a per-build key; the template decrypts them when it loads a script, so the VM and its hot path are unchanged
- Even with the pack layer removed, a decompiler finds each literal as ciphertext; `plain_strings` lists literals to keep readable
- Written by the shared FortressGD export editor, with or without the dialect; `export` and `verify` fail if a literal is still text

**Pack signatures** (off by default)

- Ed25519 signature over the pack index
- Public key is compiled into the template; the private seed is derived from the project secret and is not persisted. The secret never ships, so extracting a template's pack key does not let anyone sign packs

**Toolchain**

- One config file (`.fortressgd.toml`, committed, no secrets)
- CLI + editor plugin share the same backend
- GitHub Action to build and cache templates
- `doctor` checks config, Godot version, plugin drift, and secret presence

---

## What it does / does not

**Does**

- Keep the official editor for day-to-day work
- Relink `template_release` binaries per project in a prebuilt, digest-pinned build image (Godot compiled once from `fortressgd/patches/<godot-tag>/`)
- Derive the PCK AES key (`FGD-KDF-1`) instead of embedding the raw blob
- Optionally change pack magic and index layout per project secret
- Strip source (`.gd` text, `.cs`, DCC files, source maps) from Release
- Optionally mangle GDScript identifiers and minify shaders at export
- Fail export or CI when the artifact is still a recoverable project

**Does not**

- Maintain a Godot fork
- Virtualize the exe (no VMProtect-class packer)
- Stop debugger memory dumps
- Protect Android / iOS / Web (vanilla export only; do not claim those are protected)
- Replace a server for secrets or anti-cheat

A debugger can still dump decrypted resources from a running client. That is accepted and written down in [`THREAT_MODEL.md`](THREAT_MODEL.md).

**What ships, and in what form** (production preset; "encrypted" once `export` uses the derived key, Phase 2 on)

| Project files | In the release pack |
|---|---|
| GDScript (`.gd`) | Bytecode only, encrypted; text is excluded. Identifiers renamed with `mangle_scripts`. |
| Shaders (`.gdshader`, `.gdshaderinc`) | Text, encrypted: Godot compiles shaders at runtime. Without comments or spacing with `minify_shaders`; otherwise `verify` fails on a comment. Names stay. |
| Scenes and resources (`.tscn`, `.tres`), imported assets | As Godot exports them; encrypted where the Encryption Include Filters match (`*` when you leave it empty). Shader code embedded in a scene or resource is not minified. |
| `project.binary` | Encrypted: `fortressgd export` adds it to a narrower Encryption Include Filters. |
| C# (`.cs`, assemblies) | Not supported: `doctor` and `export` refuse a .NET project ([#44](https://github.com/salaryman-inc/FortressGD/issues/44)). |
| DCC work files, source maps, `addons/fortressgd/` | Not packed. |

---

## Requirements

- Python **3.9+**
- Godot **4.6.2** or **4.7.2** (official editor on `PATH`, or `GODOT` / `FORTRESSGD_GODOT`)
- Docker, for Linux and Windows template builds
- A Mac with Xcode or its command line tools, for macOS templates
- A 32-byte secret, 64 hex chars, **not in git** (`.fortressgd.secret` or `FORTRESSGD_SECRET`)

You do not need SCons or a local Godot source tree on designer machines.

Protected platforms: **Windows** and **Linux** (x86_64), and **macOS** (universal: x86_64 and Apple silicon). Other Godot export presets may still run vanilla; they are not FortressGD-protected.

---

## Install

Install the wheel attached to a [release](https://github.com/salaryman-inc/FortressGD/releases). The editor plugin, the engine patches, the Docker build files and the digests of the release's build images ship inside it, so you do not need a checkout:

```bash
pip install "fortressgd @ https://github.com/salaryman-inc/FortressGD/releases/download/v0.3.0/fortressgd-0.3.0-py3-none-any.whl"
cd /path/to/your/godot/project
fortressgd --version
```

Install the wheel, not a git tag. A git install has no image digests, so `templates build` compiles each build image on your machine the first time (35–45 minutes per platform on a GitHub-hosted runner). [`docs/releasing.md`](docs/releasing.md) shows how to check the wheel and the images with `gh attestation verify`.

Run every command from your **Godot project root** (the directory with `project.godot`).

To run from a source checkout without installing, use `bin/fortressgd` (or `python3 -m fortressgd` from the checkout root):

```bash
python3 /path/to/FortressGD/bin/fortressgd --help
```

FortressGD has no required dependencies. For large projects, install the optional `fast` extra: it adds the `cryptography` package so pack encryption and decryption (in `verify`, `export` signing, and the nameless-bytecode check) run through OpenSSL, roughly 700× faster than the built-in pure-Python AES. Both produce identical bytes.

```bash
pip install "fortressgd[fast] @ https://github.com/salaryman-inc/FortressGD/releases/download/v0.3.0/fortressgd-0.3.0-py3-none-any.whl"
```

---

## Quick start

Hygiene-only (official editor, no Docker): see [`docs/getting-started.md`](docs/getting-started.md).

Full production export (derived key + dialect + mangling):

```bash
cd /path/to/your/godot/project

# 1. Config, plugin, .gitignore
fortressgd init

# 2. 32-byte secret (mode 0600). Never commit this file.
fortressgd secret generate
export FORTRESSGD_SECRET="$(cat .fortressgd.secret)"

# 3. init already enabled the FortressGD plugin in project.godot.
#    On the Release preset: GDScript Export Mode = Binary tokens (or compressed),
#    and add the custom feature tag fortressgd_production.

# 4. Build custom templates (Docker). Repeat per platform you ship. The first
#    run pulls the release's build image; each build relinks in it.
fortressgd templates build --godot 4.6.2 --platform linux
fortressgd templates build --godot 4.6.2 --platform windows

# 5. Export. With verify_on_export = true (the default) export also runs verify
#    and exits 2 on a leak. Run verify on its own in CI or on any artifact.
fortressgd export --preset Linux
fortressgd verify path/to/your_game.pck
```

Rotating `FORTRESSGD_SECRET` requires rebuilding templates. Old packs will not load. That is intended. See the rotation runbook in [`docs/secrets.md`](docs/secrets.md).

---

## Usage

### Hygiene only (no custom templates)

Use this first. It keeps source and work files out of a Release pack and proves it with `verify`.

```bash
cd /path/to/your/godot/project
fortressgd init
```

`init` also enables the **FortressGD** plugin in `project.godot`. Then in the official editor:

1. Open **Project → Export** on the Release preset (not debug).
2. Set **GDScript Export Mode** to **Binary tokens** or **Compressed binary tokens**.
3. Add the custom feature tag `fortressgd_production`.
4. Export PCK/ZIP or a full project as usual.

```bash
fortressgd verify path/to/game.pck
# also: fortressgd verify path/to/game.exe
```

Example success:

```text
ok: no production leaks in game.pck (42 packed files)
```

Example failure (exit 2):

```text
error: leaked or unencrypted file(s) in game.pck
  res://main.gd (*.gd)
  res://icon.psd (*.psd)
Run: fortressgd doctor
```

Allowlist a path that would otherwise fail (for example a text script a mod hook needs):

```toml
[filters]
include = ["mods/hook.gd"]
```

Re-export, then `fortressgd verify` again.

Presets **without** `fortressgd_production` are not force-filtered. Keep a debug preset without the tag.

### Encrypted Release PCK (derived AES key)

When you are ready so stock KeyDot cannot one-click extract a 32-byte key. Turn dialect off to stay on official encrypt-PCK:

```toml
[production]
dialect = false
mangle_scripts = false
```

```bash
export FORTRESSGD_SECRET="$(cat .fortressgd.secret)"
fortressgd doctor
fortressgd templates build --godot 4.6.2 --platform linux
fortressgd export --preset Linux      # verifies the artifact when verify_on_export = true
fortressgd verify build/game.pck      # the same check, for CI or a copied artifact
```

`export` sets `GODOT_SCRIPT_ENCRYPTION_KEY` to `FGD-KDF-1(secret, salt)` for that process only, points the preset at the cached FortressGD template, turns on PCK and directory encryption, and restores `export_presets.cfg` afterwards.

Godot encrypts a file's contents only when its path matches the preset's **Encryption Include Filters**, and an empty filter encrypts no contents at all, only the file list. So when that filter is empty, `export` sets it to `*` for its run and every file body is encrypted. A filter you set yourself is kept, for example to leave large media unencrypted for load speed; scripts must still match it. Missing templates print the exact `templates build` command to run.

`export` also sets the preset's **seed** for its run, so Godot derives each file's IV from the seed and the file instead of drawing a random one. See [Steam and other delta updates](#steam-and-other-delta-updates).

The exported pack's directory is encrypted with that derived key, so `verify` reads it with the project secret and the `godot` version from `.fortressgd.toml`. Without the secret, `verify` exits 1 and says so. In a pack with an encrypted directory, `verify` exits 2 if no file body is encrypted (the empty-filter mistake) or if any script body is unencrypted; `[filters].include` exempts a path.

### Full production (dialect + mangling)

This is the example `.fortressgd.toml` default:

```toml
[production]
dialect = true
mangle_scripts = true
nameless_bytecode = false
sign_packs = false
```

```bash
export FORTRESSGD_SECRET="$(cat .fortressgd.secret)"

fortressgd templates build --editor --godot 4.6.2      # once per Godot tag; needs no secret
fortressgd templates build --godot 4.6.2 --platform linux
fortressgd export --preset Linux      # verifies the artifact when verify_on_export = true
fortressgd verify build/game.pck      # the same check, for CI or a copied artifact
```

`templates build` produces `template_release` binaries (the runtime). Dialect **packing** needs the FortressGD **export editor**: a headless Godot editor with the same patches. `templates build --editor` builds it in Docker for Linux and caches it as `godot-<ver>-editor-linux-x86_64-fgd<patchset>-p<id>`. It is the same for every project. `export` passes the project's pack magic and index field order to it in `FORTRESSGD_PACK_PARAMS`, for that one export only, and runs `--export-pack`. The pack key goes in `GODOT_SCRIPT_ENCRYPTION_KEY`, as for a stock export.

`export` fails if the pack it gets back is not in the project's dialect, for example when it ran the official editor. A stock GDPC listing of the pack must fail; `verify` checks that. `--export-pack` writes only the pack: ship the cached template as the game's executable, with the pack next to it under the same name ending in `.pck`.

On a host other than Linux, build or point at a patched editor yourself with `FORTRESSGD_EDITOR`.

With mangling on, unmarked string `call` / `rpc` / `set` fail the export. Use Callables, or mark a required string API:

```gdscript
### Steam and other delta updates

Valve's [review guidance](https://partner.steamgames.com/doc/store/review_process) advises against encrypting game assets because "encrypted assets can cause large updates when you make a new build". It is advice, not a review rule. SteamPipe [splits each file into ~1 MB chunks](https://partner.steamgames.com/doc/sdk/uploading) and sends only the chunks that do not match the previous build. The cost comes from encryption that changes bytes that did not change. Stock Godot does that: with the export preset's `seed` at 0, its default, every encrypted file gets a new random IV on every export, so any update re-sends the whole pack.

`fortressgd export` sets a non-zero seed derived from the secret, `key_epoch` and Godot tag. Godot then derives each file's IV from that seed and the file itself:

- An unchanged file encrypts to the same bytes, so the update does not include it.
- A changed file changes only itself. Each file is encrypted on its own, so a change does not spill into its neighbours.
- `verify` fails on a pack whose files have random IVs, and e2e exports the sample project twice with real Godot and requires identical packs.

What still makes an update large:

- **A new `key_epoch`, secret or Godot version.** Each changes the pack key, so every file changes. Bump `key_epoch` with major releases, not patches.
- **Turning a production option on or off.** `encrypt_strings`, `mangle_scripts`, `nameless_bytecode` or `rewrite_scenes` changes every script or scene they touch. Mangled names come from the secret, so they stay the same between exports.
- **Changing FortressGD versions** can rename more or fewer identifiers (see `key_epoch` above).
- **A file that changes size** moves every file after it in the pack. SteamPipe looks for chunks it already has, but Valve does not say how well it follows data that moved, so expect some extra chunks around a resized file.
- **Very large packs.** Valve suggests keeping a pack file to one or two GB at most. For a large game, split content into packs per level or DLC and load them with `ProjectSettings.load_resource_pack`.

## fortressgd:keep
call("public_mod_hook")
```

See [`docs/agent-rules.md`](docs/agent-rules.md).

### Nameless bytecode, encrypted string literals and pack signatures

All stay **off** until you opt in.

- `nameless_bytecode` needs the shared export editor, also with `dialect = false`: `templates build --editor` once per Godot tag (Linux; elsewhere point `FORTRESSGD_EDITOR` at a patched editor). `export` sets `FORTRESSGD_NAMELESS=1` for that one run, and the editor then writes bytecode without the stock tables. With `dialect = false` it runs `--export-release` and writes the same stock-format pack the official editor would. `export` fails if the bytecode it gets back still has the tables, for example from the official editor or a shared editor built by FortressGD 0.2.0 or earlier. Every FortressGD template can load nameless bytecode, so toggling it needs no template rebuild.
- `encrypt_strings` needs the shared export editor too, with or without the dialect. `export` passes the build's string key in `FORTRESSGD_STRINGS` for that one run, and the editor stores every string, `StringName` and `NodePath` constant encrypted; the template decrypts them when it loads the script. List literals that must stay readable in `plain_strings` (exact text). `export` fails if a literal comes back as text, for example from the official editor or a shared editor built before this option existed. Templates built by an earlier FortressGD cannot decrypt the literals: rebuild templates (their names end in `-g6`) and the shared editor before turning it on. Scenes and resources are not touched, the ciphertext is as long as the text, and equal literals encrypt the same way. A runtime memory dump still reads them (DESIGN.md §8.4).
- `sign_packs` needs the signature-required template variant (its name ends in `-sig`). Rebuild templates after turning it on: `templates build` reads `sign_packs` from `.fortressgd.toml` (or pass `--require-signature`; the GitHub Action takes `sign_packs: "true"`). That template refuses packs whose index signature is missing, zeroed, or invalid, including encrypted packs. `export` signs the pack and fails if only the non-`-sig` template is cached. Encrypted sparse bundles (Godot 4.7) cannot be signed.

```toml
[production]
encrypt_strings = true
nameless_bytecode = true
plain_strings = []
sign_packs = true
```

```bash
fortressgd templates build --editor --godot 4.6.2      # for nameless_bytecode and encrypt_strings
fortressgd templates build --godot 4.6.2 --platform linux
fortressgd export --preset Linux
fortressgd verify build/game.pck
```

`verify` then fails if packed `.gdc` still has debug name tables, holds a string literal as text, or if the Ed25519 index signature is missing or invalid.

With `nameless_bytecode = true` or `encrypt_strings = true`, set the preset's GDScript Export Mode to **Binary tokens** unless CI runs Python 3.14+: `verify` decodes "Compressed binary tokens" (ZSTD) only with Python 3.14's `compression.zstd`, and otherwise fails with that reason rather than passing unchecked. Encrypted `.gdc` bodies are decrypted with the project secret before the check.

### Templates and build images

A dialect template (`dialect = true`) is relinked, not compiled. Each release publishes one build image per Godot version and platform to `ghcr.io/salaryman-inc/fortressgd-build`. It holds Godot compiled once from the release's patches, and no secret. `templates build`:

1. generates `fortressgd_gen.cpp` from the secret, on the host (the secret never enters a container),
2. pulls the build image by the `@sha256:` digest pinned in the installed wheel,
3. compiles that one file in the image and relinks the template, then scans it for secret material and caches it.

A warm build (image already pulled) takes about 9 minutes per Linux template on a GitHub-hosted runner: Godot links with full LTO, so the relink reoptimizes the whole program. A Windows template relinks in seconds. Times are in [`docs/ci.md`](docs/ci.md#template-build-times).

- `fortressgd doctor` says whether each pinned image is pulled.
- `templates build --from-source` compiles all of Godot in a fresh container instead (30–60 minutes per platform), for when you will not run a prebuilt toolchain.
- `templates build --image REF` relinks in an image you name, one platform at a time.
- Templates with `dialect = false` and the shared export editor (`--editor`, about 35 minutes, once per Godot tag and machine or CI cache) are still compiled from source; they do not have build images yet.

### macOS

Apple's SDK may not be put in a build image, so macOS templates are built on a Mac, with Xcode or its command line tools (Godot 4.6.2 and 4.7.2):

```bash
pip install "fortressgd[macos]"        # the SCons Godot's release uses
fortressgd templates build --godot 4.7.2 --platform macos
```

- The first build compiles Godot once per arch (x86_64 and arm64, about 19 minutes for both on a GitHub-hosted runner) into build trees under the cache directory. Later builds, for any project, recompile one file and relink in them, in about 35 seconds for both arches. A new Xcode or FortressGD release gets new trees. At a release tag, the build-templates Action fetches the release's attested trees instead, when the runner has the Xcode they were built with.
- The template is one universal binary, packaged as Godot's `macos.zip`. Players need macOS 10.13 (Intel) or 11 (Apple silicon), as for stock Godot 4.6 and 4.7.
- `templates build` without `--platform` skips `macos` on another host, with a note.
- Export the macOS preset on any machine: `fortressgd export --preset macOS`. Set its export path to a `.zip` or `.app` (`fortressgd package` makes the `.dmg` or `.pkg`, below), and Binary Format → Architecture to `universal`, and turn on Project Settings → Rendering → Textures → VRAM Compression → Import ETC2 ASTC, which Godot needs for a universal export. `export` and `verify` check the pack inside the app and scan its executable.
- With `sign_packs`, `export` writes the pack signature after Godot has built the app, so it turns Godot's code signing off for that run and warns. `fortressgd package` signs it again.

#### .dmg and .pkg

Godot makes `.dmg` and `.pkg` files only in a macOS build of the editor, and FortressGD exports with a Linux one. So on a Mac, after `export`, run:

```bash
fortressgd package --preset macOS --out build/Game.dmg \
  --identity "Developer ID Application: Your Name (TEAMID)" \
  --notarize --keychain-profile fortressgd-notary
```

- **Verify first.** `package` verifies the exported app first, as `fortressgd verify` does, and refuses one that fails. It works on a copy; the export is not changed.
- **Signing.** It signs the copy inside out, with hardened runtime, using `--identity` or the preset's `codesign/identity`.
  - **Entitlements** are the ones Godot maps from the preset's Code Signing → Entitlements options, or the preset's custom file, or `--entitlements FILE`.
  - **No identity:** the app is signed ad hoc, which is fine for testing but is blocked by Gatekeeper once downloaded, and cannot be notarized.
  - **Already signed:** an app that already carries a valid signature (Godot signed it with rcodesign, without `sign_packs`) keeps it unless you pass `--identity`. Only a `Developer ID Application` signature can be notarized, and `--entitlements` needs `--identity`, since it changes the signature.
- **The container.**
  - `.dmg`: made with `hdiutil`, as Godot makes it (HFS+, the app at the top), and signed with the same identity (for a kept signature, only when this Mac's keychains hold that identity; otherwise it warns and leaves the image unsigned).
  - `.pkg`: made with `productbuild` to install into `/Applications`, and signed with `--installer-identity` or the preset's `codesign/installer_identity`.
- **Notarization.** `--notarize` submits the result with `notarytool`, waits, and staples the ticket. It needs a keychain profile (`xcrun notarytool store-credentials fortressgd-notary`, once per Mac) or an App Store Connect API key from the preset's notarization options (or `GODOT_MACOS_NOTARIZATION_API_UUID`, `_API_KEY` and `_API_KEY_ID`). An Apple ID and password are refused, because the password would go on a command line; store them in a keychain profile instead.
- **The check.** Last, `package` mounts the image read-only (or expands the installer). It fails unless the pack inside is byte for byte the verified one, the app in it verifies again, and its code signature is valid. The output is written only when all of that passes.

---

## Configuration

`.fortressgd.toml` lives at the project root and **is committed**. It must not contain the secret. `fortressgd init` writes the example file. Unknown keys are errors.

```toml
schema = 1
godot = "4.6.2"

[production]
allow_dotnet_unprotected = false
dialect = true
encrypt_strings = false
key_epoch = 0
mangle_scripts = true
minify_shaders = false
nameless_bytecode = false
plain_strings = []
rewrite_scenes = false
sign_packs = false
verify_on_export = true

[filters]
exclude = [
  "*.cs",
  "*.sln",
  "*.csproj",
  "*.blend",
  "*.psd",
  "*.kra",
  "*.tmp",
  "*.fortressgd.map.json",
]
include = []

[platforms]
build = ["windows", "linux"]

[templates]
cache_dir = "~/.cache/fortressgd"
```

| Key | Meaning |
|---|---|
| `schema` | Config version. Must be `1`. |
| `godot` | Engine tag: `4.6.2` or `4.7.2` (`4.7` / `4.7.x` are aliases for 4.7.2). `doctor` rejects tags without a patch folder. |
| `production.allow_dotnet_unprotected` | Keep false (the default when absent). `doctor` and `export` refuse a .NET project unless it is true; with true they warn and continue. Set it only for a project that is detected as .NET but does not rely on C#, such as a leftover `.godot/mono` folder, or if you accept the gaps listed in [#44](https://github.com/salaryman-inc/FortressGD/issues/44). |
| `production.dialect` | Per-secret pack magic + index layout. |
| `production.encrypt_strings` | Store string, `StringName` and `NodePath` literals in packed `.gdc` encrypted with a per-build key; the template decrypts them when it loads a script. Off by default. Needs the shared export editor and templates built by this version. See DESIGN.md §8.4. |
| `production.mangle_scripts` | Rename identifiers and strip debug statements. |
| `production.minify_shaders` | Pack `.gdshader` / `.gdshaderinc` without comments, indentation, blank lines or needless spaces. Line breaks, directives and names stay. Off by default. A shader with an unterminated `/*` fails the export. See DESIGN.md §9.1. |
| `production.nameless_bytecode` | Omit stock `.gdc` debug name tables. |
| `production.plain_strings` | With `encrypt_strings`: literals to leave as plain text, each matched against a literal's whole text. Default `[]`. |
| `production.rewrite_scenes` | With `mangle_scripts`: also rename names that scenes, resources and `project.godot` reference where the reference leads to a game script (properties set on scripted nodes, `@export` vars, editor connections, animation tracks of a mixer in the scene, autoloads), and rewrite those files for Godot's run; they are restored afterwards. Off by default. CLI exports only: an editor export with it on aborts. A compressed binary `.scn` / `.res` fails the export. Custom resources the game saves store renamed `@export` names. `export` and `verify` fail if a packed scene or resource still holds a renamed name (`verify` reads the export's source map, or `--map FILE`). See DESIGN.md §9.2. |
| `production.sign_packs` | Ed25519 signature over the pack index. |
| `production.key_epoch` | Integer, default `0`. Changes only the pack AES key (and the `encrypt_strings` key); the pack format, signing key and mangled names stay the same (mangled names also depend on the FortressGD version: a newer release can reserve more engine names, so build a patch with the version that built its game). Bump it for a new release line so a key extracted from one release does not open the next; rebuild templates afterwards (their names gain `-e<N>`). Patch or DLC packs must use the same epoch as the game that loads them. A new epoch re-encrypts every file, so the next Steam update is a full download. |
| `production.verify_on_export` | Keep true (the default when absent). `export` then runs the same check as `fortressgd verify` on the artifact, or on the `<name>.pck` next to an executable without an embedded pack, and exits 2 on a leak. `.zip` exports are not supported yet. |
| `filters.exclude` | Extra exclude globs (forced excludes still apply). |
| `filters.include` | Allowlist that overrides a forced exclude. |
| `platforms.build` | Default platforms for `templates build`. |
| `templates.cache_dir` | Template cache root (default `~/.cache/fortressgd`). |

Production exports also force-exclude GDScript **text** (bytecode only) and `addons/fortressgd/**` unless the same pattern is in `include`.

Secret sources, in order: `--secret-file` (default `.fortressgd.secret`), then `FORTRESSGD_SECRET`. Never print the secret; `secret status` only reports present/missing. For managed stores (KMS, CI secrets) and rotation, see [`docs/secrets.md`](docs/secrets.md).

---

## Commands

```text
fortressgd init
fortressgd doctor [--godot X.Y.Z]
fortressgd secret generate | fortressgd secret status
fortressgd templates build [--godot X.Y.Z] [--platform windows|linux|macos]
fortressgd templates list
fortressgd export --preset NAME
fortressgd package --preset NAME --out PATH.dmg|PATH.pkg [--identity ID] [--installer-identity ID] [--entitlements PLIST] [--notarize [--keychain-profile NAME]]
fortressgd verify PATH.pck|PATH.exe|PATH.zip|PATH.app [--executable PATH] [--map FILE]
fortressgd mangle-report [--json] [--all] [--no-godot]
```

Every command accepts `--secret-file PATH`. `--platform` is repeatable (`--platform linux --platform windows`).

| Command | What it does |
|---|---|
| `init` | Write `.fortressgd.toml` if missing, install `addons/fortressgd`, suggest/append `.gitignore` for `.fortressgd.secret`. |
| `doctor` | Validate toml, supported Godot tag, plugin files vs CLI package, secret presence and hygiene. Fails on a weak or placeholder secret, or a secret file readable by group or others. A missing secret and plugin drift are warnings, not failures. |
| `secret generate [--force]` | Write 32 CSPRNG bytes as 64 hex chars, mode `0600`. Refuses to replace an existing secret without `--force`; a new secret cannot load packs or use templates built with the old one. |
| `secret status` | `present` / `missing`; never prints the secret. |
| `templates build` | Build `template_release` for `(godot, secret_hash, platform, key_epoch)`: relink in the release's pinned build image for a dialect template, or compile in Docker. `--from-source`, `--image REF`, `--editor`. |
| `templates list` | Names of cached templates. |
| `export` | Production export with derived AES key (and dialect/mangle/sign when enabled), then `verify` when `verify_on_export` is true, which also byte-scans the executable next to a separate `.pck`. |
| `package` | On a Mac: verify the macOS app `export` wrote, sign a copy, wrap it in a `.dmg` or `.pkg`, notarize it when asked, and check that the result holds the verified pack (see [.dmg and .pkg](#dmg-and-pkg)). |
| `verify` | List packed paths and fail (exit 2) on leaked files, unencrypted scripts, shader comments, and bytes that must not ship: secret material, and on protected builds FortressGD fingerprints, KeyDot anchor strings and a stock pack header in a dialect build. `--executable PATH` byte-scans the game executable as well. With `rewrite_scenes`, fails on a renamed name left in a packed scene or resource; `--map FILE` names the source map when it is not the one export wrote for this artifact. Reports the file and offset, never a secret value. |
| `mangle-report` | List the script names mangling leaves readable, grouped by the rule that keeps each one (scene/resource reference, `@export`, `obj.name` access, string literal, addon, engine class member, GDExtension class member, `class_name`, `fortressgd:keep`) with the file responsible. With `rewrite_scenes` on, reports what that export renames. Needs no secret. A project with a `.gdextension` has its extensions' names listed by a Godot editor (`FORTRESSGD_GODOT`, `GODOT`, `GODOT_BIN`, or `godot`/`godot4` on `PATH`), which loads their native libraries; `--no-godot` skips that, and the report notes the extensions it did not list (`extensions_failed` in `--json`). `--json` for the full report, `--all` for every name. |
| `verify` | List packed paths; fail on leaked excludes, shipped `.pdb` files or source maps next to the artifact, shaders that still contain comments, unencrypted bodies in an encrypted pack, leftover debug tables, or bad signatures. |

Exit codes: `0` ok, `1` config/user error, `2` verify/policy failure, `3` tool or engine build failure. Errors print `error: …` and `Run: <next command>`.

### Examples

```bash
# Check the project is wired correctly
fortressgd doctor

# Secret from CI, not a local file
FORTRESSGD_SECRET="$SECRET_FROM_CI" fortressgd secret status

# Build both platforms from toml [platforms].build
fortressgd templates build --godot 4.6.2

# See what is already cached
fortressgd templates list
# godot-4.6.2-template_release-linux-x86_64-fgd…………-………………

# Export a named preset from export_presets.cfg
fortressgd export --preset "Linux"
fortressgd export --preset "Windows Desktop"

# Verify an embedded PCK inside an exe
fortressgd verify build/my_game.x86_64
```

Godot binary resolution for `export`: `FORTRESSGD_GODOT`, then `GODOT`, then `GODOT_BIN`, then `godot` / `godot4` on `PATH`. With `dialect = true`, `FORTRESSGD_EDITOR` comes first, then the cached export editor (on Linux), then the same list. That editor runs with its own Godot cache under `<cache_dir>/editor-cache/`, so it never shares one with your own Godot editor.

---

## Editor plugin

`fortressgd init` copies `addons/fortressgd` and enables it in `project.godot`. The release filters only run while it is enabled, so `fortressgd export` refuses to run if it is turned off, and `fortressgd doctor` warns. Run `fortressgd init` again, or re-enable it in **Project → Project Settings → Plugins**.

On presets tagged `fortressgd_production` the export plugin:

- Skips forced-exclude paths (unless allowlisted)
- Optionally mangles GDScript before bytecode remap
- Restores original scripts after export
- Writes the source map to `.fortressgd/maps/` in the project (mirroring the export path), never next to the artifact

It never compiles the engine and never writes the raw secret into `export_presets.cfg`. If you export from the editor without FortressGD templates, use `fortressgd export` (or build templates first) for encrypted / dialect packs.

---

## CI

Build templates once per `(godot version, patchset, secret hash, platform)` and cache them. Pin the action and the CLI to the same release:

```yaml
- uses: actions/setup-python@v5
  with:
    python-version: "3.12"
- run: pip install "fortressgd @ https://github.com/salaryman-inc/FortressGD/releases/download/v0.3.0/fortressgd-0.3.0-py3-none-any.whl"

- uses: salaryman-inc/FortressGD/actions/build-templates@v0.3.0
  with:
    godot_version: "4.6.2"
    platforms: "linux,windows"
    secret: ${{ secrets.FORTRESSGD_SECRET }}

- run: fortressgd export --preset Linux
  env:
    FORTRESSGD_SECRET: ${{ secrets.FORTRESSGD_SECRET }}
- run: fortressgd verify path/to/your_game.pck
  env:
    FORTRESSGD_SECRET: ${{ secrets.FORTRESSGD_SECRET }}
```

For a macOS template, run the action on a macOS runner (`runs-on: macos-26`) with `platforms: "macos"`. It installs SCons in a venv and caches the build trees (about 1.4 GB per arch), keyed by the Xcode and FortressGD inputs, so only the first run compiles Godot. Anyone who can write your repository's Actions cache could plant code in those trees; pass `cache_build_trees: "false"` to compile them on every run instead. At a release tag, the action first fetches the release's prebuilt trees (attested, and checked against `trees.lock.json`), which turns the first run into a relink too; `release_build_trees: "false"` turns that off. The template cache saved on macOS does not restore on Linux: to export on a Linux runner, upload `~/.cache/fortressgd/templates` as an artifact (it holds no secret) and unpack it there.

Cache key: `fgd-templates-{godot}-{patchset}-{secret_hash}-g{generator}-{platforms}-e{key_epoch}[-sig]`. Pass `key_epoch` to the Action when the project sets `[production].key_epoch`. At a release tag, the Action downloads the release's `images.lock.json`, checks its provenance with `gh attestation verify` and relinks in the pinned build images. The secret never enters the build container: `templates build` writes `fortressgd_gen.cpp` (the encoded pack key and public values) on the host and passes only that file and the public `secret_hash` to Docker.

The weekly end-to-end workflow (`.github/workflows/e2e.yml`) builds real templates, exports the sample project, and runs the unpackers pinned by sha256 in `testdata/fixtures/unpackers.lock.json`. KeyDot runs against the protected Windows build. GDRE Tools and GodotPCKExplorer run against the protected Linux packs, with and without the dialect, and must not list their files or recover scripts. Each tool must succeed on a vanilla export of the same project, which proves it ran. Locally these tests are opt-in (`FORTRESSGD_UNPACKER_TESTS=1`). The same workflow also runs the latest GDRE Tools release with `--recover` on the protected Linux builds, with and without the dialect, and fails if any script contents come back, and checks that a `sign_packs` template refuses unsigned and tampered packs. Its cross-build check builds the sample project with two secrets and at two key epochs, and checks that an extractor written for one build fails on the others (DESIGN.md §18.7). gdke is pinned but not run: it hooks the running game to capture the key, which the threat model leaves out of scope, and with a working signature it does capture the build's pack key.

The weekly unpacker canary (`.github/workflows/canary.yml`) runs the **latest** release of each of those tools, not the pinned one, against the e2e run's protected packs. If one gets past a protection it opens an issue, `Canary: <tool> <version> recovers the sample export`, naming the protection that fell, and the next run in which every protection holds closes it. The badge at the top of this page is green while every latest release still fails. See [`docs/ci.md`](docs/ci.md).

---

## Repository layout

```text
DESIGN.md                         source of truth for implementers
THREAT_MODEL.md                   short threat model
bin/fortressgd                    run the CLI from a checkout
fortressgd/                       the Python package (everything below ships in the wheel)
  cli/                            fortressgd CLI
  core/                           shared library
  generator/                      writes fortressgd_gen.cpp, the per-build code (build artifact, not committed)
  plugin/addons/fortressgd/       editor plugin, copied by `fortressgd init`
  patches/<godot-tag>/            quilt applied to a pinned upstream tag
  docker/                         toolchain and build image Dockerfiles
  fortressgd.example.toml         config written by `fortressgd init`
actions/build-templates/          CI template factory
.github/workflows/                CI for this repo
testdata/                         sample project + unpacker fixtures
tests/                            test suite
docs/                             getting-started, CI, secrets, agent rules + the docs site
```

There is **no** Godot source tree in this repo. A tag without `fortressgd/patches/<tag>/series` is unsupported.

Tests: `python3 tests/run.py`. See [`CONTRIBUTING.md`](CONTRIBUTING.md).

---

## Comparison

| | [Official encrypt][official] | [Godot-Secure][godot-secure] | [GDMaim][gdmaim] | [ChaosProtector][chaos] | FortressGD |
|---|---|---|---|---|---|
| Stock KeyDot/GDRE | Usually succeed (KeyDot reads Windows and Web builds) | Project claims fail | Pack opens; scripts are obfuscated | Vendor claims fail (Windows x86-64) | Target: fail (pinned KeyDot, GDRE and GodotPCKExplorer, and latest GDRE, checked by the e2e workflow) |
| Editor | Official + custom templates | Patched editor | Official (4.5+) | Official | Official |
| Source leaks | Your problem | Your problem | Your problem (strips comments only) | Not advertised | `verify` fails the build |
| Script names | Intact | Intact (token IDs optionally scrambled) | Identifiers mangled; file paths intact | Not advertised | Optional mangler |
| You compile Godot how? | By hand | By hand (in-place patch script) | No | No (post-build tool) | Dialect templates: no, a prebuilt build image relinks them. The export editor (once per Godot tag) and dialect-off templates: in Docker / Action |
| License | MIT engine | MIT | MIT | Commercial, closed source (free tier) | MIT |

Third-party columns summarize each project's own documentation as of November 2026; claims marked "claims" are the project's own and were not tested by FortressGD. Corrections are welcome.

[official]: https://docs.godotengine.org/en/stable/engine_details/development/compiling/compiling_with_script_encryption_key.html
[godot-secure]: https://github.com/KnifeXRage/Godot-Secure
[gdmaim]: https://github.com/cherriesandmochi/gdmaim
[chaos]: https://chaosprotector.com/godot

---

## Docs

All of these are also published as a website: **https://fortressgd.salaryman.com/**

- [`docs/getting-started.md`](docs/getting-started.md) — leak checks with the official editor
- [`docs/ci.md`](docs/ci.md) — template factory, build images, build times, unpacker fixtures
- [`docs/releasing.md`](docs/releasing.md) — what a release publishes, verifying it, cutting one
- [`docs/secrets.md`](docs/secrets.md) — where to keep the secret, what `doctor` checks, rotation runbook
- [`docs/agent-rules.md`](docs/agent-rules.md) — Callables vs string `call`/`rpc`, no secrets under `res://`
- [`DESIGN.md`](DESIGN.md) — normative spec
- [`THREAT_MODEL.md`](THREAT_MODEL.md) — in-scope vs out-of-scope attacks
- [`SECURITY.md`](SECURITY.md) — how to report a vulnerability or a bypass
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — development setup, tests, project rules

When implementing or changing behavior: do not add packers, VMs, anti-debug, or license servers; do not vendor Godot source; fail export rather than ship a recoverable or broken build; update `DESIGN.md` in the same change if behavior shifts.

---

## License

MIT.
