# FortressGD Design Spec

Status: draft for implementation  
License of the product: MIT  
Audience: implementation agents and maintainers  
Godot targets (initial): 4.6.2 and 4.7.2 stable tags (`4.7` / `4.7.x` are aliases for 4.7.2)  

This document is the source of truth. If code and this spec disagree, change the code or update this spec in the same change. Do not invent features that are listed under Non-goals or Later.

---

## 1. Purpose

FortressGD is an open-source **release toolchain** for Godot 4. It produces production exports that stock, version-pinned unpackers (GDRE Tools, KeyDot, GodotPCKExplorer in the versions `testdata/fixtures/unpackers.lock.json` pins) cannot one-click recover. gdke, pinned there too, is a runtime tool: it hooks the running game and captures the key the game uses, which §1.3 leaves out of scope.

It is not a Godot fork, not DRM, and not an anti-cheat.

Promise to print in the README, unchanged:

> Export a Godot game that stock GDRE/KeyDot cannot one-click recover, without maintaining a fork. This raises the cost of automated recovery. It does not make a local client unextractable.

### 1.1 Goals

- Designers keep the official Godot editor.
- Engine changes are **pinned-tag patches + a generator**, not a living fork.
- First-time template builds happen in Docker or CI, not on a developer laptop with a hand-installed SCons toolchain.
- Release exports never ship GDScript text, C# source, source maps, or raw DCC files unless the user allowlists them.
- Official PCK AES remains, but the runtime key is **derived**, not a 32-byte static blob next to a known error string.
- A `fortressgd verify` command fails CI if the packed artifact leaked source or debug name tables.
- Every user-facing surface (plugin, CLI, Action) shares one backend and one config file.

### 1.2 Non-goals

- A maintained `our-org/godot` fork.
- Code virtualization / VMProtect-class packers.
- Kernel anti-cheat, always-online license servers, store DRM.
- Android / iOS / Web template dialects (may export vanilla; must not claim protection). macOS was added in §18.9.
- Claiming cryptographic secrecy for assets that the process must decrypt to run.
- Replacing GDScript with a new language.
- Automatic support for every Godot minor the day it ships.

### 1.3 Threat model (normative)

In scope:

- Static key extraction via string anchors and LEA/pattern scans (KeyDot-class).
- Full project recovery via GDRE Tools / gdsdecomp on stock PCK + stock bytecode.
- Casual unzip / PCK Explorer listing of original paths and plaintext scripts.
- Accidental shipping of `.cs`, `.gd` text, `.blend`, `.psd`, FortressGD source maps.
- Recovering the project secret or the pack-signing seed from anything that ships. Neither is ever compiled into a template or written to a pack: a template holds only its own pack key, encoded by its generated code (§18.3), and public values.
- A FortressGD-aware tool that reads values without executing the build, reused on another build: one that reads the pack key, the pack layout or the opcode map from a fixed location, a fixed array shape or a fixed instruction pattern, or an extractor written for one project or one release line. The generated code differs per `(secret, tag, key_epoch)` (§18). §18.7's tests show that builds differ; they do not show that a static extractor for builds in general is impossible.

Out of scope (document, do not “fix”):

- Attaching a debugger and dumping the derived key or decrypted resources from memory.
- Anything that executes or emulates the build (hooking the AES routine, emulating the key routine), and analysis of one build by a person or with AI help. Either yields one build's pack key and dialect parameters. That exposes the packs of every build sharing that key (same secret, Godot version and `key_epoch`) until the epoch is bumped or the secret rotated. It does not expose the project secret, the signing seed, other projects' keys, or anything mangling and the release filters removed. Dialect, opcode map and nameless bytecode do not hold against it: nameless bytecode keeps runtime names in its `FGDN` block.
- Rewriting a packer after reverse-engineering *this* game’s dialect.
- Asset ripping from GPU/memory.
- Server-authoritative cheat prevention.

If a change only helps out-of-scope attacks and increases maintenance, reject it.

---

## 2. Product surfaces

```
┌──────────────────────────────────────────────────┐
│  addons/fortressgd           official Godot UI   │
│  fortressgd CLI              local + CI          │
│  GitHub Action               template factory    │
└────────────────────────┬─────────────────────────┘
                         │
                         ▼
             fortressgd-core (library)
                         │
        ┌────────────────┼────────────────┐
        ▼                ▼                ▼
    generator       patch apply      pack verify
        │                │
        ▼                ▼
  dialect.gen.h     Docker scons → templates
```

### 2.1 Editor plugin

Path: `fortressgd/plugin/addons/fortressgd/` in this repo; `addons/fortressgd/` once `fortressgd init` copies it into a project.  
Godot: 4.6+ `EditorPlugin` + `EditorExportPlugin`.

Godot runs the export hook only when `project.godot` lists the plugin under `[editor_plugins] enabled`, and the §6.3 forced excludes live in that hook. So `fortressgd init` adds `res://addons/fortressgd/plugin.cfg` to that list, keeping any other enabled plugins. `fortressgd export` refuses to run while it is missing, and `fortressgd doctor` warns about it.

Responsibilities:

- Read/write `.fortressgd.toml` (project root).
- Release-preset resource filters (see §6.3).
- “Production export” checkbox on each export preset.
- Call `fortressgd` CLI if present; if templates for `(godot, secret_hash, platform)` are missing, block export with an actionable error.
- Never compile the engine from the editor process.
- Never write the raw secret into `export_presets.cfg` or any committed file.

### 2.2 CLI

Single command: `fortressgd`.

```
fortressgd init
fortressgd templates build [--godot X.Y.Z] [--platform windows|linux|macos] [--secret-file PATH]
fortressgd templates list
fortressgd export --preset NAME
fortressgd package --preset NAME --out PATH.dmg|PATH.pkg   (on a Mac, §18.9)
fortressgd verify PATH.pck|PATH.exe|PATH.zip|PATH.app
fortressgd secret generate | fortressgd secret status
fortressgd doctor
```

Exit codes: `0` ok, `1` user/config error, `2` verify/policy failure, `3` tool/engine build failure.

### 2.3 GitHub Action

`actions/build-templates/action.yml`

Inputs: `godot_version`, `platforms`, `secret` (from Actions secret).  
Outputs: template artifacts named per §7.  
Must cache by `godot_version + patchset_id + secret_hash + platform`.  
`macos` needs a macOS runner; the Action also caches its build trees (§18.9).

---

## 3. Repository layout

```
FortressGD/                    # repository root
  DESIGN.md                    # this file
  README.md
  LICENSE
  THREAT_MODEL.md              # one-page restatement of §1.3
  SECURITY.md                  # private vulnerability reporting
  CONTRIBUTING.md
  pyproject.toml
  bin/fortressgd               # run the CLI from a checkout without installing
  fortressgd/                  # the Python package; everything below ships in the wheel
    fortressgd.example.toml    # written by `fortressgd init`
    plugin/addons/fortressgd/  # editor plugin, copied by `fortressgd init`
    cli/
    core/                      # shared library used by CLI
    generator/
      dialect.py
      opcode_map.py
      key_shards.py
    patches/
      common/                  # sources the series patches add to the engine
      4.6.2/
        series                 # ordered list of patch files
        0001-key-derive.patch
        0002-pack-hooks.patch
        0003-nameless-bytecode.patch
        0004-opcode-map.patch
        0005-pack-signatures.patch
        0006-signed-file-md5.patch
        0007-string-table.patch
      4.7.2/
        series
        ...
    docker/
      Dockerfile.templates
      entrypoint.sh
  actions/build-templates/
  .github/workflows/           # CI (§13)
  testdata/sample_project/
  testdata/fixtures/
    unpackers.lock.json        # pinned tool versions we regression-test
  tests/
  docs/
    getting-started.md
    ci.md
    secrets.md
    agent-rules.md
```

The plugin, patches, Docker build context and example config live inside the
package so `pip install fortressgd` works without a checkout. Code finds them
through `fortressgd/core/paths.py`, never relative to the repository root.

Rules:

- No Godot source tree in this repo.
- Patches are the only engine surface. A Godot tag without a `fortressgd/patches/<tag>/series` file is unsupported.
- `series` is a newline-separated list of patch filenames, applied in order with `git apply --check` then `git apply`.

---

## 4. Versioning and support

Product version: semver.  
Engine support: **current Godot stable + previous stable** listed in `SUPPORTED_GODOT` in the CLI.

When adding a Godot tag:

1. Copy the closest `fortressgd/patches/<tag>/` folder, and set its `godot-commit` to the commit the new tag names (`git ls-remote https://github.com/godotengine/godot.git refs/tags/<tag>-stable^{}`). Builds refuse a clone at any other commit (§14).
2. `fortressgd doctor --godot NEW` must apply every patch with `--check`.
3. Docker build templates for `windows` and `linux`.
4. Export `testdata/sample_project` and run `fortressgd verify`.
5. Run unpacker fixtures in `testdata/fixtures/unpackers.lock.json`.

If a patch fails to apply, fail CI. Do not silently skip patches.

Patchset id = SHA256 of the concatenation of the bytes of the tag's applied patches, `build-deps.sh` and `godot-commit`, hex truncated to 12 chars (a template's id also covers its fixed common files, §18.4). Embed in template filenames.

---

## 5. Secret and derivation

### 5.1 Secret

- 32 bytes, CSPRNG (`openssl rand` or OS CSPRNG).
- Stored as 64 hex chars.
- Environment: `FORTRESSGD_SECRET`.
- File: `--secret-file` (mode 0600).
- Optional keychain via `fortressgd secret generate` on macOS/Windows/libsecret; v1 may implement env + file only.
- **Never** commit. Add `.fortressgd.secret` to the plugin’s suggested `.gitignore`.

`secret_hash` = first 16 hex chars of `SHA256("fortressgd-v1|" + secret_bytes)`.

Rotating the secret **must** rebuild templates. Old PCKs encrypted under the old secret will not load. Document this as intended.

### 5.2 Key derivation (templates)

Do not store the AES-256 key as a raw 32-byte array next to a recognizable error string.

Normative algorithm v1 (`FGD-KDF-1`):

```
input:  secret[32], dialect_salt[16]   # salt from generator, compiled in
ikm   = secret
okm   = HKDF-SHA256(ikm, salt=dialect_salt, info="fortressgd.pck.aes.v1", L=32)
aes_key = okm[0..32)
```

Runtime template:

- **Never compile in the project secret**, or anything it can be recovered from. Everything the secret derives that a template needs (pack key, magic, index permutation, opcode map, public key) is computed when `dialect.gen.h` is written. The pack-signing seed is derived from the secret, so a template that held the secret would let anyone who extracts it sign packs.
- The generator computes `aes_key = FGD-KDF-1(secret, salt)` and compiles it as masked shards: 4×8-byte pieces XOR’d with masks stored separately (`FGD_KEY_SHARDS`, `FGD_KEY_MASKS`). `fortressgd_derive_key()` only reassembles them; the salt does not ship. The key equals the one `fortressgd export` hands Godot, so packs are unchanged.
- The shard and mask arrays are `static const volatile`. With plain `static const` the optimizer folds the XOR at build time (GCC at `-O3`, which `production=yes` uses; clang at `-O2`) and the template stores the key unmasked. `templates build` refuses to cache a template holding the raw key or the secret.
- `tests/test_generator.py` holds this: no array or pair of arrays in the header encodes the secret or the signing seed; the reassembly compiled with every C++ compiler on `PATH` keeps the key out of the object; and the shipped `fortressgd_derive_key()`, compiled and run, returns FGD-KDF-1(secret, salt).
- The masking only stops pattern scanners that look for a raw 32-byte key. A tool that knows this layout reads the key directly (§1.3).
- **Key epochs.** `[production].key_epoch` (integer, default 0) feeds the FGD-KDF-1 salt: `salt = HKDF(secret, domain(tag, "salt"), ...)` for epoch 0 and `domain(tag, "salt|epoch=N")` otherwise. Only the pack key and the string key change; magic, index permutation, opcode map, signing seed, mangle key and `secret_hash` do not. Templates for a non-zero epoch are named `-e<N>` and record `key_epoch` in their manifest; `export` and `verify` use the epoch from `.fortressgd.toml`. An extracted key then opens one release line, not every future build. Rotating the secret (`docs/secrets.md`) still changes everything.
- **String key (#19).** With `[production].encrypt_strings = true`, string constants in bytecode are encrypted with a second key, `string_key = HKDF-SHA256(secret, salt=dialect_salt, info="fortressgd.strings.aes.v1", L=32)`: the same per-build salt as the pack key, so `key_epoch` changes it too. The template decodes it with `fgd_string_key()` from the generated code (§18.3), stored like the pack key; the export side passes it to the shared editor for one export (§18.5). Neither key is derived from the other, so one does not give the other away. §8.4 has the format.
- Wipe stack buffers after use.
- Replace or encrypt known anchor strings used by KeyDot (`Can't open encrypted pack directory.` and similar). Since generator v5 the template decodes them, and every other message the patches print, with `fgd_message()` from the per-build generated code (§18.3). Until then they were XOR'd with one fixed byte in `fortressgd_kdf.cpp`. That encoding was the same in every template, and because the arrays were not `volatile` the optimizer folded the decode at build time: the e2e templates of December 2026 held `Can't open encrypted pack direct…` as plain 16-byte constants (#20).
- Add no fixed string to Godot. A string literal in a patch, or a condition Godot's `ERR_FAIL_COND*` macros compile in as text, is the same in every template and names the tool or the option it serves (it did: `!fortressgd_ed25519_verify(...)` and the signature prefix `fortressgd.pack.sig.v1`). `tests/test_patches.py` fails on either in an added line. Patched code is still recognisable by its instructions; the goal is no free label, not a template that cannot be told from stock.

Editor / packer side:

- The official editor encrypts with the **final AES key**.
- CLI computes `aes_key = FGD-KDF-1(secret, salt)` and either:
  - injects it into the export preset at export time in memory, or
  - passes `GODOT_SCRIPT_ENCRYPTION_KEY` / the export CLI equivalent for the duration of one export.
- The export also sets `encrypt_pck`, `encrypt_directory` and, when the preset's `encryption_include_filters` is empty, `encryption_include_filters="*"` for that run. Godot encrypts a body only when it matches that filter, and an empty filter encrypts none. A non-empty preset filter is kept, with `project.binary` added when the filter does not already cover it: the project settings hold the `fortressgd_production` feature tag and the plugin's path, which name the tool (#20).
- **IV seed.** The export also sets the preset's `seed` to `iv_seed = HKDF-SHA256(secret, salt=dialect_salt, info="fortressgd.pack.ivseed.v1", L=8)` as a little-endian integer, masked to 63 bits (Godot reads it through an `int64` Variant), and 1 if that is 0 (`core/kdf.py`). With `seed=0`, Godot's default, `EditorExportPlatform::_encrypt_and_store_data` gives every encrypted file a fresh random IV, so every export changes every encrypted byte and a chunk-based updater (Steam's SteamPipe, which matches ~1 MB chunks against the previous build) sends the whole pack again for any change. Valve's review guidance advises against encrypting assets for that reason. With a non-zero seed Godot folds the seed over the file's plaintext (`seed = seed * 33 ^ byte`, `uint64`) and takes the IV from `RandomPCG` on the result, and does the same for the encrypted directory over its records: an unchanged file encrypts to the same bytes and a changed file only changes itself, so an unchanged project should export to an identical pack (e2e checks this with real Godot, below). `core/godot_iv.py` mirrors the file IV; its tests hold known-answer vectors from Godot's own `pcg.cpp`. The seed is not a key: it derives IVs, which ship in the clear, and two equal files already show as equal through the MD5 Godot stores with each. It does not change across exports, but it does with the salt, so a new `key_epoch`, Godot tag or secret (all of which already change the pack key) changes every IV too. Like the other preset values the export sets, it is restored afterwards. `verify` checks it was used (§10, 5f), and e2e exports the sample project twice and compares the packs file by file (`tests/pack_diff.py`) and the executables byte for byte.
- Do not persist `aes_key` on disk.

If PR-style “patch key bytes into official template” lands upstream, FortressGD may use official templates **only** for the AES layer. Dialect and derived-key patches still require FortressGD templates.

---

## 6. Configuration

Project file: `.fortressgd.toml` at the Godot project root. Committed. No secrets.

```toml
schema = 1
godot = "4.6.2"

[production]
allow_dotnet_unprotected = false  # .NET projects are refused unless true (§6.3, #44)
dialect = true
encrypt_strings = false      # opt-in; encrypts string literals in bytecode (§8.4)
key_epoch = 0                # bump per release line for a new pack key (§5.2)
mangle_scripts = true
minify_shaders = false       # opt-in; see §9.1
nameless_bytecode = false    # opt-in; see §8.4
plain_strings = []           # with encrypt_strings: literals left as plain text (§8.4)
sign_packs = false           # opt-in; needs the -sig template (§8.4)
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
# opt-in extras to pack
include = []

[platforms]
build = ["windows", "linux"]

[templates]
cache_dir = "~/.cache/fortressgd"
```

Unknown keys are errors (`fortressgd doctor` and plugin).  
`schema` bump is required when meaning changes.

### 6.3 Release filters (normative)

When production export is on, the export plugin **forces** these excludes unless the user put the same pattern in `[filters].include`:

- `*.cs`, `*.gd` (text scripts — bytecode only)
- DCC / work files listed above
- `addons/fortressgd/**` source maps
- files named `*.fortressgd.map.json`
- `*.pdb` (.NET debug symbols); `verify` also fails on a `*.pdb` next to the artifact or under its `data_*` folder

Godot sorts export plugins by name and gives a file to the next plugin only while none has skipped or remapped it. Its GDScript plugin (`GDScript`) remaps every `*.gd` to bytecode, so FortressGD registers two instances. `FortressGD` sorts before it and skips every excluded path, except a script that only the `*.gd` rule matches, which goes on to become bytecode. `GDScript.FortressGD` sorts after it and skips any `*.gd` that is still text (Text export mode, or a script Godot could not tokenize).

Excluding `*.cs` only keeps the source text out. A .NET game still ships its managed assembly, which decompiles to near-original C#; FortressGD does not obfuscate it. Until .NET support lands (#44), `doctor` and `export` refuse a .NET project (a `*.csproj` at the project root, or `.godot/mono`): the templates are built without `module_mono_enabled`, so its C# would not run, and its assemblies sit outside the pack, unencrypted and unsigned. `[production].allow_dotnet_unprotected = true` turns the refusal into a warning.

If a C# project cannot run without `.cs` in the PCK on a given Godot version, `fortressgd doctor` must print that as a known limitation and refuse `exclude *.cs` rather than produce a broken game. Document the tested Godot versions where excluding `.cs` is safe.

---

## 7. Templates

### 7.1 Naming

```
godot-<ver>-template_release-<platform>-<arch>-fgd<patchset12>-<secrethash16>[-e<key_epoch>][-sig]
```

Example:

```
godot-4.6.2-template_release-windows-x86_64-fgd3a1c0b9d2e4f-9f3c1a77b0e2d145
godot-4.6.2-template_release-windows-x86_64-fgd3a1c0b9d2e4f-9f3c1a77b0e2d145-sig
```

The `-sig` variant is built when `[production].sign_packs = true` and refuses packs without a valid index signature (§8.4). The two variants never share a cache entry.

A macOS template is one universal binary (x86_64 and arm64) packaged as Godot's `macos.zip`, so its arch is `universal` and its name ends in `.zip` (§18.9):

```
godot-4.7.2-template_release-macos-universal-fgd3a1c0b9d2e4f-9f3c1a77b0e2d145-g6.zip
```

The shared export editor (§8.3) has no secret hash, epoch or `-sig` part, because it holds nothing project-specific:

```
godot-<ver>-editor-linux-<arch>-fgd<patchset12>-p<editorheader8>
```

`<editorheader8>` is the first 8 hex of the sha256 of `patches/common/fortressgd_editor_dialect.h`, which the patchset id does not cover.

### 7.2 Build

Docker image `Dockerfile.templates`:

- Input: Godot tag, patch dir, `dialect.gen.h`, and `FGD_SECRET_HASH` (the public 16-hex id for the template name). The project secret never enters the container, as a build-arg, an env var or a mount: the host writes `dialect.gen.h`, which holds only the masked pack key and public values (§5.2).
- Steps: shallow clone tag → `git apply` series → copy generated headers → `scons target=template_release production=yes debug_symbols=no` per platform → `strip` where applicable → emit artifact + `manifest.json`.

`manifest.json`:

```json
{
  "godot": "4.6.2",
  "patchset_id": "3a1c0b9d2e4f",
  "secret_hash": "9f3c1a77b0e2d145",
  "kdf": "FGD-KDF-1",
  "dialect_id": "…",
  "platform": "windows",
  "arch": "x86_64",
  "require_signature": false
}
```

Do not put the raw secret or `aes_key` in the manifest.

macOS templates are not built in Docker: Apple's SDK cannot be redistributed, so they are built natively on a Mac (§18.9).

### 7.3 Cache

`~/.cache/fortressgd/templates/<filename>`.  
`~/.cache/fortressgd/editor-cache/<editor>-<key>/`: the shared export editor's own Godot cache (§18.5). It is safe to delete.  
CI: restore cache key `fgd-templates-{godot}-{patchset}-{secret_hash}-{platforms}-e{key_epoch}`, with `-sig` appended for the signature-required variant.

---

## 8. Generator and dialect

### 8.1 Inputs

- secret bytes
- godot tag
- optional user `dialect_seed` (default: `HKDF` info `"fortressgd.dialect.v1"`)

### 8.2 Outputs (v1)

File `dialect.gen.h` (committed nowhere; build artifact):

- `FGD_KEY_SHARDS[4][8]`, `FGD_KEY_MASKS[4][8]`: the pack AES key, masked (§5.2). Never the project secret or the salt.
- `FGD_PACK_MAGIC` (u32, must not equal stock `0x43504447` / `GDPC` when `dialect = true`)
- `FGD_INDEX_PERM[N]` describing field order of the pack index record
- `FGD_OPCODE_MAP` / `FGD_OPCODE_UNMAP`, `FGD_PACK_PUBKEY`, `FGD_REQUIRE_PACK_SIGNATURE`

Deterministic: same secret + tag + generator version ⇒ identical header.

### 8.3 Pack hooks (patch)

Minimal hooks in `core/io/file_access_pack.cpp` (and editor packer counterpart):

- Read/write magic from `FGD_PACK_MAGIC` when compiled with `FORTRESSGD_DIALECT`.
- Index field order from `FGD_INDEX_PERM`.
- Stock official builds remain 100% compatible. Dialect exists only in FortressGD templates **and** in the packer used at export.

Export packer: the CLI drives the **shared FortressGD export editor** with `--export-pack`, on the export machine only. Designers do not use it.

- `fortressgd templates build --editor` builds it in Docker once per Godot tag (`target=editor`, the same series, Linux only, no LTO). Instead of a generated header it gets the fixed `patches/common/fortressgd_editor_dialect.h`, and it is compiled with `FORTRESSGD_DIALECT`, `FORTRESSGD_NAMELESS_EXPORT` and `FORTRESSGD_STRINGS_EXPORT` only: the editor writes packs and bytecode, and never runs the game's bytecode or checks pack signatures. The build fails unless the binary holds the names of the three variables below, which only those defines compile in.
- `fortressgd export` passes the project's magic and index permutation in `FORTRESSGD_PACK_PARAMS=1:<magic, 8 lowercase hex>:<permutation, 4 digits>` for that one process, and the AES key in `GODOT_SCRIPT_ENCRYPTION_KEY` as for a stock export (§18.5). Unset, the editor reads and writes stock packs. Malformed, it exits with status 2 at startup.
- With `nameless_bytecode = true` it also passes `FORTRESSGD_NAMELESS=1` (§8.4). Unset, empty or `0`, the editor writes stock bytecode; anything else, it exits with status 2 at startup.
- With `encrypt_strings = true` it also passes `FORTRESSGD_STRINGS=1:<string key, 64 lowercase hex>[:<UTF-8 hex>,<UTF-8 hex>...]` (§8.4): the build's string key, then each `plain_strings` entry. Unset or empty, the editor writes string constants as text; malformed, it exits with status 2 at startup.
- The CLI looks for the editor in `FORTRESSGD_EDITOR`, then the cache (on Linux hosts), then the usual Godot lookup, which still finds a patched editor a user built for one project. It fails the export if the pack it gets back is not in the project's dialect, so an official editor cannot produce a stock pack for a dialect template. With `nameless_bytecode = true` it also fails the export, whatever `verify_on_export` says, if any packed `.gdc` still has the stock tables. With `encrypt_strings = true` it fails the export the same way if any packed `.gdc` holds a string constant as text that `plain_strings` does not list, or an encrypted one that does not decrypt with the build's string key. That is what an official editor, or a shared editor built before #19, gives back. The error gives counts, never a literal.

A macOS preset is exported with `--export-release` instead, also with the dialect: Godot's macOS exporter writes the app bundle and calls the same `save_pack`, so the dialect, nameless and string hooks apply as with `--export-pack` (§18.9).

Do not reimplement the full Godot packer in Python in v1.

### 8.4 Phase 5 (nameless bytecode, opcode map, pack signatures, encrypted string literals)

- Opcode permutation table for GDScript VM (`opcode_map.py`): data-only `FGD_OPCODE_MAP` / `FGD_OPCODE_UNMAP` in `dialect.gen.h`. Compiler emit and VM dispatch use the table when `FORTRESSGD_OPCODE_MAP` is compiled in.
- Ed25519 signatures over the pack index when `[production].sign_packs = true`. Public key is data-only (`FGD_PACK_PUBKEY`); the private seed is derived from the project secret, which never ships, so no template or pack yields it.
  - Signed message: the on-disk directory bytes from the directory offset to the end of the directory, with no prefix. The signing key is derived for pack directories alone (`fortressgd.pack.ed25519.v1`), which already separates this use; the text prefix v1 signed had to be compiled into every template and named the tool (#20). For an encrypted directory that is the plaintext `u32 file_count` plus the FileAccessEncrypted blob (`md5[16]`, `u64 length`, `iv[16]`, ciphertext padded to 16 bytes). The 64-byte signature sits in the reserved header area at offset 40 (V3/V4).
  - The template verifies the signature before it registers any index entry, for plaintext and encrypted directories alike.
  - **How a template learns signatures are required (decision, #11):** `templates build` with `sign_packs = true` passes `FGD_REQUIRE_SIGNATURE=1` into Docker; the generator writes `FGD_REQUIRE_PACK_SIGNATURE = 1` into `dialect.gen.h` (0 otherwise); `manifest.json` records `"require_signature"`; the filename gets `-sig` (§7.1). Such a template refuses a pack whose signature is missing, all-zero, or invalid. `FORTRESSGD_SIGN_PACKS` (passed as Godot's `cppdefines`) stays compiled into every template, so a template without the requirement still rejects an invalid non-zero signature. `fortressgd export` with `sign_packs = true` fails if only the non-`-sig` template is cached.
  - **Encrypted sparse bundles on 4.7.2 (decision, #11):** unsupported with `sign_packs`. Godot 4.7 stores the sparse-bundle directory salt at header offset 40, where the signature goes. The patched reader reads the salt there as upstream does and, when a signature is required, refuses to load such a pack; `fortressgd export` refuses to sign one. Windows and Linux exports are not sparse by default.
- Nameless bytecode (`0003-nameless-bytecode.patch`): packed `.gdc` has empty stock identifier and line tables (both counts 0). What the engine needs from them moves to an `FGDN` block between the stock tables and the tokens: `"FGDN"`, `u32` name count, each name as the stock table stores it (`u32` length, then each UTF-32 character XORed with `0xb6`), `u32` line-start count, then `u32` token index, line and column for each token that starts a line. The line table cannot simply be dropped: the token stream holds no `NEWLINE`, `INDENT` or `DEDENT`, and `GDScriptTokenizerBuffer::scan()` rebuilds them from the line starts' columns, so a script with an indented body would not parse without it. `fortressgd verify` fails if a stock table is still present when `[production].nameless_bytecode = true`.
  - **Who writes it (#73).** The patch has two halves. `FORTRESSGD_NAMELESS`, in every template, reads an `FGDN` block when both stock tables are empty; stock bytecode loads as before. `FORTRESSGD_NAMELESS_EXPORT`, in the shared export editor only, writes it, and only for an export that sets `FORTRESSGD_NAMELESS=1` (§8.3). So the same editor writes stock bytecode for a project that did not opt in, and no template carries the save side.
  - **With `dialect = false`** export runs the shared editor too, with `--export-release` and no `FORTRESSGD_PACK_PARAMS`: it writes a stock pack, encrypted with the derived key, as the official editor would. Nameless bytecode therefore needs `templates build --editor` (or `FORTRESSGD_EDITOR` on other hosts) whatever the dialect setting, and `export` fails if the bytecode it gets back is not nameless.
- Encrypted string literals (`0007-string-table.patch`, #19, `[production].encrypt_strings`, off by default). Without it a script's string literals sit in the `.gdc` constant table as text, and once the pack layer is gone (a runtime dump of the pack key, §1.3) they are the natural-language signal that tells a reader what each script does, even when nameless bytecode has removed the names.
  - **Format.** Each `String`, `StringName` and `NodePath` constant of the GDSC constant table is replaced, in its place, by a `PackedByteArray` (`fortressgd/core/string_table.py`): `kind` (1 byte: 1 `String`, 2 `StringName`, 3 `NodePath`), `iv` (16 bytes), then the UTF-8 text under AES-256-CFB128 with the string key (§5.2) and that IV. The IV is `SHA-256(key || kind || text)[:16]`. The constant table only ever holds the literal tokens the tokenizer makes (null, bool, int, float and the three string kinds; constant folding happens later, in the compiler), so a `PackedByteArray` there can only be an encrypted string and no marker is needed. There is no separate table and no index map: the ciphertext replaces each constant where it was, so nothing else exists to leak.
  - **Check.** The template recomputes the IV from the text it decrypted and refuses the script (`ERR_INVALID_DATA`) if it differs. A template with another build's key, or a damaged constant, fails to load the script instead of running it with wrong strings.
  - **Who writes it.** Like nameless bytecode, two halves in `gdscript_tokenizer_buffer.cpp`. `FORTRESSGD_STRINGS`, in every template, decrypts each such constant in `set_code_buffer`, while it reads the constant table, before any token uses it. `FORTRESSGD_STRINGS_EXPORT`, in the shared export editor only, encrypts them when it saves the table, and only for an export that sets `FORTRESSGD_STRINGS` (§8.3). A project that did not opt in gets stock bytecode from the same editor, and stock bytecode loads in every template as before.
  - **When it decrypts.** Once per script, at load, not on use: the VM, its hot path and `GDScriptFunction` are unchanged, and a literal costs nothing after the script has loaded. The issue asked for a hot-path allowlist for strings decrypted on use; with decryption at load there is no hot path to exempt, so the config key it asked for is `[production].plain_strings` instead: a list of exact literals the editor leaves as text, for a project that wants a literal readable (for example one a mod or a tool greps for). It costs nothing at run time either way.
  - **What it protects.** The static attack: the pack, the `.gdc` with the pack layer removed, and anything a decompiler makes of it. The strings are plain in memory once a script has loaded, and a runtime dump reads them (§1.3). The ciphertext has the length of the text, and two equal literals encrypt to the same bytes (the IV depends only on the key, kind and text), so a reader can count and compare literals without reading them. Scenes and resources (`.tscn`, `.tres`, `.res`) are not touched.
  - **Reflection (#2).** The mangler works on source before Godot tokenizes it, and the template restores each literal exactly, so `call("name")`, `connect("signal", ...)`, `&"name"` and `^"path"` behave as before. What the mangler keeps readable because a literal names it (`fortressgd mangle-report`, "string literal") stays readable as an identifier; only the literal itself is hidden.
  - **Keys.** The `.gdc` body is already encrypted with the pack key when the directory is encrypted. The string key is a second, independent key, so the literals stay hidden from whoever holds the pack key alone, which is the case GDRE meets once a pack is restocked (`tests/test_unpackers.py`).
  - **With `dialect = false`** export runs the shared editor with `--export-release`, as for nameless bytecode. `encrypt_strings` needs the shared editor whatever the dialect setting, and refuses `.zip` exports. With *Compressed binary tokens* the check needs Python 3.14 (zstd), as for nameless bytecode; without it, it fails closed.

---

## 9. Script mangling

v1 lives entirely in the `EditorExportPlugin` / CLI export path. No engine patch required.

Behavior:

- Process only files that would be packed as GDScript.
- Strip comments, `assert`, `print_debug`, `breakpoint` (release).
- Rename user identifiers: `"_f" + HMAC-SHA256(mangle_key, "fortressgd-mangle-v2|<name>|<attempt>")[:10]`, with `mangle_key = hex(HMAC-SHA256(secret, "fortressgd.mangle.key.v1"))`. The Python and GDScript manglers must agree; `tests/mangle_corpus` holds them to it. Never key the mangler with `secret_hash`: it is public (logs, cache keys, template names), and v1 did, so anyone with it could hash guessed names and reverse the renaming. The mangle key is secret material: `leakscan` and the Action's log masks cover it.
- Never rename: Godot lifecycle methods, engine APIs, `class_name` entries, or any engine name (`engine_members.json`, from `tests/engine_members.py`: every method, property, signal, constant and enum value of every class, every global function, constant, enum value and singleton, and every class name, for each supported Godot). The rename map is global, so a user `var velocity` or `enum { OK }` in one script would otherwise rename the bare `velocity` a `CharacterBody2D` script uses, or the global `OK` everywhere. `mangle-report` lists the declared names this keeps. CI's Godot job checks the list against each Godot's API dump. GDExtension classes exist only once Godot loads the extension, so export asks first (#85): when the project has a `.gdextension` that Godot's editor would scan (not under a dot folder, a folder holding a `.gdignore`, or a nested project; folders linked in are followed), the editor that will export runs the package's copy of `addons/fortressgd/gdextension_names.gd` against the unrewritten project (`--headless --path <project> --script <file> -- <out.json> res://<each .gdextension>`, with the caller's environment, never the export's: no secret or key). As a `MainLoop` it runs no autoload or scene. It loads each extension the editor has not (a project never opened in an editor has no `.godot/extension_list.cfg`), then lists, for every class `ClassDB.class_get_api_type` reports as an extension class, the class name and the methods, properties, signals, integer constants, enums and enum values it declares, plus singletons whose object is an extension class. An editor build has initialized every level, so editor-level classes are listed too. It writes nothing into the project. Export keeps every listed name, as it keeps names addon scripts mention. An extension that does not load there (no library for the editor's OS and architecture, a library that fails to load), or a collector that fails, writes nothing, or has not written its list when 300 s run out, leaves that extension's names unreserved: export warns, naming the extension and the reason, and `## fortressgd:keep` is the fallback. A list written before a hang in an extension's teardown counts. Godot's own log goes to a temporary `--log-file`, so the run does not rotate the game's `user://logs`. The editor plugin's mangler (editor exports) lists them the same way from the extensions the editor has loaded, and warns about any it has not. `mangle-report` asks a Godot editor (`FORTRESSGD_GODOT`, `GODOT`, `GODOT_BIN`, or `godot`/`godot4` on `PATH`) the same way and reports these names as "also a GDExtension class member". That loads the extensions' native libraries, so `--no-godot` skips it; without an editor, or with `--no-godot`, it notes which extensions it did not list. `tests/test_gdextension_names.py` builds a small C extension (`tests/gdextension/probe.c`) against each supported Godot in CI and checks that the mangled project still runs. The cost is coverage: common names such as `delta`, `value` or `target` are engine members and always ship readable. The list grows with FortressGD releases, so which names are mangled depends on the FortressGD version as well as the secret. A name a scene, resource or `project.godot` mentions stays readable, unless `rewrite_scenes` (§9.2) can follow the reference and rewrites the file in the same pass.
- Emit the source map to `<project>/.fortressgd/maps/<export path relative to the project>.fortressgd.map.json` when mangling is on (an export outside the project goes to `_external/<file>-<sha256(path)[:8]>`). Never next to the artifact: the map reverses all mangling and build folders are uploaded whole. `.fortressgd/` gets a `.gdignore`; `init` suggests git-ignoring it; `verify` fails on a map next to the artifact.
- If `call("name")` / `rpc("name")` / `set("prop")` string usage is detected and not marked with an explicit allow annotation, **fail export** with file:line. Do not silently ship a broken game.
- The rewritten scripts are on disk only for Godot's run. `fortressgd export` checks every script and shader before it writes any file, writes them inside the block whose `finally` restores them, and puts back each file's original bytes (BOM and line ends included). The editor plugin does the same from `_export_end`, also when the export aborts after mangling. A file that cannot be written back is named in the error, never skipped silently.

`fortressgd mangle-report` runs the same analysis as export (`fortressgd/core/mangle_report.py`) and lists every declared name that stays readable, with the rule that kept it and the file that triggered it. It needs no secret: which names are renamed does not depend on the mangle key. A test holds the report to the export's rename map. Use it to see what a decompiler still shows and which rules are worth narrowing.

Annotation (optional, v1):

```gdscript
## fortressgd:keep
func public_mod_hook():
    pass
```

Document in `docs/agent-rules.md` for AI coding agents:

- Use Callables, not string `call`/`rpc`.
- No secrets under `res://`.
- No string `set`/`get` for user properties.

With `nameless_bytecode` on (§8.4), packed bytecode drops the stock symbol and line tables, so stock decompilers lose names even without mangling. The names the engine needs move to the `FGDN` block, so a FortressGD-aware decompiler still reads them; only mangling removes names.

### 9.1 Shader minifying (#32)

Godot has no compiled form for `.gdshader` and `.gdshaderinc`: the runtime compiles the text, so it ships. `verify` fails on a packed shader that still has a comment (§10, 5c). With `[production].minify_shaders = true` export removes them:

- Comments, indentation, blank lines and every space between tokens that Godot's tokenizer does not need (`a - -1` keeps its space, `a = b` loses both). Comments are removed with the rules of Godot's `CommentRemover` (`servers/rendering/shader_preprocessor.cpp`): a `"` toggles a quoted span in which `//` and `/*` are text, and a block comment leaves only its newlines.
- Line breaks stay. Godot expands macros one line at a time, at most 50 passes per line, and a function-like macro takes its arguments from the rest of its line, so joining lines could change or break expansion.
- Directive lines (`#define`, `#include`, `#if`…) and their `\`-newline continuations stay as written, apart from leading and trailing spaces: spacing in a macro body or include path can matter (`#define A (x)` is not `#define A(x)`).
- An unterminated `/*`, a stray `*/` or a shader that is not UTF-8 fails the export with the file and line, as it would fail in Godot.
- Every shader in the project is minified, addons included; only `addons/fortressgd/` is skipped.

`fortressgd export` (`core/shader_minify.py`) rewrites the shaders on disk for Godot's run and restores them byte for byte afterwards, as it does mangled scripts, and sets `FORTRESSGD_CLI_EXPORT` so the plugin does not repeat the work. An editor export (`shader_minify.gd`) leaves the files alone: the plugin reads each shader in `_export_file`, passes the minified text to `add_file` under the same path and skips the original, so Godot packs it with the preset's encryption filters. `tests/shader_corpus` holds the two minifiers to the same output. CI's Godot job compiles the corpus before and after minifying with the dummy renderer, which runs the real preprocessor and compiler, and requires the same uniforms (names, types, hints), then checks that an editor export packs the minified text.

Not covered yet: identifiers are not renamed, so descriptive local and function names still ship (`uniform` names must stay, since scripts and materials set them by string); shader code embedded in `.tscn` / `.tres` (`Shader` sub-resources) and visual shaders are neither minified nor checked.

### 9.2 Scene rewrite (#34)

By default every identifier-shaped word in a `.tscn`, `.tres` or `project.godot` keeps its name everywhere, and `@export` variables are never renamed, since scenes set them by name. With `[production].rewrite_scenes = true` (it needs `mangle_scripts`; `core/scene_rewrite.py`) export renames those names too, and rewrites the text resources to match, wherever it can tell which script a reference lands on. A reference is followed only when it resolves to a game script that declares the name (its own members, or a parent script's through `extends`):

- a property key on a `[node]`, `[resource]` or `[sub_resource]` whose script is known: its own `script = ExtResource(...)`, the root script of the scene it instances, or the script of a node inside an instance it overrides (`Player/Hitbox`), followed through inherited and nested scenes;
- the names in a node's `node_paths=PackedStringArray(...)` (typed node exports);
- a `[connection]`'s `signal` on the `from` node and `method` on the `to` node, both inside the scene;
- an `Animation` sub-resource that a mixer in the same scene owns through an `AnimationLibrary`'s `_data`: a track path's first property (`NodePath("Player:max_health")`) and a method track's `"method": &"name"`, with the mixer's `root_node` resolved;
- `[autoload]` keys in `project.godot`, which become rename candidates themselves, so `GameState.x()` in scripts and the autoload entry change together.

Every other word stays readable: node path literals in scripts (`$"/root/GameState"`, `%Menu`), words inside strings (`text = "..."`, `NodePath("/root/...")`), property keys of nodes without a game script (engine properties), methods and signals on nodes outside the scene, tracks of an `Animation` saved as its own `.tres` (no mixer is known), built-in scripts (`GDScript` sub-resources), section tags of `project.godot` (they are part of `project.binary` keys), and the structural strings of Godot's binary scene format (`names`, `nodes`, `conns`…). Binary `.scn` / `.res` files are read uncompressed for every identifier-shaped word, all kept; a compressed one fails the export, since its references cannot be read (the editor saves binary resources compressed unless Editor Settings > `filesystem/on_save/compress_binary_resources` is off; save them as text, or turn that off and save them again). `addons/fortressgd/` is skipped. The rename map stays one global map: a name is renamed everywhere or nowhere.

The rewritten resources are on disk only for Godot's run and are restored byte for byte with the scripts (a UTF-8 BOM is kept; a file that is not UTF-8 or does not parse fails the export before anything is written). After Godot exports, `fortressgd export` decrypts every packed scene, resource and `project.binary` and fails if one still holds a renamed original name: Godot packed a converted scene from a stale `.godot/` cache, or a reference was missed. It runs as part of `verify_on_export` (§10, 5e), and on its own when that is off. Imported assets (`.godot/imported/`, such as a glTF converted to a compressed `.scn`) are not checked: importers build them from source files, never from the project's scenes. `.zip` exports are refused before Godot runs.

Renamed `@export` names are also the keys a custom `Resource` is stored under when the game saves it with `ResourceSaver` (`user://` saves, settings). A save written by a build with different names (an earlier release, a build without `rewrite_scenes`, an editor run) loads without those fields. Keep save data in names you control (a `Dictionary` with string keys, `fortressgd:keep` on the saved vars) before turning `rewrite_scenes` on for a game that has shipped.

An editor export refuses `rewrite_scenes` and aborts with the CLI command to run instead: the plugin would have to rewrite the scenes before Godot loads them for export, which `EditorExportPlugin` gives no hook for. `mangle-report` reads the setting and reports what export would do. Node names are not renamed yet.

`tests/scene_corpus` holds the rewrite's output: a project with each kind of followed reference, a scene saved by Godot 4.6.2 (one `libraries/<name>` key per animation library), the references that are not followed, an engine-name collision and an autoload reached by node path. CI's Godot job runs each runnable case before and after the rewrite and requires the same output.

---

## 10. Verify

`fortressgd verify <artifact>`

Checks:

1. Parse pack with **FortressGD** dialect + derived key (must succeed).
2. Parse pack with **stock** GDPC parser and empty/no key (must fail if dialect or encrypt on).
3. File list contains no excluded patterns from §6.3.
4. No packed `*.fortressgd.map.json`, and none next to the artifact.
5. If `nameless_bytecode`: fail if a packed `.gdc` still has a stock identifier or line table (§8.4).
5a. If the pack directory is encrypted: fail if no file body is encrypted, or if any script body (`.gdc`, `.gde`, `.gd`) is not. `[filters].include` exempts a path.
5b. Byte scan of the artifact, and of the game executable given with `--executable` (`core/artifact_scan.py`, #20). It fails with the kind, the file and the offset, never the value:
   - `secret-material`: the project secret, mangler key, pack AES key (for the configured `key_epoch`), string key (§8.4) or pack-signing seed, as raw bytes, hex, upper-case hex or UTF-16 hex. Needs the secret; the same needles as `leakscan`.
   - `fingerprint`: a string naming FortressGD (`core/anchors.json`), as ASCII or UTF-16LE. Protected builds only (dialect, or an encrypted directory): a Phase 1 pack is readable anyway and its project files name the editor plugin.
   - `anchor-string`: the stock Godot strings KeyDot-class scanners key on, per Godot tag (`core/anchors.json`), or a 16-byte piece of one (`anchor_fragments`): an optimizer that folds a decoded string back into constants stores it in 16-byte pieces, and the v4 templates held exactly those. Protected builds only, since a Phase 1 executable is a stock template. Tests check that `0001-key-derive.patch` removes each one.
   - `stock-magic`: a stock `GDPC` header (magic, format 2–4, major 4) in a dialect build, even one too damaged for check 2 to open. There is no `GDSC` check: nameless bytecode keeps the stock magic, and unencrypted bytecode already fails 5a.

   It reads only the bytes as shipped; encrypted bodies are not decrypted for it. Every pattern is at least 8 bytes, so ciphertext does not match by chance. One pass of a literal alternation takes about 7–8 s per GiB in CPython. `export` scans the pack it verifies, and the executable next to it when the pack is a separate file (an embedded pack's executable is the artifact, scanned whole). e2e passes `--executable` for every protected build it verifies, so each template the workflow builds is held to this.
5c. `shader-source`: a packed `.gdshader` or `.gdshaderinc` whose text still has a `//` or `/* */` comment outside quotes (encrypted bodies are decrypted for this check). `[filters].include` exempts a path; `minify_shaders` (§9.1) removes the comments at export.
5d. If `encrypt_strings`: fail if a packed `.gdc` holds a `String`, `StringName` or `NodePath` constant as text that `plain_strings` does not list, or an encrypted constant that does not decrypt and check with the build's string key (§8.4). The error gives counts per file, never a literal. Needs the secret.
5e. If `rewrite_scenes` (§9.2): fail if a packed `.tscn`, `.tres`, `.scn`, `.res` or `project.binary` outside `.godot/imported/` still holds an original name from the export's rename map. Binary resources count a name only inside a stored string, text resources only outside the format's own words; a compressed resource cannot be checked and fails. The map is the one export wrote for the artifact under `.fortressgd/maps/` (for a sibling `.pck`, the executable's), or `--map <file>`; verify fails without one. Needs the secret.
5f. `random-iv`: with the secret, fail if an encrypted file body does not carry the IV Godot derives from the export's IV seed (§5.2) and its plaintext. One body is enough, since Godot applies the preset seed to every file of an export: `project.binary` when it is encrypted (export always encrypts it), else the smallest encrypted body, so the check costs one small decryption even with the pure-Python AES. A pack from an exporter that ignores the seed, or from a FortressGD version before it was set, fails: every export of it re-sends the whole pack in a delta update.
6. Optional: run pinned KeyDot/GDRE binaries from `unpackers.lock.json` in a sandbox when `FORTRESSGD_UNPACKER_TESTS=1`. Failure of those tools to recover the project is a **pass**.

A macOS export (a `.zip` holding `<Name>.app`, or the `.app` folder) is verified through its bundle: checks 1–5f run on `Contents/Resources/<Name>.pck`, and 5b also scans the executable `Info.plist` names in `Contents/MacOS/` (§18.9).

Do not vendor unpacker binaries in the default clone. Document how CI obtains them.

---

## 11. Plugin UX

Dock name: FortressGD.

Fields:

- Production export: on/off (per preset, stored in toml + preset feature tag `fortressgd_production`).
- Secret status: present / missing (never display the secret).
- Godot version detected vs `godot` in toml (mismatch = error).
- Template status: found / missing, with the exact `fortressgd templates build …` command to copy.

Export feature tag: `fortressgd_production`.  
Users can keep a debug preset without the tag.

---

## 12. Phased delivery

Implement in this order. Do not start a later phase before the previous phase’s tests exist.

### Phase 0 — Skeleton

- Repo layout, `DESIGN.md`, `THREAT_MODEL.md`, example toml.
- CLI: `init`, `doctor`, `secret generate`, `secret status`.
- Plugin installs and reads toml.
- `testdata/sample_project` is a tiny 2D project with one scene and one script.

### Phase 1 — Hygiene + verify

- Export plugin enforces filters.
- `fortressgd verify` without dialect (leak checks only).
- Docs: getting-started without custom templates.

### Phase 2 — Templates + FGD-KDF-1

- `fortressgd/patches/4.6.2/0001-key-derive.patch`
- Docker template build for windows-x86_64 and linux-x86_64.
- CLI export sets derived AES key for the official encrypt-PCK path.
- Verify: stock KeyDot fixture fails on the protected exe (when unpacker tests enabled).

### Phase 3 — Dialect

- Generator + `0002-pack-hooks.patch`
- Headless patched editor for `--export-pack`
- Verify: stock PCK parser cannot open the pack.

### Phase 4 — Mangler

- Identifier mangling + export failure on unsafe dynamic calls.
- Source maps.

### Phase 5 — Opt-in hardening (shipped in 0.1.0, off by default)

- Nameless bytecode.
- Opcode map.
- Pack signatures.

Each phase ships behind feature flags in toml so a project can stop at Phase 2.

---

## 13. Testing requirements

Minimum CI (implemented in `.github/workflows/ci.yml` and `e2e.yml`; see `docs/ci.md` for what each covers and what is not covered yet):

- Unit tests for FGD-KDF-1, shard encode/decode, dialect determinism.
- Patch `--check` on every supported tag.
- Docker template build on Linux runner (linux templates required; windows cross-compile if the Dockerfile supports it, else documented manual job).
- Export sample project, `fortressgd verify`.
- Lint: no secret-looking 64-hex strings in the repo except fixtures marked `fake`.

Manual / nightly:

- Unpacker fixtures when tools are available.
- Unpacker canary (`.github/workflows/canary.yml`, #37), weekly and on demand: the **latest** release of each tested tool in `unpackers.lock.json`, resolved through the GitHub Releases API and checked against the sha256 of its download, runs the same tests against the newest e2e run's protected packs. A tool that gets past a protection opens one issue, `Canary: <tool> <version> recovers the sample export`; the next run in which every protection holds closes it. A tool that cannot read the vanilla export is reported apart, as `Canary: <tool> <version> cannot read the vanilla export`, never as a recovery. The pinned tests are unchanged: latest mode is a separate lock file the canary writes (`docs/ci.md`).

---

## 14. Security and supply chain

- MIT license, no telemetry.
- Docker image built from this repo; pin base image digests.
- `fortressgd doctor` warns if plugin files differ from the CLI package version.
- Refuse to run `templates build` if `series` is empty or `git apply --check` fails.
- Pin each Godot tag's upstream commit in `patches/<tag>/godot-commit` (#25). The entrypoint refuses a clone of the tag at any other commit. The pin is a patchset input (after `build-deps.sh`), so template and editor names, cache keys and the relink's state check all cover it, and the build image inputs id (§18.4) covers it too. The test suite downloads upstream files by commit, not by tag. CI fails if an upstream tag no longer names the pinned commit (`tests/test_patches.py`) or if the series no longer applies.
- **Reproducible relinks.** The same project (secret, `key_epoch`, `sign_packs`) relinked in the same build image gives a byte-identical template:
  - Linux: two 4.6.2 relinks in one local image gave the same SHA-256, and the e2e workflow relinks one project twice and runs `cmp`. GCC's LTO, GNU ld's build id and the strip are deterministic.
  - Windows: MinGW ld writes the link time into the PE header by default, so the entrypoint links with `-Wl,--no-insert-timestamp`. With it, two 4.6.2 relinks in one local image gave the same SHA-256. A CI test (`tests/test_reproducible.py`, compilers job) links twice with it and compares, with a control that the stamp is there without it. The e2e workflow checks the Windows template's PE timestamp is 0 (`tests/pe_timestamp.py`). It builds the Windows template from source, so e2e compares no two Windows relinks.
  - Source builds (`--from-source`, `dialect = false`) are not checked for reproducibility.
- `templates build` adds provenance to each cached template's manifest: `godot_commit`, `fortressgd_version`, `build_mode` (`relink` or `source`), and for a relink `build_image` (for a release install, the pinned `@sha256:` reference) and `build_image_id` (Docker's content id), or for a source build `toolchain_image`. It resolves the pin before building. `docs/releasing.md` shows how someone with the secret rebuilds a template in that image and compares the two.
- **Build images do not reproduce bit for bit.** Rebuilding one from the same inputs gives a different digest, for these reasons:
  - `Dockerfile.templates` installs Ubuntu packages from the live archive. The base image is pinned by digest, and the image lists the versions it got in `/usr/share/fortressgd/fortressgd-toolchain.txt`. A dated snapshot.ubuntu.com would pin them, but in testing it served packages at about 45 kB/s, which is too slow for a release build.
  - Layer file times, plus apt and dpkg logs and caches.
  - SCons's `.sconsign.dblite`, which records build times, and the clone's `.git` index, which records file times.
  - On Windows, Godot's `misc/scripts/install_d3d12_sdk_windows.py` (run by `build-deps.sh`) downloads Mesa NIR, the Agility SDK and PIX by version, without a hash check. FortressGD's own downloads in `build-deps.sh` are checked by SHA-256.

  A published image is verified by its digest and attestation, not by a rebuild. SCons comes from Ubuntu (4.5.2), not PyPI.
- Treat `fortressgd/generator/` output as untrusted C to embed: headers only, no executable code snippets from the secret. §18 replaces this rule for generator v2 (0.2), with the constraints in §18.3.

---

## 15. Implementation agent rules

When implementing from this spec:

1. Read this file and `THREAT_MODEL.md` before writing code.
2. Do not add packers, VMs, anti-debug, or network license checks.
3. Do not vendor a full Godot source tree.
4. Prefer small patches. If a hook needs more than ~150 lines in Godot C++, stop and split or redesign.
5. If Godot APIs differ between 4.6 and 4.7, keep two patch folders. Do not `#ifdef` a single patch into unreadability unless the difference is trivial.
6. User-visible errors must include the next command to run.
7. Update this spec in the same PR when behavior changes.
8. Default to failing export rather than shipping a recoverable or broken build.

---

## 16. Glossary

| Term | Meaning |
|---|---|
| Official editor | Unmodified Godot from godotengine.org |
| Template | `target=template_release` binary players run |
| Dialect | Per-secret pack magic + index layout |
| Patchset id | Hash of a Godot tag's patches, `build-deps.sh` and pinned upstream commit |
| FGD-KDF-1 | HKDF-SHA256 key derivation in §5.2 |
| Production export | FortressGD-enabled release preset |

---

## 17. Acceptance for v1

A stranger can:

1. `fortressgd init` in a Godot 4.6.2 project.
2. Put a secret in `FORTRESSGD_SECRET`.
3. Run `fortressgd templates build --platform linux` via Docker.
4. Export with the plugin or `fortressgd export`.
5. Run `fortressgd verify` successfully.
6. Observe that a stock PCK listing tool does not show plaintext scripts, and documented KeyDot/GDRE versions do not fully recover the project.

If that path needs more than the commands above plus installing Docker and the plugin, v1 is not done.

---

## 18. Per-project code (0.2)

Status: implemented (§18.8). §1.3 and `THREAT_MODEL.md` describe what it covers. §8.2 and the `dialect.gen.h` references in §2, §5, §7 and §8.4 describe generator v1, which 0.2 templates no longer use; the shared export editor still gets a fixed `dialect.gen.h` (§18.5).

### 18.1 Why

Generator v1 writes a data-only header (§8.2). Every template for one Godot tag and platform therefore has the same code and the same layout; only the bytes of the masked key, magic, index permutation, opcode map and public key differ. Diffing two projects' templates shows where those bytes are, and a tool that reads them works on every FortressGD game.

Separately, building a template from source takes 30–60 minutes per platform. Users should not compile Godot.

### 18.2 Goals

1. **Per-build code.** The code that stores and decodes the per-project values differs for every `(secret, tag, key_epoch)`. A static extractor that works on one build fails on a build with a different secret or epoch (§1.3, as amended for 0.2).
2. **No Godot compile for users.** `fortressgd templates build` compiles only generated files and relinks. Target: under 10 minutes per platform on a standard GitHub-hosted Linux runner, after the build image is pulled.
3. **One container for everyone.** A published build image per `(FortressGD version, Godot tag, platform)`. The project secret is only an input to the host-side CLI, for example a CI secret in `FORTRESSGD_SECRET`.
4. **Nothing in §5.2 weakens.** The secret, the salt and the signing seed still never reach a template, a pack, a log or a container.

Non-goals stay as in §1.2 and §15 rule 2: no packer, no VM for Godot code, no anti-debug, no network checks. Generated code is small straight-line routines that decode values. It does not virtualize or transform Godot's own code.

### 18.3 Generator v2

Inputs: as §8.1, plus `key_epoch`. A code seed is derived as `HKDF-SHA256(secret, info="fortressgd.codegen.v2|" + tag + "|epoch=" + N)`. It drives a deterministic stream (HKDF-SHA256 in counter mode, standard library only). Same secret, tag, epoch and generator version give byte-identical output.

Outputs, all build artifacts that are never committed:

- `fortressgd_gen.cpp` (one or more files): generated routines.
- `fortressgd_gen_api.h` is **not generated**. It is a fixed header in `fortressgd/patches/common/` that declares the only functions patched Godot code may call:
  - `fgd_derive_key(uint8_t out[32])`
  - `fgd_pack_magic()`
  - `fgd_index_perm(uint8_t out[N])`
  - `fgd_opcode_tables(...)`
  - `fgd_pack_pubkey(uint8_t out[32])`
  - `fgd_message(uint32_t id, char out[FGD_MESSAGE_MAX])` (generator v5): FortressGD's runtime messages (`fortressgd/generator/messages.py`), so the template holds none as text (§5.2). The shared editor never ships and keeps them as plain text in `fortressgd_editor_dialect.h`.
  - `fgd_string_key(uint8_t out[32])` (generator v6): the string key that decrypts string constants (§5.2, §8.4). The shared editor gets it from `FORTRESSGD_STRINGS` for one export instead.

  No Godot file includes generated content, so a new project's generated files never invalidate Godot's object files (§18.4).

What changes per build:

1. **Key routine.** The pack key FGD-KDF-1(secret, salt) is split into 3–8 pieces of random sizes. Since generator v6 the string key (§5.2) is stored the same way, in its own pieces, and reassembled by `fgd_string_key`. Each piece is stored after a random chain of invertible byte or word operations (XOR, add, rotate, byte permutation, a per-build substitution table). Each operation in the chain is emitted in one of several equivalent C++ forms, also chosen from the code seed (`fortressgd/generator/emit.py`): the loop may run forwards, backwards or two at a time, an XOR or add may use an equal arithmetic expression, a rotate its two operand orders. The form changes only the instructions the operation compiles to, never what it computes, so the same operation on a piece of the same length no longer shares machine code across builds unless both also drew the same form. The copy that loads a piece's stored bytes is written out one byte per statement, in an order drawn from the code seed (generator v4): the loads are volatile, so the compiler keeps that order, and two pieces of the same length share at most a few of those instructions. `fgd_derive_key` undoes the chain in a generated order. The pieces live in separately named arrays across several functions, among decoy arrays of the same sizes, which feed decoy computations into a volatile sink.
2. **Encoded parameters.** Magic, index permutation, opcode tables, public key and FortressGD's messages are no longer plain arrays. Each one is stored encoded the same way and decoded by its own generated routine. The opcode tables are decoded once at startup into a heap table, so the VM dispatch cost is unchanged.
3. **Layout.** Function order, array order, sizes of padding and decoys, the operation chain and the C++ form of each operation all come from the code seed.

Constraints that replace §14's "headers only" rule:

- Generated code never contains the secret, the salt, the signing seed or the code seed. It contains what the v1 header already does (the key, masked, and public values), encoded differently.
- Generated code is produced only by `fortressgd/generator/`, from a fixed grammar of operations. It has no loops driven by data, no system calls and no I/O.
- The inputs to every routine are `volatile` loads, so the optimizer cannot fold a routine back into the plain value. This applies with link-time optimization too.
- Every chain has at least one keyed operation (XOR, add or substitution; generator v6). Rotations and byte permutations keep every byte's bits, and rotations that add up to 8 leave a value as it was: before this rule, the code seed of one test secret drew only rotations for a message, and its text sat in the generated source as plain bytes. `tests/test_opchain.py` holds this.
- The Python generator also has an interpreter for its own output. Tests check that interpreter, the compiled C++ (every compiler on `PATH`) and FGD-KDF-1 agree, as §5.2 requires for v1.
- `templates build` still refuses to cache a template that holds the raw key, the secret or the signing seed.

The security switches stay compile-time flags, not generated values: `-sig` (`FGD_REQUIRE_PACK_SIGNATURE`), dialect on or off, and the opcode map on or off. In data, one flipped byte would turn signature checking off.

### 18.4 Build images and templates

Release CI publishes `ghcr.io/salaryman-inc/fortressgd-build:<fgd-version>-godot<tag>-<platform>`, for example `0.3.0-godot4.7.2-linux` (an arch other than x86_64 would add `-<arch>`). Each image holds:

- the Godot source at the tag, with the patch series applied,
- a complete build tree compiled once with placeholder generated files: every Godot object file, plus the scons cache or build directory needed to relink,
- the toolchain from `Dockerfile.templates` and the tag's `build-deps.sh` results.

`fortressgd templates build`:

1. On the host, generates `fortressgd_gen*.cpp` from the secret. The secret stays in the host process, as in §7.2.
2. Runs the build image with the generated files mounted read-only. The container compiles those files only, relinks `template_release`, strips it and writes the manifest.
3. Scans the result as today, then caches it.

The project secret never enters the container. When the CLI itself runs inside a FortressGD container, the compile and link run as a separate unprivileged user that can read neither `.fortressgd.secret` nor the CLI's environment.

**Link-time optimization.** `production=yes` enables it, which makes the relink redo optimization across the whole program. The first implementation measures warm relink time per platform and picks the first option that meets goal 2:

1. Keep full LTO, if the relink fits.
2. Switch to ThinLTO with a link cache (clang on Linux, llvm-mingw on Windows), so a relink reoptimizes only what changed.
3. Turn LTO off for templates, documenting the measured size and speed cost.

**Result: full LTO stays (option 1).** Each warm relink recompiled one file, `core/fortressgd_gen.cpp`.

| Where | Platform | LTO | Warm relink | Template size |
|---|---|---|---|---|
| GitHub-hosted `ubuntu-latest` (e2e run 42823510068) | Linux, 4.6.2 | full | 552 s | |
| GitHub-hosted `ubuntu-latest` (e2e run 42823510068) | Linux, 4.7.2 | full | 560 s | |
| Local, 4 cores | Linux | full | 252 s | 71.8 MB |
| Local, 16 cores | Linux | full | 164–169 s | 71.8 MB |
| Local, 16 cores | Linux | thin, clang + lld + cache | 7–8 s | 79.2 MB |
| Local, 16 cores | Linux | none | 7–8 s | 83.7 MB |
| Local, 4 and 16 cores | Windows (MinGW-GCC) | full | 9 s | 99.8 MB |

- **Linux** meets goal 2 on a hosted runner with full LTO, but with only 40–50 s to spare. A full-LTO relink reoptimizes the whole program, so it gains little from more cores: 252 s on 4 local cores, about 165 s on 16. If runner variance pushes it over 600 s, switch to option 2: ThinLTO with an lld cache, which relinks in seconds at about 10% more size.
- **Windows** needs no change. Godot links MinGW-GCC with `-fno-use-linker-plugin -fwhole-program`, so LTO adds nothing to a relink. The e2e job does not build Windows; these times are local.
- **On CI, the first build compiles the image**: 1942 s (4.7.2) and 2040 s (4.6.2), including that build's own relink. The image is about 6.7 GB unpacked. Prebuilt images (step 4) remove this cost.

Images:

- Built only by a release workflow on protected `v*` tags. It pushes with `GITHUB_TOKEN` (`packages: write` for that job only) and attests provenance with `actions/attest-build-provenance`.
- Each CLI release pins the digests (`@sha256:`) of its images and refuses any other digest unless the user passes `--image` explicitly.
- Building the image from source with the same Dockerfile stays supported (`templates build --from-source`), for users who will not run prebuilt toolchains.

Naming and cache: template names and the CI cache key gain the generator version, for example `-g6`. A template from one generator version never reuses another version's cache entry, in either direction.

**Implementation (step 3).**

- `fortressgd/docker/Dockerfile.build` layers the build image on the template image. Its context is the tag's patches and `patches/common`; it runs the entrypoint with `FGD_MODE=prebuild` and defaults to `FGD_MODE=relink`.
- Prebuild compiles the tree against `common/fortressgd_gen_placeholder.cpp`, whose functions trap, so a template linked against it by mistake dies at startup. It records in `/work/godot/.fortressgd` what a relink must match (patchset, tag, platform, arch, defines, LTO mode, build-deps flags), then deletes the placeholder-linked binary.
- Relink refuses the placeholder and any file the generator did not write, and checks that state against the request. It installs the project's `fortressgd_gen.cpp`, replays the prebuild's exact SCons arguments with no network, and fails unless SCons recompiled `core/fortressgd_gen.cpp`.
- `sign_packs` reaches only `core/io/file_access_pack.cpp`, through `core/fortressgd_variant.h`, which the build writes per template. It is still a compile-time `#define`, but switching it recompiles that one file instead of the tree a global define would invalidate. Dialect on or off changes `file_access_pack.h`, which is included widely, so images are built with the dialect on and dialect-off templates are built from source.
- Until the release workflow publishes images (step 4), `templates build` builds the image locally the first time, tagged `fortressgd-build:godot<tag>-<platform>-<inputs>`. `<inputs>` is the build image inputs id: 12 hex digits of SHA-256 over the Godot tag, its pinned upstream commit (§14), platform, arch, template patchset, template image, `Dockerfile.build`, placeholder and LTO mode, so a stale local image is never reused. `--from-source` keeps the full compile in a fresh container.
- The template patchset id also covers the fixed common files every template compiles (`fortressgd_gen_api.h`, `fortressgd_gen_shim.h`, `fortressgd_gen_shim.cpp`). The shared editor's id does not.

**Implementation (step 4).** See `docs/releasing.md`.

- `.github/workflows/release.yml` runs on `v*` tags. It checks that the tag matches `__version__` and `plugin.cfg`. Then one job per Godot tag and platform builds the image with `python -m fortressgd.release build-image`, which uses the same `Dockerfile.build` and inputs as a local build, and pushes it to `ghcr.io/<owner>/fortressgd-build`. Each image gets one tag, `<version>-godot<tag>-<platform>`, and carries its inputs id in the label `io.github.salaryman-inc.fortressgd.build-inputs`. Each job attests its image's digest and pushes the attestation to the registry. Only these jobs get `packages: write`.
- The last job writes `fortressgd/images.lock.json` with `write-lock`, which requires one entry per supported tag and platform. It builds the wheel and sdist with the lock inside and checks both carry it. It attests the wheel, the sdist and the lock, and creates a draft release with all three attached.
- The lock pins `<repository>@sha256:<digest>` together with the image's inputs id. `templates build` checks that this id matches the one it computes from the installed patches and Docker files, pulls the digest, and relinks in it, so Docker refuses any other content. The ids differ only in a modified install. That fails and names `--from-source`, and so does a failed pull.
- `--image REF` relinks in another image for one platform. The relink's state check still refuses an image built for another patchset, tag, platform or LTO mode. `--patches-dir` ignores the lock and builds locally. A source checkout has no lock, and builds locally as in step 3.
- A git checkout of the tag can't contain digests that exist only after the tag is built, so the lock ships in the wheel and as a release asset. The `build-templates` Action runs from the tag's checkout. At a release tag, or a commit SHA that one points at, it downloads the asset and checks it with `gh attestation verify`: signer workflow `release.yml`, source ref the tag, source digest the commit. Then it puts the lock where the CLI reads it.
- `doctor` reports, for a dialect project's build platforms, whether each pinned image is pulled.
- `.github/rulesets/release-tags.json` restricts creating, updating and deleting `v*` tags to repository admins. An admin applies it with `gh api`.

### 18.5 Export side

Status: implemented (§8.3), except that the editor is built by `templates build --editor` and cached; it moves into the build image with §18.4.

The machine that exports is trusted: it already holds the secret. So the export side does not need per-build code.

- The patched headless editor (§8.3) is built **once** per Godot tag, without generated code, and ships in the build image.
- At export, the CLI passes the per-project values to it in environment variables for the length of one export: `FORTRESSGD_PACK_PARAMS` (magic and index permutation), `GODOT_SCRIPT_ENCRYPTION_KEY` (the AES key), with `nameless_bytecode`, `FORTRESSGD_NAMELESS=1`, and with `encrypt_strings`, `FORTRESSGD_STRINGS` (the string key and `plain_strings`, §8.3). They are never written to disk, never passed as arguments, and never logged. The CLI removes `FORTRESSGD_NAMELESS` and `FORTRESSGD_STRINGS` from the editor's environment when the project did not opt in, so a value left in the caller's environment never reaches an export.
- The editor needs no opcode tables. A pack carries GDScript as tokens, and the template compiles them to bytecode with its own table, so the editor's bytecode never reaches a pack.
- Pack signing stays in the CLI (`fortressgd/core/pack_sign.py`). The editor never sees the signing seed.
- The editor gets its own Godot cache directory: `fortressgd export` sets `XDG_CACHE_HOME` to `<cache_dir>/editor-cache/<editor file name>-<key>`, where the key hashes the binary's resolved path, size and mtime. This works around an upstream Godot 4.7 crash. Godot names its class-doc cache by minor version only (`editor_doc_cache-4.7.res`) but checks it against a hash of the exact build. When a different 4.7 build wrote it (the user's official editor, or 4.7.1 before an upgrade to 4.7.2), the editor rebuilds it through deferred calls that finish after a headless export has freed the editor. `EditorNode::is_cmdline_mode()` then returns false, the script-doc regeneration thread walks the freed file system, and the process dies with SIGABRT after writing the pack. Godot's crash handler prints nothing, because the OS singleton is already gone. Official binaries alone reproduce it: import with 4.7.1, then `--export-pack` with 4.7.2. 4.6 is not affected. With its own directory, only one build ever writes the shared editor's cache, and the editor no longer rewrites the cache of the user's own editor. The workaround needs no Godot patch.

That removes the per-project editor build, which the dialect path needed in 0.1.

### 18.6 Compatibility

- Generator v2 derives the same values as v1 (§5.2, §8.2). Only how a template stores and decodes them changes, so packs and the export side's values are unchanged. Values extracted from a v1 build of a project still apply to its v2 builds with the same secret, tag and epoch; bump `key_epoch` when moving a released game to v2.
- `key_epoch` now changes the code shape as well as the pack key. Bumping it also breaks an extractor tuned to the previous release line.
- `dialect_id` in the manifest covers the generated sources, so `verify` can tell a v1 template from a v2 one.

### 18.7 Acceptance

In addition to §13 and §17:

- **Cross-build test (e2e).** Build templates for two secrets, A and B, and for A at two epochs.
  - A reference extractor in `tests/` locates and decodes A's key, given A's generated sources. It runs for each key the template decodes: the pack key and, since generator v6, the string key (#19).
  - It must fail on B, and on A at the other epoch, for each key.
  - The key-handling functions of A and B must share no machine-code sequence longer than a set threshold, measured after strip.
- **Stock fixtures.** Stock unpacker fixtures still fail on every build.
- **Equivalence.** The interpreter, the compiled routines and FGD-KDF-1 agree for many seeds, on every compiler.
- **Speed.** A warm `templates build` per platform meets goal 2 on a GitHub-hosted runner, and the time is recorded in `docs/ci.md`.

These tests show that builds differ. They cannot show that a static extractor for builds in general is impossible. The README and `THREAT_MODEL.md` must say exactly that much and no more.

**Implementation (step 5).** `tests/cross_build.py`, run by the 4.7.2 dialect job of `.github/workflows/e2e.yml` on Linux templates for A, B and A at epoch 1 (`docs/ci.md`):

- The reference extractor parses A's `fortressgd_gen.cpp`: each key piece's encoded array, its chain arrays and its operations. On A's template it takes as anchor the longest key array that occurs exactly once (usually a 256-byte substitution table) and records where every other array sits relative to it. An array that occurs once near the anchor is placed for certain. A piece can be one or two bytes long, and its short arrays also occur by chance, so they are looked for in the span the certain arrays cover plus 8 KiB, and the placement that decodes to A's key is kept, as the extractor's author would check it. On a target it finds the anchor, reads every array at the recorded offset and runs A's chain. It must return A's key on A, and must fail (anchor not found, or bytes that are not the key) on B and on A at epoch 1. It does this once for `fgd_derive_key` (the pack key) and once for `fgd_string_key` (the string key).
- The machine-code check finds, in each template, the instructions that address that build's certainly placed key arrays (located from the build's own source, both keys' pieces), and takes each run from the first such instruction to the last, merging hits less than 512 bytes apart. It disassembles with GNU `objdump` and normalizes each instruction, replacing RIP-relative displacements and branch and call targets. The threshold is 20 instructions. A compared with itself must exceed it, as a control. With generator v2 every kind of operation compiled to one fixed loop, so two builds with a key piece of the same length and the same leading operations shared that loop's instructions: in e2e run 42951715331 (Linux 4.7.2, full LTO) A's key code was 494 instructions, B shared at most 4 and A at epoch 1 at most 12, and over 1,157 pairs compiled alone the maximum was 26. Generator v3 emits each operation in one of several equal forms (§18.3), chosen from the code seed, so two builds share a run only where their aligned operations also drew the same form. Repeating the compiled-alone measurement with v3 — 479 pairs from 160 random secrets at two epochs, `fortressgd_gen.cpp` compiled alone — the maximum fell to 17 and the 99th percentile to 11 (`docs/ci.md`). Full LTO shares strictly less than compiling alone (the v2 figures above), so the limit comes down from 32 to 20: above the v3 compiled-alone maximum with margin, and far below any build's own key code, which the control checks.
- Stock fixtures: GDRE Tools (latest) runs on both the derived-key and the dialect Linux builds (`.github/actions/gdre-check`), and the pinned KeyDot on the derived-key Windows build.
- Equivalence is step 2's `tests/test_generate_compiled.py` and `tests/test_opchain.py`. Speed: the warm relink times are in `docs/ci.md`.

### 18.8 Order of work

Each step is a separate PR with its own tests:

1. Shared headless editor reading values from the environment (§18.5). Done.
2. Generator v2, its interpreter, and patches switched to the generated header (§18.3), still built from source. Done.
3. Build images with a precompiled tree, plus the relink path and the LTO measurement (§18.4). Done.
4. Release workflow: tag ruleset, image publishing, provenance, and digest pinning in the CLI. Done; the ruleset is applied.
5. Cross-build e2e and docs: README, `THREAT_MODEL.md` (removing "planned"), `docs/ci.md`. Done.

### 18.9 macOS templates (#90)

macOS templates are built and protected like the Linux and Windows ones, with two differences: they are compiled on a Mac, not in a build image, and the game ships as an app bundle.

**Build** (`fortressgd/core/macos.py`). Apple's SDK may not be redistributed, so there is no macOS build image and no published one. `templates build --platform macos` runs on a Mac with Xcode or its command line tools, and the SCons Godot's release uses (`pip install "fortressgd[macos]"` installs 4.10.1). It refuses another host before any Docker build starts. When `platforms.build` lists `macos` and the host is not a Mac, `templates build` without `--platform` skips it with a note. `--image` and `FORTRESSGD_SKIP_SCONS` do not apply.

- It runs the same `entrypoint.sh` natively, once per arch (x86_64, arm64), as Godot's release does. Each tag's `build-deps.sh` installs AccessKit, ANGLE and MoltenVK, the versions that tag's official macOS build links, and the tag supports macOS only if it does (`macos_supported`). Godot's own MoltenVK script installs the newest LunarG SDK, unpinned, so MoltenVK comes from a pinned release checked by sha256; MoltenVK 1.4.2 needs macOS 12.0, which would drop players stock Godot supports. Godot's minimums apply: macOS 10.13 for x86_64 and 11.0 for arm64.
  - **4.7.2**: Godot's `install_accesskit.py` and `install_angle.py`; MoltenVK 1.4.1.
  - **4.6.2** has no install scripts for macOS, so every download is pinned by sha256: AccessKit 0.21.2 (as for its other platforms), ANGLE `chromium/7219` and MoltenVK 1.2.9. The official `Godot_v4.6.2-stable_macos.universal` holds `1.2.9` where MoltenVK keeps its version string (1.4.1 holds `1.4.1` there), and holds 472 of the 908 strings only 7219's ANGLE libraries have, against 50 of the 1,225 only `chromium/6601.2`'s have; 6601.2 is what 4.6.2's Windows CI fetches. MoltenVK 1.2.9 targets macOS 10.15. Its series also carries `0008-macos-sorted-frameworks.patch`, the change Godot 4.7 made upstream: 4.6.2's `platform/macos/detect.py` passes the `-framework` flags in a Python set's order, which changes with each process's hash seed, so the arm64 slice linked Metal, MetalKit and MetalFX in a different order from one relink to the next (e2e run 47485631527: the load commands swapped, the UUID changed), and a relink of the same project did not give the same template.
  - **Relative paths.** A build tree is kept, and may be published and unpacked elsewhere (published build trees, below), so the SCons arguments it was built with name no host path: they are relative to the tree's root, where SCons runs the compiler and linker. 4.6.2's `detect.py` also adds AccessKit's include folder to `CPPPATH`, which SCons reads relative to each SCsub's folder, so `build-deps.sh` passes it again as `ccflags=-I…`. A test runs each tag's script with stubbed downloads and fails on an absolute path. A tree also keeps the dependencies, so 4.6.2's script fetches ANGLE for the tree's arch only (`FGD_ARCH`) and deletes what is not linked: the AccessKit zip, its libraries for other platforms and arches, and MoltenVK's other folders (about 45 MB left, against about 500 MB).
- **Build trees.** Each arch gets a build tree under `<cache_dir>/build-trees/godot<tag>-macos-<arch>-<inputs>`, compiled once against the placeholder (`FGD_MODE=prebuild`, as in a build image, §18.4). A template then recompiles `fortressgd_gen.cpp` and relinks in it (`FGD_MODE=relink`), which takes about 35 s for both arches on a hosted runner (lipo, signing and zip included), against about 19 minutes for compiling both trees (e2e run 47368933465). `<inputs>` is 12 hex digits of SHA-256 over the tag, its pinned commit, the arch, the template patchset, `entrypoint.sh`, the placeholder and the toolchain (SDK version and build, clang version, SCons version), so a new Xcode or patch gets a new tree. A lock file per tree keeps two builds out of one tree, and a tree counts only once `.fortressgd/ready` is written after its prebuild.
- **The tree outlives the build.** A container's copy of the project's generated code goes with the container; a tree's does not. After every relink, whether it succeeded or not, `scrub_tree` puts the placeholder back and deletes, anywhere in the tree outside `.git`, every file named like the generated file's objects (`fortressgd_gen.*`), every core archive that holds them (`libcore.*.a`), the linked binaries and the SCons logs, which can quote the generated source. The next relink rebuilds those. Then `check_scrubbed` scans every file the relink wrote for the first bytes of each encoded array in the project's generated file, which a binary or a non-LTO object holds verbatim; on a hit it deletes the tree and fails the build. LTO bitcode does not hold the arrays verbatim, so for objects the names `scrub_tree` deletes are what counts. `leakscan`, which the `build-templates` Action and e2e also run over the trees, looks for the secret and derived keys, which the generated file never holds in the clear, so it cannot see generated code left behind; it is a second check against other mistakes only.
- **Environment.** A container gets an explicit list of variables; the native build gets only an allowlist from the caller's environment (`ENV_ALLOWED`: `PATH`, `HOME`, `TMPDIR`, locale, `DEVELOPER_DIR`, `SDKROOT`, proxies and CA bundles) plus the `FGD_*` values. `FORTRESSGD_SECRET`, and variables Godot's build reads such as `SCRIPT_AES256_ENCRYPTION_KEY`, never reach the entrypoint, SCons or the dependency scripts.
- **Old trees.** Once a new tree for a tag and arch is ready, the trees for that tag and arch built from other inputs are deleted, unless a build holds their lock.
- **Packaging.** The two arches are merged with `lipo -create`, signed ad hoc (`codesign --sign -`), and written as Godot's `macos.zip`: Godot's `misc/dist/macos_template.app` skeleton plus `Contents/MacOS/godot_macos_release.universal`. Entries are sorted, with fixed times and modes, so two relinks of one project in the same trees give the same bytes (§14; e2e checks it). The manifest records `arch: universal`, `archs`, the toolchain, `build_mode` and the trees' inputs ids. The per-arch binaries, the universal binary and the manifest are scanned for secret material before anything is cached.
- `--from-source`, and `dialect = false`, compile both arches in temporary trees instead.

**Export** (`fortressgd/core/macos_bundle.py`). A macOS preset (`platform="macOS"`) is exported by the same editor as the other platforms, on any host:

- With `--export-release`, also with the dialect (§8.3). The export path must end in `.zip` or `.app`: Godot makes `.dmg` and `.pkg` only in a macOS editor build, and the shared export editor is a Linux one. `fortressgd package` makes them from the checked app (below). `binary_format/architecture` must be `universal`, the only binary the template holds, and the project must import ETC2/ASTC textures (`rendering/textures/vram_compression/import_etc2_astc`), without which Godot refuses a universal export; `export` checks both before Godot runs.
- The checks of §8.3 and §8.4, signing and verify run on the pack in `Contents/Resources/`, taken from the zip into a temporary folder and, once signed, written back with every other entry as it was.
- `sign_packs` changes the pack after Godot's run, which would break the app's code signature. So with `sign_packs`, the export sets `codesign/codesign = 0` for that run and warns that the app must be signed afterwards, which `fortressgd package` does, as notarization needs anyway; a preset that notarizes is refused. The app then carries only the template's own ad-hoc signature, which is enough to run it on Apple silicon (e2e runs such an app). Without `sign_packs`, the preset's own code signing applies.
- The export fails, with Godot's output, when the artifact is not an app bundle holding one pack, and for a Godot tag without macOS templates.
- When the editor plugin aborts an export, it deletes the pack in a `.app` folder, so `fortressgd export` fails on the missing pack.

**CI.** e2e (`.github/workflows/e2e.yml`) builds the 4.6.2 and 4.7.2 macOS templates and their `-sig` variants on a `macos-26` runner, checks that a second relink gives the same zip, relinks a second project, scans the trees, and checks that the first project's relink still gives the same zip. It then packs and locks the trees as a release does, imports them into an empty cache, and checks that a relink there gives the same zip. It exports the macOS preset on Linux with the shared editor, without and with `sign_packs`, verifies both apps, and runs GDRE Tools on the pack; it also exports the second project's app. On a Mac it runs both apps' arm64 slices and, under Rosetta, their x86_64 slices. With the second project's pack in its place (the same Godot tag, its own secret and dialect), the app refuses to start.

The `build-templates` Action caches the trees in the repository's Actions cache, keyed by their inputs. Whoever can write that cache can plant objects every later macOS template links; `cache_build_trees: "false"` compiles them on every run instead (THREAT_MODEL.md). A cache saved on a macOS runner does not restore on Linux, so a workflow that exports on Linux hands the template over as an artifact.

**Published build trees (#93).** A release also compiles both arches' trees on a `macos-26` runner, with no project, and publishes them (`release.yml` job `macos-trees`, `python -m fortressgd.release macos-trees`). Each tree is a gzip tar, `<tree name>.tar.gz` (about 360 MB for 4.7.2, 1.3 GB unpacked), with owners and names zeroed and modes, mtimes and symlinks kept. `trees.lock.json` lists each archive's tag, arch, tree name, inputs, toolchain and SHA-256, and is attested like `images.lock.json` (§18.4). At a release tag, the `build-templates` Action downloads the lock, checks its attestation, and asks `python -m fortressgd.core.macos_trees wanted` which archives this runner can use: those whose tree name equals the name it would compile itself, so the same tag, patchset, placeholder and toolchain, and that it does not have yet. `import` checks an archive's SHA-256 against the lock, refuses absolute paths, `..`, hard links, devices, entries below a symlink, and symlinks that leave the tree or loop when followed through the archive's other symlinks as the file system would (a framework's `Resources -> Versions/Current/Resources` stays inside) (and refuses to import at all on a Python without tarfile extraction filters), unpacks it in a staging directory inside the build-trees directory (an import that was killed leaves it, and the next import of that tree removes it), checks its ready marker records the same inputs and its `fortressgd_gen.cpp` is the placeholder, and renames it into place under the tree's lock. A relink in an imported tree compiles only the generated file: in the 47461521604 experiment, at the same path, another path or with every mtime new, a relink compiled one file per arch in 45–52 s, after 21 s to unpack both trees. e2e checks that it gives the same zip as the trees it was packed from.

Tree names cover the Xcode version, and `macos-26` runners carry several, the default moving with image updates. So releases build with `PINNED_XCODE` (`python -m fortressgd.core.macos xcode-pin`, Xcode 26.6), and the Action selects that Xcode through `DEVELOPER_DIR` when the runner has it (`xcode: "runner"` keeps the runner's choice). On another toolchain no published tree matches and the runner compiles its own, as it does when a download or import fails. `release_build_trees: "false"` turns the fetch off.

**Packaging** (`fortressgd/core/macos_package.py`, #92). `fortressgd package --preset NAME --out X.dmg|X.pkg` runs on a Mac and does what Godot's macOS exporter does after `save_pack`, with Apple's tools, on a copy of the app at the preset's export path:

1. **Verify.** It verifies the app against `.fortressgd.toml` (`verify_with_config`, with the source map export wrote) and refuses one that fails.
2. **Signing.**
   - **Kept or signed again.** An app with a valid non-ad-hoc signature keeps it unless `--identity` is given, with a warning that the preset's entitlements and provisioning profile are not applied. `--entitlements` without `--identity` is refused for such an app, as is `--notarize` when its signature is not a `Developer ID Application` one. Otherwise the copy is signed inside out (frameworks and libraries in `Contents/Frameworks` and `Contents/PlugIns`, then the bundle).
   - **Identity.** `--identity` or the preset's `codesign/identity`; with neither, ad hoc. Ad-hoc signing has no hardened runtime or timestamp, as in Godot.
   - **Entitlements.** `--entitlements`, else the preset's `codesign/entitlements/custom_file`, else the plist Godot 4.7 maps from the preset's entitlement options (`entitlements_for_preset`, including the App Store team entitlements and the ad-hoc library-validation rule). The sandbox file options map to `com.apple.security.files.<kind>.*` keys, as Godot 4.6.2 and 4.7.2 write them, also for pictures, music and movies, for which Apple documents `com.apple.security.assets.*`; set those in `--entitlements` if the sandboxed app needs them.
   - **Preset values.** The preset's `codesign/custom_options` are passed on. An App Store preset's provisioning profile is embedded; a relative path is read from the project root. Sandbox helper executables are refused for now.
   - **Reading the preset.** The preset's options are read by a parser that keeps multi-line strings, as Godot writes `codesign/entitlements/additional`.
3. **The container.**
   - `.dmg`: `hdiutil create -fs HFS+ -volname <app> -srcfolder <folder holding the app>`, as Godot, signed with the app's identity unless ad hoc.
   - `.pkg`: `productbuild --component <app> /Applications`, signed with `--installer-identity` or `codesign/installer_identity`.
4. **Notarization** (`--notarize`): `notarytool submit --wait --output-format json`, then `stapler staple` and `stapler validate`; anything but `Accepted` fails with the `notarytool log` command. Credentials are a keychain profile or an App Store Connect API key file (the preset's `notarization/api_*` or Godot's `GODOT_MACOS_NOTARIZATION_API_*` variables). An Apple ID is refused, because notarytool takes its password only as an argument. An ad-hoc app, or an unsigned `.pkg`, is refused.
5. **The check.** The `.dmg` is mounted read-only (`hdiutil attach -readonly -nobrowse`), or the `.pkg` expanded (`pkgutil --expand-full`). The pack in the one app inside must be byte for byte the verified one, that app must verify again, and `codesign --verify --strict --deep` must pass. The result is built in a temporary folder next to `--out` and moved there only then.

The export is never changed, and Apple's tools get the caller's environment without `FORTRESSGD_SECRET` and the script key variables. A `.zip` is unpacked by FortressGD (keeping modes and framework symlinks, refusing paths or links that leave the app), not by `ditto`. e2e packages the exported apps on `macos-26`: ad hoc, with a throwaway self-signed identity (hardened runtime), and from the `sign_packs` export, and runs the game from each mounted image.
