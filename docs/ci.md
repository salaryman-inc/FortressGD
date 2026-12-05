# CI and template factory

## GitHub Action

Reference the action from this repository at a release tag, and install the CLI wheel from the same release so the patches, the build images and the CLI agree:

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
```

The action builds from its own checkout of FortressGD, so it needs Docker (GitHub's Ubuntu runners have it) and Python 3.9+, but not an installed CLI. `fortressgd export` and `verify` in later steps do need the CLI and `FORTRESSGD_SECRET`.

A checkout of the tag cannot contain the digests of build images that only exist after the tag is built. So at a release tag, or at a commit SHA a release tag points at, the action downloads the release's `images.lock.json` and checks it with `gh attestation verify`: it must come from this repository's `release.yml`, at that tag (and that commit, for a SHA ref), on a GitHub-hosted runner. Then `templates build` pulls the pinned images and relinks. At any other ref the action prints a notice and `templates build` compiles the build image on the runner, which takes 35–45 minutes per platform. It uses `github.token` for the download and the check.

Cache key: `fgd-templates-{godot}-{patchset}-{secret_hash}-g{generator}-{platforms}-e{key_epoch}` (the Action restores `~/.cache/fortressgd/templates` under that key).

Set `key_epoch` to the project's `[production].key_epoch` (default `"0"`). The Action builds templates for that pack key, masks it in logs, and scans outputs for it.

With `platforms: "macos"` the action must run on a macOS runner (`runs-on: macos-26`) and builds natively, without Docker (DESIGN.md §18.9). It installs SCons 4.10.1 in a venv, and restores and saves `~/.cache/fortressgd/build-trees` under `fgd-macos-trees-{godot}-{tree_key}`, where `tree_key` (`python -m fortressgd.core.macos tree-key --godot X`) covers both arches' tree inputs, Xcode's SDK and clang included. A cold run compiles both arches in about 19 minutes; later runs relink in about 35 seconds. The final scan covers the trees too, but it looks for the secret and derived keys, not for generated code; `templates build` itself checks that each relink left none in the trees (DESIGN.md §18.9). Build Linux and Windows templates in another job, on Linux, and hand the macOS template to a Linux export job as an artifact: an Actions cache saved on macOS does not restore on Linux.

The trees are compiled code every later macOS template links against, restored from the repository's Actions cache. Whoever can write that cache can plant objects in them. If that matters for your repository, set `cache_build_trees: "false"` and the action compiles them on every run.

At a release tag (the same refs that fetch `images.lock.json`), the action also downloads the release's `trees.lock.json`, checks it with `gh attestation verify` in the same way, and fetches the tree archives this runner can use: those it would compile itself (the same Godot tag and commit, template patches, placeholder and toolchain) and does not have yet. Each is checked against the SHA-256 in the lock as it is unpacked; one that fails to download or import is compiled on the runner, with a warning. Then even the first run relinks, after about 20 s to download and unpack the trees, instead of compiling Godot. The trees match only on the Xcode the release built them with: with `xcode: "pinned"` (the default) the action selects it (`/Applications/Xcode_26.6.app` on `macos-26`) through `DEVELOPER_DIR` when the runner has it; `xcode: "runner"` keeps the runner's selected Xcode, and the runner compiles its own trees when that is another version. Set `release_build_trees: "false"` to never fetch them.

To ship a `.dmg` or `.pkg`, export the macOS preset in a Linux job, hand the app to a `macos-26` job as an artifact, and run `fortressgd package` there (README, *.dmg and .pkg*). That job needs the project (its `.fortressgd.toml`, `export_presets.cfg` and the secret, which `package` uses to verify the app) with the app at the preset's export path. To sign with a Developer ID, import the certificate into a keychain of the job's own, and give `--identity` its name. To notarize, pass an App Store Connect API key through `GODOT_MACOS_NOTARIZATION_API_UUID`, `_API_KEY` (a file path) and `_API_KEY_ID`, from Actions secrets. `package` never puts a password on a command line.

Set `sign_packs: "true"` when the project has `[production].sign_packs = true`. The Action then builds the `-sig` template variant, which refuses unsigned or tampered packs, and appends `-sig` to the cache key.

The secret is an Actions secret that only the host-side `fortressgd` process reads. It never enters the Docker build container: the container gets `fortressgd_gen.cpp` (the encoded pack key and public values, DESIGN.md §18.3) and the public `secret_hash`.

### Keeping the secret out of logs and caches

On a public repository, Actions logs are world-readable and `actions/cache` entries are readable by any workflow in the repo. One leaked log line gives away the secret, and with it every protected build.

- Pass the secret only from an encrypted **Actions secret** (`${{ secrets.FORTRESSGD_SECRET }}`). Never from a repository or organization variable (`vars.*`), an `env:` value written in the workflow file, or a matrix value: those appear in the run metadata.
- The Action's first step registers `::add-mask::` for the secret, the mangler key, the derived AES key, and the pack-signing seed (hex, both cases), so an accidental print is redacted. Masking is defense in depth, not the control. `secret_hash` is not masked: it is a public identifier that appears in template filenames and in the cache key.
- The build step's output is captured with `tee`. A final `always()` step runs `python3 -m fortressgd.core.leakscan` over the template cache directory, the build log, and any extra `scan_paths` you pass (for example a source-map directory). It looks for the secret, the mangler key, the derived AES key, and the signing seed as raw bytes, hex, and UTF-16 hex. On a hit it deletes the file, prints only the file name, the kind of material, and the offset, and fails the job. A failed job does not save the `actions/cache` entry.
- `fortressgd templates build` runs the same scan on each template and manifest before it writes them to the cache, so a local Docker build has the same guard. It also redacts secret material from a failed container's output before printing it.

You can run the scan on anything yourself:

```bash
FORTRESSGD_SECRET="$SECRET" python3 -m fortressgd.core.leakscan --godot 4.6.2 build/ ~/.cache/fortressgd/templates
```

## Docker templates

Three images, all from `fortressgd/docker/`:

- **The toolchain image**, `fortressgd-templates:<hash>`, from `Dockerfile.templates` (digest-pinned Ubuntu, SCons, GCC, MinGW). `<hash>` covers the Dockerfile and `entrypoint.sh`.
- **A build image** per Godot tag and platform, from `Dockerfile.build` on top of the toolchain image. Its entrypoint run (`FGD_MODE=prebuild`) clones the Godot tag, applies `fortressgd/patches/<tag>/series` and compiles the whole tree against `patches/common/fortressgd_gen_placeholder.cpp`, whose functions trap. It keeps the object files and SCons state and records what a relink must match (patchset, tag, platform, arch, defines, LTO mode). It holds no secret. Releases publish these images as `ghcr.io/salaryman-inc/fortressgd-build:<version>-godot<tag>-<platform>`, for example `0.3.0-godot4.7.2-linux`, and the wheel pins their digests (`docs/releasing.md`). A build image made on your machine is named `fortressgd-build:godot<tag>-<platform>-<inputs>`, where `<inputs>` is 12 hex digits hashing everything it is built from, so a changed install never reuses a stale one.
- **A template** is built in the build image with `FGD_MODE=relink`. The host mounts the project's generated `fortressgd_gen.cpp` read-only. The entrypoint refuses the placeholder and any file the generator did not write, replays the prebuild's SCons arguments with no network, and fails unless SCons recompiled `core/fortressgd_gen.cpp`. Then it strips the binary and writes the §7 filename plus `manifest.json`.

The SCons build is `target=template_release production=yes debug_symbols=no` with full LTO (DESIGN.md §18.4). The FortressGD defines go through Godot's lowercase `cppdefines` option: `FORTRESSGD_OPCODE_MAP`, `FORTRESSGD_NAMELESS`, `FORTRESSGD_STRINGS`, `FORTRESSGD_SIGN_PACKS` and `FORTRESSGD_DIALECT`. Godot 4 drops an uppercase `CCFLAGS=` without a warning, so after the build the entrypoint checks that the binary contains the pack-signature error message and fails if it does not. `sign_packs` reaches only `core/io/file_access_pack.cpp`, through a header the build writes per template, so the `-sig` variant also relinks.

`SCRIPT_AES256_ENCRYPTION_KEY` is **not** set. The template derives the AES key at runtime from its generated code.

Build images are built with the dialect on, because the dialect changes a header included across the engine. A template with `dialect = false` is therefore compiled from source in a fresh toolchain container (`FGD_MODE=source`), and so is any template built with `--from-source`. Set `FORTRESSGD_SKIP_SCONS=1` only when a full scons cannot finish (local smoke); it applies to source builds only.

`fortressgd templates build --editor` runs the entrypoint from source with `FGD_TARGET=editor`. It mounts the fixed `fortressgd/patches/common/fortressgd_editor_dialect.h` as `dialect.gen.h` instead of generated code and passes no secret hash, so the editor holds nothing project-specific. It builds `scons platform=linuxbsd target=editor debug_symbols=no` with only `FORTRESSGD_DIALECT`, without LTO, since the editor is never shipped. The entrypoint refuses generated code for the editor and the editor header for a template, and checks that the editor binary reads `FORTRESSGD_PACK_PARAMS`. `fortressgd export` sets that variable to `1:<magic hex>:<field order>` for the one export it runs.

## Template build times

Measured on GitHub-hosted `ubuntu-latest` runners by the e2e workflow (Godot 4.6.2 and 4.7.2), and locally where noted:

| Build | Time |
|---|---|
| Warm Linux template: relink in a pulled build image (DESIGN.md §18.2 goal: under 600 s) | 358–562 s |
| Warm Windows template (MinGW relinks without the LTO plugin; local) | 8–10 s |
| Build image compiled on the runner, including the first relink (no pinned image) | about 21–34 min (1248–2040 s) |
| Linux template from source (`dialect = false` or `--from-source`) | about 18–25 min |
| Windows template from source | about 30–40 min |
| Shared export editor (`--editor`), from source, once per Godot tag | about 35 min |
| macOS template, cold: both build trees compiled, then the relink, on a `macos-26` runner (e2e run 47368933465) | 1115 s (about 9 min per arch) |
| Warm macOS template: both arches relinked in their trees, lipo, sign, zip (e2e run 47368933465) | 33–34 s |

A full-LTO relink reoptimizes the whole program, so it gains little from more cores (252 s on 4 local cores, about 165 s on 16). If hosted-runner times go over 600 s, DESIGN.md §18.4 switches templates to ThinLTO with a link cache.

## Windows-x86_64

The image installs MinGW and runs `scons platform=windows use_mingw=yes` when `--platform windows` is requested.

If that cross-compile fails in your environment, build on a Windows runner with the same patches and the project's generated `fortressgd_gen.cpp`, then copy the binary to the §7 name. Do not claim a Windows artifact unless that job produced one.

## Unpacker fixtures (optional)

`testdata/fixtures/unpackers.lock.json` pins the four stock tools DESIGN.md §1 names. Each entry records the repository, tag, release asset, download URL, SHA-256, the binary inside the asset, the environment variable that points at the downloaded asset, the platform it runs on, the Godot versions it supports, and the test class that runs it.

| Tool | Pin | Platform | Test | Asset digest |
| --- | --- | --- | --- | --- |
| KeyDot | [`v1.0.3`](https://github.com/Titoot/KeyDot) `keydot.exe` | `windows`, native on a Windows runner | `KeyDotTests` | `sha256:048cd2db98af3d09612284bdebd7b4f899dfef085edce9f24d3d2b921248f326` |
| GDRE Tools | [`v2.7.4`](https://github.com/GDRETools/gdsdecomp) `GDRE_tools-v2.7.4-linux.zip` | `linux`, native | `GdreTests` | `sha256:3dc4f1244dda62e41e0c952ac00a69e60e07f3b0d5a211164806bf9d41a54758` |
| GodotPCKExplorer | [`1.6.0`](https://github.com/DmitriySalnikov/GodotPCKExplorer) `GodotPCKExplorer_1.6.0_native-console-linux-64.zip` | `linux`, native console build | `PckExplorerTests` | `sha256:2037eeba560f5ee6a8f811b5b436db2e58025e862d3c55bf849a53fc7a047b6d` |
| gdke | [`0.2.3`](https://github.com/char-ptr/gdke) `gdke-gui.exe` | `windows`, not run | none | `sha256:d51c5d35e3b497a028b6f210936c68cf413d2626998169dbb31fb28ecd7cadc0` |

Repositories: https://github.com/Titoot/KeyDot, https://github.com/GDRETools/gdsdecomp, https://github.com/DmitriySalnikov/GodotPCKExplorer, https://github.com/char-ptr/gdke (formerly `pozm/gdke`). The environment variables that point at the downloaded assets are `FORTRESSGD_KEYDOT`, `FORTRESSGD_GDRE`, `FORTRESSGD_PCKEXPLORER` and `FORTRESSGD_GDKE` (reserved; no test reads it).

Every tool except KeyDot has a Linux build, so only KeyDot needs Windows; nothing runs under Wine. The SHA-256s are GitHub's published asset digests, checked against a download, except gdke's: its release has no published digest, so the pin is the hash of a download.

**gdke is pinned but not tested.** It is not a static extractor. It starts the game, injects a DLL and hooks `FileAccessEncrypted::open_and_parse`, which receives the pack key when the game opens its pack. FortressGD templates pass their derived key through that call too, so given a working byte signature gdke prints that build's pack key. DESIGN.md §1.3 puts anything that executes the build out of scope. The pinned release is also a GUI that asks for the signature by hand and ships none for Godot 4.6 or 4.7, so there is no one-click run to test. A test asserting "gdke prints no key" would only show that it was given no working signature.

Binaries are never vendored. CI downloads each asset from the lock's URL, and each test checks the asset against the pinned sha256 before it unpacks or runs anything. Without `FORTRESSGD_UNPACKER_TESTS=1`, or without a binary or an input, the tests skip; the default `python3 tests/run.py` needs none of them. The e2e jobs fail if any of these tests skip.

```bash
export FORTRESSGD_UNPACKER_TESTS=1
export FORTRESSGD_GDRE=/path/to/GDRE_tools-v2.7.4-linux.zip
export FORTRESSGD_PCKEXPLORER=/path/to/GodotPCKExplorer_1.6.0_native-console-linux-64.zip
export FORTRESSGD_VANILLA_PCK=/path/to/vanilla.pck      # the official editor's export, no FortressGD
export FORTRESSGD_PROTECTED_PCK=/path/to/game.pck        # the derived-key build (dialect = false)
export FORTRESSGD_DIALECT_PCK=/path/to/dialect/game.pck  # the dialect build
export FORTRESSGD_NAMELESS_PCK=/path/to/nameless/game.pck  # the dialect build, nameless_bytecode = true
export FORTRESSGD_STRINGS_PCK=/path/to/strings/game.pck    # the derived-key build, encrypt_strings = true
export FORTRESSGD_UNPACKER_PROJECT=/path/to/project      # .fortressgd.toml and the secret both came from
python3 -m unittest -v tests.test_unpackers.GdreTests tests.test_unpackers.PckExplorerTests
```

What each test asserts. Every failure check has a positive control on the vanilla pack, so a tool that cannot run on the machine fails the suite instead of passing it:

- **GDRE Tools.** Control: `--list-files` lists every path of the vanilla pack, and `--recover` writes `.gd` text containing the sample script's string literal. Then:
  - On the dialect pack, `--list-files` prints none of its paths. GDRE prints its help text after an error, and the help's examples name `res://main.gdc`, so lines that also appear in `--help` are ignored.
  - On the derived-key pack, `--list-files` prints none of its paths, and `--recover` writes no `.gd` file for a packed script and no file containing the literal.
  - On the nameless pack ([#73](https://github.com/salaryman-inc/FortressGD/issues/73)), `restock()` in `tests/test_unpackers.py` first removes the pack layer with the build's key and writes a plain GDPC pack of the same files, so the test checks the bytecode on its own. `--recover` on it must write no `.gd` file for a packed script and no file containing the literal. Its control restocks the vanilla pack the same way, and `--recover` must decompile every script. The test also fails unless every packed `.gdc` really is nameless (`tests/nameless_check.py`), so it cannot pass on a stock export.
  - On the `encrypt_strings` pack ([#19](https://github.com/salaryman-inc/FortressGD/issues/19)), exported with `nameless_bytecode = false`, the pack layer is removed the same way. `--recover` must decompile every script, since the names are still there, and the result must hold `PackedByteArray(...)` where the literals were and no file containing the literal. The test fails unless every string constant really is encrypted and the literal is one of them (`tests/strings_check.py`).
- **GodotPCKExplorer.** Control: `-l` lists every path of the vanilla pack. Its console build writes UTF-16, which the test decodes; without the control, a decoding mistake would make the failure checks pass on nothing. On the dialect pack and on the derived-key pack (no key given), it prints none of their paths.
- **KeyDot.** Set `FORTRESSGD_KEYDOT` to `keydot.exe`, `FORTRESSGD_PROTECTED_EXE` to the protected `game.exe`, and `FORTRESSGD_PROTECTED_PCK` to its `game.pck` (by default, `game.pck` next to the exe). KeyDot prints a 32-byte "key" whenever its pattern scan lands somewhere, even on unrelated bytes, so the test does not count output as a recovery. It tries every 64-hex value KeyDot prints against the pack's encrypted directory, whose plaintext MD5 shows whether a key is right. The test fails only if one of them decrypts it. It also fails if KeyDot printed nothing or the pack directory is not encrypted, because then the check proves nothing.

To check the pins against GitHub, or to list a release's assets when re-pinning, run the **Unpacker pins** job of `ci.yml` by hand (Actions, CI, Run workflow), or locally with a token:

```bash
GH_TOKEN=... python3 -m tests.unpacker_pins --list
```

It fails if an asset is missing, or if a download does not match the lock or GitHub's published digest. When you bump a pinned Godot tag, check each entry's `godot` range and re-pin any tool that does not cover the new tag.

## Unpacker canary

The pinned tests prove that known versions fail. They say nothing about a release from last week. `.github/workflows/canary.yml` ([#37](https://github.com/salaryman-inc/FortressGD/issues/37)) runs the **latest** release of every tested tool in the lock against the sample export, every Monday at 09:41 UTC (a few hours after the weekly e2e run) and on demand (Actions, Unpacker canary, Run workflow). The [badge](https://github.com/salaryman-inc/FortressGD/actions/workflows/canary.yml) in the README shows its last run on `main`: green only while every tool failed on every protected pack.

**Packs.** The canary builds nothing. The e2e workflow's `canary-inputs` job bundles, per Godot version, the derived-key, dialect, nameless and `encrypt_strings` packs, the protected Windows build, and the sample project with the throwaway secret that run generated, into one `canary-inputs-<godot>` artifact kept for 8 days. The canary uses the newest e2e run on `main` whose two artifacts have not expired, or the run given in the `e2e_run_id` input. If there is none it fails and says to run End-to-end first. The secret is generated per e2e run and protects nothing else; like the packs, it is in a public artifact. No repository secret is used.

**Latest releases.** The `prepare` job asks the Releases API for each tool's latest release (`/releases/latest`, so drafts and pre-releases are skipped), picks the asset named like the pinned one with the new tag in place of the pinned tag (`GDRE_tools-<tag>-linux.zip`, `GodotPCKExplorer_<tag>_native-console-linux-64.zip`, `keydot.exe`), downloads it, and checks its sha256 against GitHub's published digest when there is one. It writes `unpackers.latest.json`: a copy of the pinned entries with the new tag, URL and the sha256 of the download, and `"mode": "latest"`. It fails, naming the release's assets, if the asset is missing; update `asset_name_for` in `tests/canary.py` then. gdke is not run, as in e2e. `prepare` also exports the vanilla packs (the positive controls) with the official editor; it runs no unpacker.

**Latest mode.** `tests/test_unpackers.py` reads `FORTRESSGD_UNPACKER_LOCK`. When it names a file with `"mode": "latest"` whose entries are tools the pinned lock names, with the same environment variable, binary and test, each test checks its asset against that file's sha256 instead of the pin. Without the variable nothing changes, and the e2e jobs do not set it. To run it locally:

```bash
GH_TOKEN=... python3 -m tests.canary latest-lock --out /tmp/latest
# then the variables of the pinned run above, without FORTRESSGD_GDRE / FORTRESSGD_PCKEXPLORER, and:
python3 -m tests.canary run --lock /tmp/latest/unpackers.latest.json --assets /tmp/latest \
  --tools "GDRE Tools,GodotPCKExplorer" --godot 4.7.2 --project "$FORTRESSGD_UNPACKER_PROJECT" --out results.json
```

`run` sets `FORTRESSGD_UNPACKER_TESTS`, the lock and the tools' variables, runs each tool's test class, and writes one record per test: `passed`; `fell`, when the test raised `ProtectionFell` (the tool listed a protected pack's files, recovered script text or a string literal, decompiled nameless bytecode, or printed a key that opens the pack); `failed` or `error`, for anything else (a pack that is not what it should be, a timeout, a bad digest); or `skipped`. Before writing, it replaces the project's secret and every key derived from it (as `leakscan` lists them), any run of 32 or more hex digits and any 32-byte base64 value, and keeps the last 40 lines (3000 characters) of each test's output. The jobs that run the tools first register those values with `::add-mask::`, as `actions/build-templates` does.

**Issues.** The `report` job is the only job with `issues: write`; it runs no tool, and reads the result files as untrusted data (tool names, versions and test names come from the lock and the checkout; output text is redacted again). It only edits open issues the workflow's bot opened. Per tool:

| Result on both Godot versions | Issue |
| --- | --- |
| A protection test `fell`, and that version's controls passed | Opens `Canary: <tool> <version> recovers the sample export`, or updates the open one (retitled if the version changed). The body names the version, the pinned version, which protection fell (derived key, dialect, nameless, strings) on which Godot version, the asset's sha256, the run, and the trimmed output. |
| Every control passed and every protection test passed | Closes that issue with a comment naming the run. |
| A positive control failed: the tool cannot read the vanilla export | Never a recovery. Opens or updates `Canary: <tool> <version> cannot read the vanilla export` instead; closed once every control passes again. |
| Any `failed`, `error` or `skipped` protection test, or no results (a job crashed) | No issue changes. |

The run fails unless every tool held everywhere, so a recovery, a control failure, or a run that could not judge a tool is a red badge.

**Forcing a positive.** Run the workflow with `force_positive` checked. The Linux jobs then point `FORTRESSGD_PROTECTED_PCK`, `FORTRESSGD_DIALECT_PCK`, `FORTRESSGD_NAMELESS_PCK` and `FORTRESSGD_STRINGS_PCK` at the vanilla export and set `FORTRESSGD_UNPACKER_FORCE_POSITIVE=1`, which skips the checks that an input really is protected (the harness refuses it outside latest mode). GDRE Tools and GodotPCKExplorer then read every "protected" pack, and the run opens their `recovers` issues, marked as a forced positive. KeyDot runs as usual: there is no vanilla Windows build. The next run without the input closes them. `tests/test_canary.py` checks the same open, update and close rules against a fake GitHub API.

## Mangler and shader minifier parity (optional, needs Godot)

`tests/mangle_corpus/` holds golden cases for the GDScript mangler, which exists in Python (`fortressgd/core/mangle.py`, CLI exports) and GDScript (`fortressgd/plugin/addons/fortressgd/mangle.gd`, editor exports). `python3 tests/run.py` always checks the Python side. To check the GDScript side on the same cases, run with a Godot 4.6.2 / 4.7.2 binary:

```bash
export FORTRESSGD_GODOT_TESTS=1
export GODOT=/path/to/Godot_v4.6.2-stable_linux.x86_64
python3 tests/run.py
```

See [`tests/mangle_corpus/README.md`](../tests/mangle_corpus/README.md) for adding cases.

The shader minifier exists twice the same way (`fortressgd/core/shader_minify.py` and `shader_minify.gd`); `tests/shader_corpus/` holds both to the same output. With `FORTRESSGD_GODOT_TESTS=1`, `tests/test_shader_minify.py` also compiles the corpus shaders before and after minifying (headless Godot's dummy renderer runs the real shader compiler) and requires the same uniforms, and runs an editor export to check the plugin packs minified shaders. To add a case, put a `.gdshader` or `.gdshaderinc` in `tests/shader_corpus/`, run `python3 tests/shader_corpus/regen.py` and read the generated `.expected` file.

## CI for this repository

`.github/workflows/ci.yml` runs on every push and pull request:

- `python3 tests/run.py` on Python 3.9 (in the official `python:3.9` image, since `setup-python` no longer ships it for current runners), 3.11, 3.13 and 3.14, plus once with `cryptography` installed. This includes `git apply --check` of every patch series against the upstream Godot tag.
- A wheel and sdist build, installed outside the checkout, that must run `init`, `secret generate` and `doctor` and ship the plugin, patches and Docker files.
- The GDScript mangler under the official Godot 4.6.2 and 4.7.2 editors against `tests/mangle_corpus/`, and the GDScript shader minifier against `tests/shader_corpus/`, with a compile check of the minified shaders. Editor exports run too: they must pack minified shaders and put back every script they mangled byte for byte, also after an abort (`tests/test_editor_export.py`).
- The shard reassembly from the engine patch compiled with g++, clang++ and MinGW at `-O2` and `-O3`; the job fails if any bytes of the pack key or the secret reach an object file (DESIGN.md §5.2). The same job compiles the engine's Ed25519 verifier and the shared export editor's `FORTRESSGD_PACK_PARAMS` reader and checks them against the Python side.

`.github/workflows/e2e.yml` compiles Godot, so it runs weekly, on demand, and on pushes to `main` that touch the patches, the Docker build, the generator or the export code. Every build is its own job, so a run takes about as long as its slowest build (about 45–55 minutes). The toolchain image comes from an `actions/cache` entry keyed by its hash, so it is built once per `Dockerfile.templates` change rather than in every job. For each supported tag it:

1. builds Linux and Windows templates in Docker with a throwaway secret, and checks that the Windows template's PE header carries no link time (`tests/pe_timestamp.py`, [#25](https://github.com/salaryman-inc/FortressGD/issues/25)),
2. exports `testdata/sample_project` with the official editor (derived key and mangling, `dialect = false`) and runs `verify`,
3. checks `export_presets.cfg` is restored, and runs the exported Linux game headless,
4. runs the **latest** GDRE Tools release (gdsdecomp) with `--recover` on the protected Linux pack and fails if any script contents come back (`.github/actions/gdre-check`). A control run first lists a plain pack, so a GDRE that cannot run on the runner fails the job instead of passing it. The version tested is in the job summary. The pinned version runs in step 9.
5. turns on `sign_packs`, builds the `-sig` Linux template, exports a signed pack and runs it, then checks the same template refuses the earlier unsigned pack and a copy with a corrupted signature,
6. runs the pinned KeyDot against the protected Windows build on a Windows runner,
7. in a separate job with `dialect = true` (and mangling), builds the shared export editor, and builds a dialect Linux template the 0.2 way: it compiles the build image, then relinks the template in it. It exports with the official editor also on `FORTRESSGD_GODOT`, checks the pack is not stock GDPC and its `.gdc` keep the stock name tables, runs GDRE Tools against it as in step 4, and runs it with the template. Then it turns on `nameless_bytecode`, exports and verifies again, checks with `tests/nameless_check.py` that every `.gdc` is nameless, and runs that pack. It also checks the editor exits on a malformed `FORTRESSGD_PACK_PARAMS`, `FORTRESSGD_NAMELESS` or `FORTRESSGD_STRINGS` without writing a pack. It checks with `tests/strings_check.py` that the first export's string constants are text, and at the end turns on `encrypt_strings` too, exports, checks that every string constant is encrypted and the bytecode still nameless, and runs that pack.
   The step-5 job also exports with `nameless_bytecode` and `dialect = false`. That export runs the shared editor, which writes a stock-format pack. The job checks, verifies and runs it the same way. Then it turns `nameless_bytecode` off and `encrypt_strings` on ([#19](https://github.com/salaryman-inc/FortressGD/issues/19)), exports, verifies, checks with `tests/strings_check.py` that every string constant is encrypted with the build's string key and the literal is in no decrypted `.gdc`, runs the game (which prints the literal, so the template decrypted it), and keeps the pack for step 9.
8. on Godot 4.7.2, measures two warm relinks in that build image: a second project's template (another secret), and the first project's at `key_epoch = 1`. Then it runs the cross-build check below on the three templates.
   On Godot 4.6.2 it relinks the first project's template again in that image and fails unless `cmp` finds it identical to the first (#25, DESIGN.md §14).
9. runs the pinned GDRE Tools and GodotPCKExplorer (above) against the derived-key, dialect, nameless and `encrypt_strings` packs, with a vanilla export by the official editor (`--export-pack`) as the positive control.
10. bundles those packs, the protected Windows build and the sample project into `canary-inputs-<godot>` for the [unpacker canary](#unpacker-canary).
11. on Godot 4.6.2 and 4.7.2, builds the macOS template on a `macos-26` runner (DESIGN.md §18.9): it compiles the x86_64 and arm64 build trees, relinks, checks the universal binary's slices, relinks the same project again and fails unless `cmp` finds the zip identical, relinks a second project, scans the trees with `leakscan` for both secrets, and relinks the first project again, failing unless its zip is still identical. It then packs and locks the trees as a release does, imports them into an empty cache with `python -m fortressgd.core.macos_trees`, relinks there, and fails unless the zip is identical again. A Linux job exports the `macOS` preset with the shared editor (dialect on), verifies the app, checks its pack is not stock GDPC, and runs GDRE Tools against it. A macOS job then runs the app's arm64 slice and, under Rosetta, its x86_64 slice, and checks that the app refuses a second project's pack of the same tag (exported by the Linux job with the second secret) put in place of its own. Another macOS job runs `fortressgd package` on the exported apps (#92): an ad-hoc `.dmg` and an unsigned `.pkg`, a `.dmg` signed with a throwaway self-signed identity (hardened runtime) from a keychain of its own, and one from the `sign_packs` export. It runs the game, both slices, from each mounted image. Notarization needs an Apple account, so only the unit tests cover it, with fake tools.

`.github/workflows/canary.yml` runs weekly and on demand: the latest release of each unpacker against the newest e2e run's packs, with the issue rules above.

### Cross-build check

DESIGN.md §18.7 requires that builds of different projects, and of one project at different key epochs, differ in what a static tool could rely on. `tests/cross_build.py` checks two things on the three Linux templates, A (the project), B (another secret) and A at epoch 1:

- **A reference extractor.** It is written from A's generated `fortressgd_gen.cpp` only, as a FortressGD-aware tool for one build would be. It finds A's key pieces and their decode constants in A's template, records where they sit relative to A's one unique long array, and decodes them with A's chain of operations. Pieces of one or two bytes have arrays that also occur by chance; for those it keeps the placement that decodes to A's key, which the author of such a tool would check against A. It must recover A's key from A, and it must fail on B and on A at epoch 1. It runs twice: for the pack key (`fgd_derive_key`) and for the string key of `encrypt_strings` (`fgd_string_key`, generator v6).
- **Shared machine code.** In each template it finds the instructions that address that build's key arrays (both keys), using the build's own source, and takes the code from the first such instruction to the last. Two builds' key code must not share a run of more than 20 instructions once addresses and branch targets are masked out. A against itself is the control: it must share more than 20, or the comparison found nothing to compare.

Results go to the job summary, and the longest shared run of each pair goes to the log.

| Where | Key code per build | Longest run shared with A |
|---|---|---|
| generator v2, e2e run 42951715331, Linux 4.7.2 (full LTO) | 494 instructions | B: 4 instructions (29 bytes); A at epoch 1: 12 (54 bytes) |
| generator v2, 580 random secrets at two epochs each, compiled alone (MinGW `-O2`), 1,157 pairs | 82–424 instructions | median 4, 99th percentile 10–17, maximum 26 |
| **generator v3**, 160 random secrets at two epochs each, `fortressgd_gen.cpp` compiled alone (`g++ -O2`), 479 pairs | 60–411 instructions | median 3, 99th percentile 11, **maximum 17** |
| generator v3, e2e run 47036105458, Linux 4.7.2 (full LTO) | 299 instructions | B: 3 instructions; A at epoch 1: **38** (the load copy of a 19-byte piece), so the run failed |
| generator v3, the load copy alone, from the generator's own draws for 4,000 secrets at two epochs | — | 3.7% of pairs over 20, maximum 44 |
| **generator v4**, the load copy alone, 4,000 secrets at two epochs | — | none over 20, maximum 12 |
| **generator v4**, 100 random secrets, A at epoch 1 and B each, key routine called out of line (`g++ -O2 -flto`), 200 pairs | — | median 3, 95th percentile 6, **maximum 17** |

Generator v2 emitted one fixed loop for each kind of operation, so when two builds each had a key piece of the same length whose chain started with the same operations, those loops compiled to the same instructions — the whole of what two builds shared. Generator v3 (DESIGN.md §18.3) emits each operation in one of several equal C++ forms, chosen from the code seed: the loop runs forwards, backwards or two at a time, an XOR or add uses an equal expression, a rotate its two operand orders. Two builds now share a run only where their aligned operations also drew the same form, so the compiled-alone maximum fell from 26 (v2) to 17 (v3), with the same behaviour across different secrets and epochs. The limit came down from 32 to 20 on the assumption that full LTO shares less than compiling alone, as the v2 rows show.

e2e run 47036105458 broke that assumption. In a template the key routine is called out of line, so each piece's decode function keeps its working buffer at the bottom of its own stack frame. The copy that loads the piece's stored bytes is then one volatile load and one store per byte at the same stack offsets in every build, and fully unrolled, the forward and two-at-a-time loop shapes compile to the same instructions. So two builds that drew a forward-like copy for key pieces of the same length shared two instructions per byte. A at epoch 1 had a 19-byte piece like A's and shared 38. Counting from the generator's own draws, 3.7% of build pairs had such a match over 20 instructions, so about one e2e run in seven failed. Generator v4 writes the load copy out one statement per byte in an order drawn from the code seed. The loads are volatile, so the compiler keeps that order, and the copy no longer lines up between builds: none of 4,000 pairs goes over 20. The longest shared run over 200 compiled pairs is 17, inside an operation's body, the same as v3 measured; the limit stays 20.

These checks show that builds differ. They do not show that no static extractor for FortressGD builds in general can be written: a tool that recognizes the generator's grammar of operations and forms, rather than one build's bytes, is not ruled out, though it must now handle every form of every operation. The unit tests in `tests/test_cross_build.py` cover the extractor and the comparison without a Godot build.

Step 4 runs the latest GDRE release on purpose: the point is to notice when a new release learns to read FortressGD builds. Step 9 and the KeyDot job run the versions pinned by sha256 in `unpackers.lock.json`, so a failure there is a regression in FortressGD, not a new tool.

Not covered yet: exporting and running a build at a key epoch above 0, signed packs with the dialect, Windows dialect templates. gdke is pinned but not run (see Unpacker fixtures).
