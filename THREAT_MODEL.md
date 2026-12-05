# FortressGD threat model

See `DESIGN.md` §1.3 for the normative text. This page is the short form for README and agents.

## We try to stop

- One-click key extraction from a stock Godot binary (string + pattern scanners).
- One-click full project recovery (GDRE Tools / gdsdecomp on a stock PCK).
- Shipping the repo by accident (`.gd` text, `.cs` source, DCC files, source maps).
- Anyone recovering the project secret or the pack-signing seed from what ships. Neither is ever in a template or a pack.
- A FortressGD-aware tool that reads one build's values without running it, then works on another build. Since 0.2 the code that stores and decodes the pack key, the pack layout, the opcode map and the public key is generated per project secret, Godot version and `key_epoch` (`DESIGN.md` §18). A tool that reads those values from a fixed location, a fixed array shape or a fixed instruction pattern, or an extractor written for one project or one release line, must fail on a build with another secret or epoch.

## We do not try to stop

- A person with a debugger dumping the derived key or decrypted resources.
- Anything that executes or emulates the build: hooking the AES routine, emulating the key routine, or dumping decrypted resources from memory. A game has to decrypt its own packs, so a runtime tool that works on every FortressGD game can still be written. Per-build code moves the points such a tool must find, but promises nothing against it.
- Analysis of one build, by a person or with AI help. The source is public, so someone who studies one build's generated code can read that build's pack key and dialect parameters. Per-build code means the work has to be redone for each project and each `key_epoch`.
- A person who reverse-engineers this game’s pack dialect and writes a dedicated unpacker.
- Texture/audio ripping from memory or disk after decrypt.
- Gameplay cheats that need a server to prevent.
- Decompiling a .NET game's managed assembly. Excluding `.cs` only keeps the source *text* out of the pack; the compiled C# still ships and tools such as ILSpy or dnSpy turn it back into near-original source in one click. FortressGD does not obfuscate .NET assemblies. It does refuse to ship `.pdb` debug symbols, which would also restore names and line numbers. Use a .NET obfuscator if your C# needs protection. Until .NET support lands ([#44](https://github.com/salaryman-inc/FortressGD/issues/44)), `doctor` and `export` refuse .NET projects outright: the templates cannot run C#, and the assemblies are neither encrypted nor signed, so anyone can replace them even on a `-sig` build.

## What holds after a build's key is extracted

Assume every value in a shipped binary is public. Someone who extracts one build's pack key, by debugger or by a FortressGD-aware tool, can decrypt that build's packs. The key depends only on the project secret, the Godot version and `[production].key_epoch`, so it also opens every other build of the project with the same three, on any platform, until you bump the epoch or rotate the secret. They still cannot:

- get the project secret, so the key stops working for builds made after you rotate it, and does not open builds for another Godot version;
- sign packs, so a `sign_packs` template still refuses a modified pack;
- get back what was never shipped: script source text, comments, `assert`/`print_debug` lines, original identifiers renamed by the mangler, or files the release filters excluded. Mangled names are keyed by the project secret, so they cannot be reversed by hashing guessed names. Only the source map reverses them, and it stays in `.fortressgd/maps/`, out of the build folder and out of git.

Protection that must survive a determined attacker comes from that last list, not from the encryption. The pack dialect, the opcode map and nameless bytecode only defeat tools that don't know FortressGD: nameless bytecode moves identifier names into an `FGDN` block the engine reads, so a FortressGD-aware decompiler gets every name back. Only the mangler removes names. Encrypted string literals (`encrypt_strings`, #19) are the same kind of protection: the string key ships in the template like the pack key, so whoever extracts one build's string key reads that build's literals, and the game holds them decrypted in memory once a script has loaded. They keep literals from stock decompilers and from someone who holds only the pack key.

## Build machines

The machine that builds templates or exports holds the secret and is trusted, as are the tools it runs. Two things are specific to macOS templates, which are built natively on a Mac (`DESIGN.md` §18.9):

- The native build passes only an allowlist of environment variables (`PATH`, `HOME`, `TMPDIR`, locale, Xcode and proxy settings) to the entrypoint, SCons and Godot's dependency scripts. The project secret and any variable Godot's own build reads, such as `SCRIPT_AES256_ENCRYPTION_KEY`, never reach them.
- The build trees are compiled code that every macOS template is linked against, kept in the cache. The `build-templates` Action restores them from the repository's Actions cache; anyone who can write that cache can plant code in every later macOS template. Set the Action's `cache_build_trees: "false"` if that is not acceptable, and the trees are compiled on every run.
- At a release tag, the Action can instead take the trees from the release (#93). That trusts FortressGD's release workflow, as the build images do: `trees.lock.json` must carry an attestation from this repository's `release.yml` at that tag, on a GitHub-hosted runner, and each archive must match the SHA-256 the lock gives. A tree is compiled with no project, so it holds no secret. `release_build_trees: "false"` turns the fetch off. Trees restored from the Actions cache are not checked against the lock, so `cache_build_trees` still decides whether the cache is trusted.

`fortressgd package` (`DESIGN.md` §18.9) signs and notarizes on a Mac with the project's Apple identity. It hands Apple's tools no FortressGD secret, takes notarization credentials as a keychain profile or an API key file rather than a password on a command line, and writes the `.dmg` or `.pkg` only after checking it holds the pack `verify` passed.

## Consequence

FortressGD is a release toolchain. Treat “stock tools fail on this build” as success. Treat “nobody can ever extract assets” as out of scope. Do not add features that only address the second sentence.

## What the tests show about per-build code

The e2e workflow builds the sample project with two secrets, and one of them at two key epochs. A reference extractor written from one build's generated source recovers that build's key, and fails on the other two; it does the same for the `encrypt_strings` key. The key-handling machine code of two builds shares no run of more than 20 instructions once addresses are masked; each operation is emitted in one of several equal forms (DESIGN.md §18.3), so two builds share code only where their aligned operations also drew the same form. Stock GDRE Tools and KeyDot still fail on the protected builds. Details are in `docs/ci.md`.

That shows that builds differ. It does not show that a static extractor for FortressGD builds in general is impossible. The generator uses a fixed, public grammar of operations and forms, so a tool that recognizes that grammar, rather than one build's bytes, is not ruled out, though it must now handle every form of every operation. Treat per-build code as raising the cost of reusing an extractor, not as a guarantee.

Builds made before 0.2 (generator v1) have the same code and layout for every project. Their values can be read by a tool written once, and the values extracted from a v1 build also apply to v2 builds with the same secret, Godot version and `key_epoch`. Bump `key_epoch` when you move a released game to 0.2.
