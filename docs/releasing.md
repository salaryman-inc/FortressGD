# Releasing and verifying a release

A FortressGD release publishes four things, all from `.github/workflows/release.yml` on a `v*` tag (DESIGN.md §18.4):

- **Build images** on GHCR: `ghcr.io/salaryman-inc/fortressgd-build`, one per supported Godot tag and platform, tagged `<version>-godot<tag>-<platform>` (for example `0.3.0-godot4.7.2-linux`). Each holds a Godot tree compiled against a placeholder, so `templates build` only recompiles the project's generated file and relinks. An image holds no secret and no key.
- **The CLI's wheel and sdist.** Both carry `fortressgd/images.lock.json`, which pins each build image by `@sha256:` digest. `templates build` pulls the pinned digest and nothing else, unless you pass `--image` yourself.
- **`images.lock.json`**, also as a release asset. The `build-templates` GitHub Action fetches it when it runs at a release tag, because a git checkout of the tag cannot contain digests that only exist after the tag is built.
- **macOS build trees**, as release assets: `godot<tag>-macos-<arch>-<inputs>.tar.gz` per supported tag and arch, and `trees.lock.json`, which lists their SHA-256s.

The workflow attests provenance for every image, the wheel, the sdist, both locks and the tree archives with `actions/attest-build-provenance`.

There are no macOS build images: Apple's SDK may not be redistributed, so macOS templates are built on a Mac. The release compiles Godot's build trees on a `macos-26` runner, with the Xcode that `python -m fortressgd.core.macos xcode-pin` names, and publishes them: they hold Godot's sources and the objects compiled from them, not the SDK. A Mac with the same Xcode and FortressGD version can import them instead of compiling for about 19 minutes; any other Mac compiles its own (DESIGN.md §18.9).

## Installing a release

Install the wheel from the release, not from a git tag. A git install has no lock, so it compiles each build image on your machine the first time (35 to 45 minutes per platform on a GitHub-hosted runner):

```bash
pip install "fortressgd[fast] @ https://github.com/salaryman-inc/FortressGD/releases/download/v0.3.0/fortressgd-0.3.0-py3-none-any.whl"
```

`fortressgd doctor` reports, for each platform the project builds, whether the pinned image is pulled.

## Verifying what you downloaded

[`gh attestation verify`](https://cli.github.com/manual/gh_attestation_verify) checks that a file or image was built by this repository's release workflow from a release tag. It fails on a tampered or foreign file.

The wheel:

```bash
gh attestation verify fortressgd-0.3.0-py3-none-any.whl --repo salaryman-inc/FortressGD \
  --signer-workflow salaryman-inc/FortressGD/.github/workflows/release.yml --source-ref refs/tags/v0.3.0
```

A build image, by the digest in `images.lock.json`:

```bash
gh attestation verify oci://ghcr.io/salaryman-inc/fortressgd-build@sha256:<digest> --repo salaryman-inc/FortressGD \
  --signer-workflow salaryman-inc/FortressGD/.github/workflows/release.yml --source-ref refs/tags/v0.3.0
```

The macOS build tree lock, then each archive against the SHA-256 it lists (the Action does both):

```bash
gh attestation verify trees.lock.json --repo salaryman-inc/FortressGD \
  --signer-workflow salaryman-inc/FortressGD/.github/workflows/release.yml --source-ref refs/tags/v0.3.0
python -m fortressgd.core.macos_trees import godot4.7.2-macos-arm64-<inputs>.tar.gz --sha256 <sha256 from the lock>
```

To use no prebuilt toolchain at all, build with `fortressgd templates build --from-source`. It compiles all of Godot in a fresh container from the patches in the package.

## Verifying a template

A relink is reproducible. The same project (secret, `key_epoch` and `sign_packs`) relinked in the same build image gives a byte-identical template. The e2e workflow checks this for Linux by relinking one project twice. For Windows, a CI test links a small program twice with the template build's `--no-insert-timestamp` flag and compares, and e2e checks that the Windows template carries no link time. So anyone who holds the project's secret can rebuild a template in the image that built it and compare the two.

Each cached template has a manifest next to it, `<template>.manifest.json`, which records what it was built from:

- `godot_commit`: the upstream Godot commit. `patches/<tag>/godot-commit` pins it, a build refuses a clone of the tag at any other commit, and CI checks that the tag still points there. The pin is part of the patchset id, so a new pin also renames templates.
- `patchset_id`: the patches, the pin and the fixed files compiled in.
- `fortressgd_version`: the CLI that generated the project's code. Rebuild with the same version.
- `build_mode`: `relink` (in a build image) or `source` (a full compile, with `--from-source` or `dialect = false`).
- `build_image` (relinks only): the image the relink ran in. With a release install it is `ghcr.io/salaryman-inc/fortressgd-build@sha256:<digest>` from `images.lock.json`, which you can check with `gh attestation verify` (above). `build_image_id` is Docker's content id for it.
- `toolchain_image` (source builds only): the local toolchain image the compile ran in.

To check a relinked template, run these in the project that built it, so that its `.fortressgd.toml` and secret are the ones used. The template is in `<cache_dir>/templates/`, where `cache_dir` is `[templates].cache_dir` in `.fortressgd.toml` (default `~/.cache/fortressgd`). `fortressgd templates list` prints the cached names.

```bash
t=~/.cache/fortressgd/templates/godot-4.7.2-template_release-linux-x86_64-fgd<patchset>-<secret_hash>-g6
cp "$t.manifest.json" /tmp/to-check.manifest.json
m=/tmp/to-check.manifest.json
jq '{fortressgd_version, build_mode, build_image, build_image_id, key_epoch, require_signature}' "$m"
mv "$t" /tmp/to-check                # the cache holds one template per name
fortressgd templates build --godot 4.7.2 --platform linux \
  --image "$(jq -r .build_image "$m")" --key-epoch "$(jq -r .key_epoch "$m")"
cmp /tmp/to-check "$t" && echo "SAME template" || echo "DIFFERENT template"
```

A pinned `build_image` (`ghcr.io/…@sha256:…`) names its content: Docker checks the digest when it pulls, so it can be pulled and used anywhere. A local one (`fortressgd-build:godot…`) is a tag, which a later image build can move. Before you trust a match or a mismatch with a local image, check that it is still the image that built the template:

```bash
[ "$(docker image inspect --format '{{.Id}}' "$(jq -r .build_image "$m")")" = "$(jq -r .build_image_id "$m")" ] \
  && echo "same image" || echo "STOP: this is not the image that built the template"
```

`sign_packs` in `.fortressgd.toml` selects the `-sig` variant. It must match `require_signature` in the manifest, or the rebuild produces a template with a different name. A local image exists only on the machine that built it, and a rebuilt one is a different image, as the next section explains. That includes templates from the `build-templates` Action at anything other than a release tag: the Action then compiles a build image on the runner, so only a release-tag run can be checked this way.

For `build_mode` `source`, rebuild with `--from-source` (or with `dialect = false`, which always builds from source). Whether two source builds give the same bytes has not been checked.

### What does not reproduce

A rebuilt build image does not have the published image's digest, and FortressGD does not promise that it relinks byte-identical templates. Rebuild a template only in the image named in its manifest. A rebuilt image differs for these reasons:

- **Ubuntu packages.** `Dockerfile.templates` installs the compiler and libraries from the live Ubuntu archive, so a later rebuild can get newer versions. The base image is pinned by digest, and the image lists every package version it got in `/usr/share/fortressgd/fortressgd-toolchain.txt`:

  ```bash
  docker run --rm --entrypoint cat <image> /usr/share/fortressgd/fortressgd-toolchain.txt
  ```

  Pinning a dated [snapshot](https://snapshot.ubuntu.com) would fix the versions, but in testing it served packages at tens of kB/s, against seconds from the archive, which is too slow for a release build.
- **Layer metadata.** Every layer records file modification times, and apt and dpkg leave logs and caches. Each image build writes new ones.
- **The compiled tree.** SCons's database (`.sconsign.dblite`) records the time of each file it built.
- **Unhashed downloads.** For Windows, Godot's own `misc/scripts/install_d3d12_sdk_windows.py` (run by `build-deps.sh`) downloads Mesa NIR, the DirectX Agility SDK and PIX by version, with no hash check. For 4.7.2, `install_angle.py` also downloads ANGLE by version without one, for Windows and macOS; on macOS `build-deps.sh` checks only MoltenVK's sha256. 4.6.2's `build-deps.sh` checks the sha256 of every download it makes itself: AccessKit, ANGLE and, on macOS, MoltenVK.
- **Git metadata.** The clone's `.git` directory (its index records file times) is part of the image.

Two relinks in one image avoid all of these, so that is what the check above relies on. On Windows, the entrypoint links with `--no-insert-timestamp`; otherwise MinGW writes the link time into the executable's header.

## Cutting a release (maintainers)

1. On `main`, set the version in `fortressgd/core/version.py` and in `fortressgd/plugin/addons/fortressgd/plugin.cfg`. Merge it.
2. Create the tag on that commit and push it: `git tag v0.3.0 && git push origin v0.3.0`. Only repository admins can create, move or delete `v*` tags (see below).
3. The release workflow checks that the tag matches the version, then builds and pushes the four build images in parallel (about 45 minutes), and on a `macos-26` runner per Godot tag compiles and packs that tag's macOS build trees (about 30 minutes). The tree job fails if the runner lacks the pinned Xcode: bump `PINNED_XCODE` in `fortressgd/core/macos.py` to one it has, on `main`, and release a new patch version. Then the workflow writes both locks, builds the wheel and sdist with `images.lock.json` inside, and attests everything. Finally it creates a **draft** release with the wheel, the sdist, `images.lock.json`, the tree archives and `trees.lock.json` attached.
4. Read the draft. Check that the job summary lists four image digests and four tree archives (two arches for each Godot tag), then publish it. The `build-templates` Action can't fetch the locks from a draft, so until you publish, it builds images and trees on the runner.

Before the first release, the organization must allow public packages: **Settings → Packages → Package creation → Public**. Without it GHCR refuses the first push with `denied` after the layers upload. On the first release, open the `fortressgd-build` package on GHCR and set its visibility to **public**. A package that `GITHUB_TOKEN` creates starts out private, and users can't pull a private image. The images carry `org.opencontainers.image.source`, so the package is linked to this repository, and later releases push to it with `GITHUB_TOKEN`.

If a release run fails, fix the cause on `main` and release a new patch version. Do not move the tag: the ruleset blocks it, and anything already pushed or attested points at the old commit. The one exception is a release nobody could have used: a draft that was never published, whose images were never public. An admin may then delete the draft, the tag and the package versions on GHCR, and tag again.

## The tag ruleset

`.github/rulesets/release-tags.json` restricts creating, updating and deleting `refs/tags/v*` to repository admins. Creating a tag is what publishes, so this protects the release. An admin applies it once:

```bash
gh api --method POST repos/salaryman-inc/FortressGD/rulesets --input .github/rulesets/release-tags.json
```

To change it later, update the file, then `PUT` it to `repos/salaryman-inc/FortressGD/rulesets/<id>` (`gh api repos/salaryman-inc/FortressGD/rulesets` lists the ids).
