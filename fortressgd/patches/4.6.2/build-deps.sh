#!/bin/sh
# Third-party libraries Godot 4.6.2's own CI links into its release templates
# (.github/workflows/windows_builds.yml and linux_builds.yml at 4.6.2-stable),
# so FortressGD templates support the same features as the official ones:
#   all platforms: AccessKit (screen readers), statically linked
#   windows:       Direct3D 12 (Mesa NIR, Agility SDK) and ANGLE (OpenGL on D3D11)
#   macos:         ANGLE (OpenGL on Metal) and MoltenVK (Vulkan on Metal), the
#                  versions the official 4.6.2 macOS build links
# Usage, from the Godot source tree: sh build-deps.sh <linux|windows|macos>
# Prints the extra SCons arguments on stdout; progress goes to stderr. Any failed
# download fails the build: a template silently missing a renderer is worse
# than no template. This file is part of the patchset id, so changing it
# rebuilds templates.
set -eu
platform="$1"
deps="$PWD/bin/build_deps"
mkdir -p "$deps"

# fetch URL sha256:DIGEST DEST: download with retries and refuse a wrong digest.
fetch() {
    python3 - "$1" "$2" "$3" <<'PY'
import hashlib, sys, time, urllib.request
url, want, dest = sys.argv[1:4]
want = want.split("sha256:", 1)[-1]
for attempt in range(6):
    try:
        with urllib.request.urlopen(url, timeout=300) as resp:
            data = resp.read()
        break
    except Exception as exc:  # 5xx from GitHub Releases happens; back off and retry
        if attempt == 5:
            sys.exit("download failed: {0}: {1}".format(url, exc))
        time.sleep(2 ** attempt)
got = hashlib.sha256(data).hexdigest()
if got != want:
    sys.exit("sha256 mismatch for {0}: got {1}, want {2}".format(url, got, want))
open(dest, "wb").write(data)
PY
}

fetch "https://github.com/godotengine/godot-accesskit-c-static/releases/download/0.21.2/accesskit-c-0.21.2.zip" \
    sha256:02a08691b78fc6f8f88f6546e997b9f90b4ecbedf5ca5c621dbab144a4b18964 "$deps/accesskit_c.zip"
unzip -oq "$deps/accesskit_c.zip" -d "$deps"
if [ "$platform" = "macos" ]; then
    # A macOS build tree outlives the build and may be moved (a published tree is
    # unpacked under another home), so its flags name no host path. SCons runs
    # the compiler and linker from the tree's root: detect.py's -L flags work with
    # a relative path. Its include path for AccessKit does not (SCons reads it
    # relative to each SCsub's folder), so the same folder also goes in as -I.
    flags="accesskit_sdk_path=bin/build_deps/accesskit-c-0.21.2 ccflags=-Ibin/build_deps/accesskit-c-0.21.2/include"
    # The tree keeps (and a release publishes) whatever is left here: only the
    # macOS static libraries are linked.
    rm -rf "$deps/accesskit_c.zip" "$deps/accesskit-c-0.21.2/lib/android" "$deps/accesskit-c-0.21.2/lib/linux" \
        "$deps/accesskit-c-0.21.2/lib/windows" "$deps/accesskit-c-0.21.2/lib/macos/arm64/shared" \
        "$deps/accesskit-c-0.21.2/lib/macos/x86_64/shared"
    for arch in arm64 x86_64; do
        if [ -n "${FGD_ARCH:-}" ] && [ "$arch" != "$FGD_ARCH" ]; then
            rm -rf "$deps/accesskit-c-0.21.2/lib/macos/$arch"
        fi
    done
else
    flags="accesskit_sdk_path=$deps/accesskit-c-0.21.2/"
fi

if [ "$platform" = "windows" ]; then
    # Godot's own script; it pins Mesa NIR, the Agility SDK and PIX for this tag
    # and installs them under bin/build_deps, where detect.py looks.
    python3 misc/scripts/install_d3d12_sdk_windows.py >&2
    fetch "https://github.com/godotengine/godot-angle-static/releases/download/chromium%2F6601.2/godot-angle-static-x86_64-gcc-release.zip" \
        sha256:bbf158906d8234615bfb1350dfd7d49a28f46daf0483fca89ff7981b0408333b "$deps/angle.zip"
    unzip -oq "$deps/angle.zip" -d "$deps/angle"
    flags="$flags d3d12=yes angle_libs=$deps/angle/"
elif [ "$platform" = "macos" ]; then
    # ANGLE chromium/7219, the godot-angle-static release the official 4.6.2
    # macOS build links (its binary holds about half of the strings only 7219's
    # libANGLE has and almost none of those only 6601.2's has; 6601.2 is what
    # 4.6.2's Windows CI fetches). The build's arch (FGD_ARCH, one per build
    # tree), or both when it is not set, unpacked into one folder.
    for arch in arm64 x86_64; do
        if [ -n "${FGD_ARCH:-}" ] && [ "$arch" != "$FGD_ARCH" ]; then
            continue
        fi
        case "$arch" in
            arm64) sha256=9d85adda5a7459e3ae30d6c33c56beac091908f156034af63845efe005f06012 ;;
            x86_64) sha256=62ff8f380e687b9f798edbb01edc03d39d78a710b8d16ed9c96a77d6532ecc48 ;;
        esac
        fetch "https://github.com/godotengine/godot-angle-static/releases/download/chromium%2F7219/godot-angle-static-$arch-macos-release.zip" \
            "sha256:$sha256" "$deps/angle-$arch.zip"
        unzip -oq "$deps/angle-$arch.zip" -d "$deps/angle"
        rm -f "$deps/angle-$arch.zip"
    done
    # MoltenVK 1.2.9: the version string in the official
    # Godot_v4.6.2-stable_macos.universal binary. It targets macOS 10.15, below
    # Godot's arm64 minimum of 11.0. Only its static library is linked, so only
    # that is unpacked.
    fetch "https://github.com/KhronosGroup/MoltenVK/releases/download/v1.2.9/MoltenVK-macos.tar" \
        sha256:93369586b116bc027ef7121fd713ff32fcd856febcb4622b6ba527edcadd68ea "$deps/MoltenVK-macos.tar"
    mkdir -p "$deps/moltenvk"
    tar -C "$deps/moltenvk" -xf "$deps/MoltenVK-macos.tar" MoltenVK/MoltenVK/static
    rm -f "$deps/MoltenVK-macos.tar"
    flags="$flags angle_libs=bin/build_deps/angle vulkan=yes vulkan_sdk_path=bin/build_deps/moltenvk/MoltenVK/MoltenVK/static/MoltenVK.xcframework"
fi
printf '%s\n' "$flags"
