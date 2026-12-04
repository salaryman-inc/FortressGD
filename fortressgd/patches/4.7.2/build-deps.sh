#!/bin/sh
# Third-party libraries Godot 4.7.2's own CI links into its release templates
# (.github/workflows/windows_builds.yml and linux_builds.yml at 4.7.2-stable),
# so FortressGD templates support the same features as the official ones:
#   all platforms: AccessKit (screen readers), statically linked
#   windows:       Direct3D 12, ANGLE (OpenGL on D3D11) and WinRT (OneCore TTS)
#   macos:         ANGLE (OpenGL on Metal) and MoltenVK (Vulkan on Metal), as
#                  Godot's macOS release links them (#90)
# Godot 4.7.2 ships an install script for each; they pin the versions for this
# tag and install under bin/build_deps, where detect.py looks by default.
# Usage, from the Godot source tree: sh build-deps.sh <linux|windows|macos>
# Prints the extra SCons arguments on stdout; progress goes to stderr. A failed
# install fails the build: a template silently missing a renderer is worse than
# no template. This file is part of the patchset id.
set -eu
platform="$1"

python3 misc/scripts/install_accesskit.py >&2
flags="accesskit=yes"
if [ "$platform" = "windows" ]; then
    python3 misc/scripts/install_d3d12_sdk_windows.py >&2
    python3 misc/scripts/install_angle.py >&2
    python3 misc/scripts/install_winrt.py >&2
    flags="$flags d3d12=yes angle=yes winrt=yes"
elif [ "$platform" = "macos" ]; then
    python3 misc/scripts/install_angle.py >&2
    # Godot's install_vulkan_sdk_macos.sh installs whatever LunarG SDK is newest
    # into $HOME, unpinned. Only MoltenVK's static library is linked, so fetch a
    # pinned MoltenVK release and check its hash instead. 1.4.1 is the MoltenVK in
    # the official 4.7.2 macOS build, and is built for macOS 11.0 like Godot's
    # arm64 slice; 1.4.2 needs macOS 12.0, which would drop players stock Godot
    # supports. For each tag, pin the MoltenVK its official build uses.
    mvk_url="https://github.com/KhronosGroup/MoltenVK/releases/download/v1.4.1/MoltenVK-macos.tar"
    mvk_sha256="5ea0c259df7ded9a275444820f09cced54d6e5a7c7a31d262de62a5cdb7e15cf"
    mvk_dir="$(pwd)/bin/build_deps/moltenvk"
    mkdir -p "$mvk_dir"
    curl -sSfL --retry 5 --retry-all-errors -o "$mvk_dir/MoltenVK-macos.tar" "$mvk_url" >&2
    python3 -c 'import hashlib, sys; got = hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest(); sys.exit(0 if got == sys.argv[2] else "MoltenVK sha256 " + got + " is not the pinned " + sys.argv[2])' \
        "$mvk_dir/MoltenVK-macos.tar" "$mvk_sha256" >&2
    tar -C "$mvk_dir" -xf "$mvk_dir/MoltenVK-macos.tar"
    rm -f "$mvk_dir/MoltenVK-macos.tar"
    # Relative to the tree, as SCons runs from its root: a build tree keeps working
    # when the cache that holds it moves, and its recorded flags name no host path.
    flags="$flags angle=yes vulkan=yes vulkan_sdk_path=bin/build_deps/moltenvk/MoltenVK/MoltenVK/static/MoltenVK.xcframework"
fi
printf '%s\n' "$flags"
