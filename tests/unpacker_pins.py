"""Check the unpacker pins in testdata/fixtures/unpackers.lock.json against GitHub.

For every tool it reads the pinned release through the GitHub API, downloads
the pinned asset, hashes it and compares the result with the lock file and
with the digest GitHub publishes for the asset. With --list it also prints
every asset of each pinned release, which is what you need when re-pinning.

    GH_TOKEN=... python3 -m tests.unpacker_pins [--list] [--download-dir DIR]

Exit status is 1 if an asset is missing or a digest does not match. Needs the
network; the default test run never imports it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

from tests.support import ROOT

LOCK = ROOT / "testdata" / "fixtures" / "unpackers.lock.json"


def _get(url: str, token: str | None, accept: str) -> bytes:
    headers = {"Accept": accept, "User-Agent": "fortressgd-unpacker-pins"}
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = "Bearer " + token
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=300) as resp:
        return resp.read()


def owner_repo(tool: dict) -> str:
    prefix = "https://github.com/"
    repo = tool["repo"]
    if not repo.startswith(prefix):
        raise ValueError("{0}: repo is not a github.com URL".format(tool["name"]))
    return repo[len(prefix):].strip("/")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--list", action="store_true", help="print every asset of each pinned release")
    ap.add_argument("--download-dir", help="keep the downloaded assets here")
    args = ap.parse_args(argv)
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    lock = json.loads(LOCK.read_text(encoding="utf-8"))
    out_dir = Path(args.download_dir or tempfile.mkdtemp(prefix="unpackers-"))
    out_dir.mkdir(parents=True, exist_ok=True)
    failed = False
    for tool in lock["tools"]:
        name, tag = tool["name"], tool["tag"]
        api = "https://api.github.com/repos/{0}/releases/tags/{1}".format(owner_repo(tool), tag)
        release = json.loads(_get(api, token, "application/vnd.github+json"))
        assets = {a["name"]: a for a in release.get("assets", [])}
        print("== {0} {1} ({2} assets)".format(name, tag, len(assets)))
        if args.list:
            for a in assets.values():
                print("   {0}  {1} bytes  {2}".format(a["name"], a["size"], a.get("digest") or "no digest"))
        asset = assets.get(tool["asset"])
        if asset is None:
            print("error: {0}: release {1} has no asset {2}".format(name, tag, tool["asset"]), file=sys.stderr)
            failed = True
            continue
        if asset["browser_download_url"] != tool["download"]:
            print("error: {0}: download URL in the lock is not the asset's URL ({1})".format(
                name, asset["browser_download_url"]), file=sys.stderr)
            failed = True
        data = _get(asset["browser_download_url"], token, "application/octet-stream")
        (out_dir / asset["name"]).write_bytes(data)
        actual = hashlib.sha256(data).hexdigest()
        published = (asset.get("digest") or "").removeprefix("sha256:") or None
        print("   {0}: sha256 {1} (published: {2}, lock: {3})".format(
            asset["name"], actual, published or "none", tool.get("sha256") or "none"))
        if asset["name"].endswith(".zip") and args.list:
            with zipfile.ZipFile(out_dir / asset["name"]) as zf:
                for info in zf.infolist():
                    print("     {0}  {1} bytes".format(info.filename, info.file_size))
        if published and published != actual:
            print("error: {0}: download does not match GitHub's published digest".format(name), file=sys.stderr)
            failed = True
        if tool.get("sha256") != actual:
            print("error: {0}: sha256 in the lock does not match the release asset".format(name), file=sys.stderr)
            failed = True
    print("assets in {0}".format(out_dir))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
