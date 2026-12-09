"""Helpers for tests that drive the shipped fortressgd entry."""

from __future__ import annotations

import math
import os
import random
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "fortressgd"
CLI = ROOT / "bin" / "fortressgd"
SAMPLE_PROJECT = ROOT / "testdata" / "sample_project"


def export_fae(body: bytes, key: bytes, secret: bytes, tag: str = "4.6.2", key_epoch: int = 0) -> bytes:
    """An encrypted pack body as `fortressgd export` has Godot write it: the
    FileAccessEncrypted blob with the IV Godot derives from the preset seed export
    sets (core/godot_iv.py), which `verify` checks."""
    from fortressgd.core.godot_iv import file_iv
    from fortressgd.core.kdf import pack_iv_seed
    from fortressgd.core.pack_dialect import encrypt_fae_directory
    from fortressgd.generator.dialect import derive_dialect_salt

    seed = pack_iv_seed(secret, derive_dialect_salt(secret, tag, key_epoch=key_epoch))
    return encrypt_fae_directory(body, key, file_iv(seed, body))


def base_env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop("FORTRESSGD_SECRET", None)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return env


def run_fortressgd(
    *args: str,
    cwd: Path,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run the shipped CLI the same way a user does: `python bin/fortressgd ...`."""
    cmd = [sys.executable, str(CLI), *args]
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env if env is not None else base_env(),
        capture_output=True,
        text=True,
    )


def write_godot_stub(directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "project.godot"
    path.write_text("config_version=5\n", encoding="utf-8")
    return path


UPSTREAM_FILES = (
    "core/io/file_access_pack.cpp",
    "core/io/file_access_pack.h",
    "core/io/pck_packer.cpp",
    "editor/export/editor_export_platform.cpp",
    "modules/gdscript/gdscript_tokenizer_buffer.cpp",
    "modules/gdscript/gdscript_byte_codegen.h",
    "modules/gdscript/gdscript_vm.cpp",
    "platform/macos/detect.py",
)

# At the pinned commit (fortressgd/patches/<tag>/godot-commit), as builds clone it.
UPSTREAM_RAW = "https://raw.githubusercontent.com/godotengine/godot/{commit}/{path}"


# raw.githubusercontent.com rate-limits unauthenticated clients, and CI starts
# several jobs at once that all fetch the same files, so retry transient
# failures instead of failing the run on the first 429.
DOWNLOAD_ATTEMPTS = 5
DOWNLOAD_BACKOFF_BASE = 1.0  # seconds before the first retry, doubled each time
DOWNLOAD_RETRY_AFTER_CAP = 60.0  # longest Retry-After we are willing to wait


def _retry_after_seconds(err: BaseException) -> float | None:
    """Seconds from an HTTPError's Retry-After header, or None if absent or not a number."""
    headers = getattr(err, "headers", None)
    value = headers.get("Retry-After") if headers is not None else None
    if value is None:
        return None
    try:
        seconds = float(value)
    except ValueError:
        return None
    if not math.isfinite(seconds):
        return None
    return min(max(seconds, 0.0), DOWNLOAD_RETRY_AFTER_CAP)


def _download_retry_delay(attempt: int, err: BaseException) -> float:
    """Wait before retry number `attempt` (1-based): Retry-After, else backoff plus jitter."""
    retry_after = _retry_after_seconds(err)
    if retry_after is not None:
        return retry_after
    backoff = DOWNLOAD_BACKOFF_BASE * (2 ** (attempt - 1))
    return backoff + random.uniform(0, backoff)


def _is_transient_download_error(err: BaseException) -> bool:
    from http.client import HTTPException
    from urllib.error import HTTPError, URLError

    if isinstance(err, HTTPError):
        return err.code == 429 or 500 <= err.code <= 599
    # URLError wraps refused/reset connections and connect timeouts; the rest
    # cover a connection dropped or timed out while reading the body
    # (socket.timeout is only an alias of TimeoutError from Python 3.10).
    return isinstance(
        err, (URLError, HTTPException, ConnectionError, TimeoutError, socket.timeout)
    )


def download_upstream_file(tag: str, rel: str, dest: Path) -> None:
    """Fetch one upstream Godot source file into `dest`, retrying transient failures.

    Retries HTTP 429 and 5xx, connection errors and timeouts, up to
    DOWNLOAD_ATTEMPTS attempts in all, then re-raises the last error. `dest` is
    written only once the whole body has been read.
    """
    from urllib.request import urlopen

    from fortressgd.core.patches import upstream_commit

    url = UPSTREAM_RAW.format(commit=upstream_commit(PKG / "patches" / tag), path=rel)
    dest.parent.mkdir(parents=True, exist_ok=True)
    for attempt in range(1, DOWNLOAD_ATTEMPTS + 1):
        try:
            with urlopen(url, timeout=60) as resp:
                data = resp.read()
            break
        except Exception as err:
            if attempt >= DOWNLOAD_ATTEMPTS or not _is_transient_download_error(err):
                raise
            delay = _download_retry_delay(attempt, err)
            print(
                f"download {url} failed ({err}); retry {attempt}/{DOWNLOAD_ATTEMPTS - 1} in {delay:.1f}s",
                file=sys.stderr,
            )
            close = getattr(err, "close", None)
            if callable(close):
                close()
            time.sleep(delay)
    tmp = dest.with_name(dest.name + ".part")
    tmp.write_bytes(data)
    os.replace(tmp, dest)


def download_upstream_pack_cpp(tag: str, dest: Path) -> None:
    download_upstream_file(tag, "core/io/file_access_pack.cpp", dest)


def seed_mini_godot_tree(tag: str, work: Path) -> Path:
    """Git checkout with pack read/write sources so `git apply` can run without a full clone."""
    import os
    import subprocess

    for rel in UPSTREAM_FILES:
        download_upstream_file(tag, rel, work / rel)
    subprocess.run(["git", "init"], cwd=work, check=True, capture_output=True)
    subprocess.run(["git", "add", "-A"], cwd=work, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "upstream"],
        cwd=work,
        check=True,
        capture_output=True,
        env={
            **os.environ,
            "GIT_AUTHOR_NAME": "fgd",
            "GIT_AUTHOR_EMAIL": "fgd@local",
            "GIT_COMMITTER_NAME": "fgd",
            "GIT_COMMITTER_EMAIL": "fgd@local",
        },
    )
    return work
