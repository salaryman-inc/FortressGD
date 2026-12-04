"""The unpacker canary (#37): the latest release of each stock tool against the
e2e workflow's protected exports, and the issue that says when one gets through.

.github/workflows/canary.yml runs it in four steps:

    python3 -m tests.canary inputs --repo OWNER/REPO --godot 4.6.2,4.7.2 [--run-id ID]
        The newest e2e run on main whose canary-inputs-<godot> artifacts have
        not expired. Prints run_id=<id> (and appends it to $GITHUB_OUTPUT).
    python3 -m tests.canary latest-lock --out DIR
        Resolves the latest release of each tested tool in unpackers.lock.json
        through the GitHub Releases API, downloads its asset to
        DIR/<env var>/<asset>, hashes it, checks GitHub's published digest when
        there is one, and writes DIR/unpackers.latest.json ("mode": "latest").
    python3 -m tests.canary run --lock FILE --assets DIR --tools NAMES --godot TAG --out FILE
        Runs tests/test_unpackers.py in latest mode against that lock and
        writes one JSON record per test: passed, fell (ProtectionFell: the tool
        got past a protection), failed or error (anything else), skipped. Tool
        output is redacted (the project's secret and keys, any long hex run)
        and trimmed before it is written.
    python3 -m tests.canary report --repo OWNER/REPO --lock FILE --results DIR --godot TAGS
        Opens, updates or closes one issue per tool, titled
        "Canary: <tool> <version> recovers the sample export", and one titled
        "Canary: <tool> <version> cannot read the vanilla export" when a
        positive control fails. Exits 1 unless every tool held everywhere.

`run` executes third-party binaries, so the workflow runs it in a job with no
write permission. `report` holds issues: write, executes nothing, and treats the
result files as untrusted input: tool names, versions and test names come from
the lock and this checkout, and only redacted output text is copied from them.

The GitHub API is reached through a client object with one method,
`request(method, path, body=None)`, so the tests inject a fake one.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

from tests.support import ROOT

API = "https://api.github.com"
LOCK_PATH = ROOT / "testdata" / "fixtures" / "unpackers.lock.json"
LATEST_LOCK_NAME = "unpackers.latest.json"
BOT = "github-actions[bot]"

# What each protection test in tests/test_unpackers.py guards. A test whose name
# starts with test_control_ is a positive control on the vanilla pack.
PROTECTIONS = {
    "test_recovers_nothing_from_the_derived_key_pack": "derived key",
    "test_cannot_list_the_derived_key_pack": "derived key",
    "test_keydot_on_protected_exe": "derived key",
    "test_cannot_list_a_dialect_pack": "dialect",
    "test_cannot_open_a_dialect_pack": "dialect",
    "test_cannot_decompile_nameless_bytecode": "nameless",
    "test_decompiled_bytecode_holds_no_string_literal": "strings",
}
PROTECTION_ORDER = ("derived key", "dialect", "nameless", "strings")
OUTCOMES = ("passed", "fell", "failed", "error", "skipped")
CONTROL_PREFIX = "test_control_"

RECOVERS = "recovers the sample export"
CONTROL = "cannot read the vanilla export"
TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
# Output lines kept per test, and characters, after redaction.
TRIM_LINES = 40
TRIM_CHARS = 3000
BODY_LIMIT = 60000


class CanaryError(Exception):
    """The canary could not do its job (no inputs, an asset missing, a bad digest)."""


# ---------------------------------------------------------------- GitHub API


class GitHub:
    """A small GitHub REST client: JSON in and out, retries on 429, 5xx and
    network errors (4 attempts, 2/4/8 s apart)."""

    def __init__(self, token: str | None, api: str = API, sleep: Callable[[float], None] = time.sleep) -> None:
        self.token = token
        self.api = api.rstrip("/")
        self.sleep = sleep

    def _open(self, req: urllib.request.Request) -> bytes:
        delay = 2.0
        for attempt in range(4):
            try:
                with urllib.request.urlopen(req, timeout=300) as resp:
                    return resp.read()
            except urllib.error.HTTPError as exc:
                if exc.code not in (429, 500, 502, 503, 504) or attempt == 3:
                    raise
            except urllib.error.URLError:
                if attempt == 3:
                    raise
            self.sleep(delay)
            delay *= 2
        raise AssertionError("unreachable")

    def request(self, method: str, path: str, body: Any = None) -> Any:
        url = path if path.startswith("https://") else self.api + path
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "fortressgd-canary",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token and url.startswith(self.api + "/"):
            headers["Authorization"] = "Bearer " + self.token
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        raw = self._open(urllib.request.Request(url, data=data, headers=headers, method=method))
        return json.loads(raw) if raw else None

    def download(self, url: str) -> bytes:
        # Release assets live on github.com, not the API host: no token is sent.
        req = urllib.request.Request(url, headers={"User-Agent": "fortressgd-canary", "Accept": "application/octet-stream"})
        return self._open(req)


# ---------------------------------------------------------------- latest releases


def owner_repo(tool: dict) -> str:
    prefix = "https://github.com/"
    if not tool["repo"].startswith(prefix):
        raise CanaryError("{0}: repo is not a github.com URL".format(tool["name"]))
    return tool["repo"][len(prefix):].strip("/")


def asset_name_for(pinned: dict, tag: str) -> str:
    """The latest release's asset name: the pinned asset name with the pinned tag
    (or version) replaced by the new tag (or version). keydot.exe names neither."""
    asset = pinned["asset"]
    if pinned["tag"] in asset:
        return asset.replace(pinned["tag"], tag)
    if pinned["version"] in asset:
        return asset.replace(pinned["version"], tag[1:] if tag.startswith("v") else tag)
    return asset


def resolve_latest(
    client: Any, out_dir: Path, *, lock: dict | None = None, now: datetime | None = None
) -> dict:
    """Download the latest release asset of every tested tool and return the
    latest-mode lock (also written to out_dir/unpackers.latest.json)."""
    pinned_lock = lock or json.loads(LOCK_PATH.read_text(encoding="utf-8"))
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    tools = []
    for pin in pinned_lock["tools"]:
        if pin["test"] == "none":
            continue
        slug = owner_repo(pin)
        release = client.request("GET", "/repos/{0}/releases/latest".format(slug))
        tag = str(release.get("tag_name", ""))
        if not TAG_RE.match(tag):
            raise CanaryError("{0}: the latest release has an unusable tag {1!r}".format(pin["name"], tag[:80]))
        want = asset_name_for(pin, tag)
        assets = {a.get("name"): a for a in release.get("assets", [])}
        asset = assets.get(want)
        if asset is None:
            names = ", ".join(sorted(str(n)[:80] for n in assets)[:30]) or "none"
            raise CanaryError(
                "{0} {1}: the latest release has no asset {2} (assets: {3}). "
                "Update asset_name_for in tests/canary.py.".format(pin["name"], tag, want, names)
            )
        url = str(asset.get("browser_download_url", ""))
        prefix = "https://github.com/{0}/releases/download/".format(slug)
        if not url.startswith(prefix):
            raise CanaryError("{0} {1}: asset URL is not a release download of {2}".format(pin["name"], tag, slug))
        data = client.download(url)
        sha = hashlib.sha256(data).hexdigest()
        published = str(asset.get("digest") or "")
        if published:
            if published != "sha256:" + sha:
                raise CanaryError("{0} {1}: the download does not match GitHub's published digest".format(pin["name"], tag))
            source = "sha256 of the download, equal to GitHub's published digest"
        else:
            source = "sha256 of the download (GitHub publishes no digest for this asset)"
        dest = out_dir / pin["env"] / want
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        entry = dict(pin)
        entry.update(
            version=tag[1:] if tag.startswith("v") else tag,
            tag=tag,
            asset=want,
            download=url,
            sha256=sha,
            digest_source=source,
            pinned_tag=pin["tag"],
            release_url="{0}/releases/tag/{1}".format(pin["repo"], urllib.parse.quote(tag)),
        )
        tools.append(entry)
    latest = {
        "schema": pinned_lock["schema"],
        "mode": "latest",
        "generated": stamp,
        "note": "Written by tests/canary.py latest-lock from the GitHub Releases API. Not a pin: "
        "the canary checks each asset against the sha256 recorded here at download.",
        "tools": tools,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / LATEST_LOCK_NAME).write_text(json.dumps(latest, indent=2) + "\n", encoding="utf-8")
    return latest


# ---------------------------------------------------------------- e2e inputs


def select_inputs_run(client: Any, repo: str, godot: list[str], run_id: str | None = None) -> int:
    """The e2e run whose canary-inputs-<godot> artifacts the canary reads: the
    given one, or the newest on main with all of them unexpired."""
    by_run: dict[int, set[str]] = {}
    for tag in godot:
        name = "canary-inputs-" + tag
        page = client.request("GET", "/repos/{0}/actions/artifacts?name={1}&per_page=100".format(repo, name))
        for art in page.get("artifacts", []):
            run = art.get("workflow_run") or {}
            if art.get("name") != name or art.get("expired") or run.get("head_branch") != "main":
                continue
            by_run.setdefault(int(run["id"]), set()).add(tag)
    complete = sorted((rid for rid, tags in by_run.items() if tags == set(godot)), reverse=True)
    if run_id:
        if not run_id.isdigit():
            raise CanaryError("e2e run id must be a number")
        if int(run_id) not in complete:
            raise CanaryError("e2e run {0} has no unexpired canary-inputs artifact for every Godot version".format(run_id))
        chosen = int(run_id)
    elif complete:
        chosen = complete[0]
    else:
        raise CanaryError(
            "no e2e run on main has unexpired canary-inputs artifacts for {0}; "
            "run the End-to-end workflow, then this one".format(", ".join(godot))
        )
    run = client.request("GET", "/repos/{0}/actions/runs/{1}".format(repo, chosen))
    if run.get("path") != ".github/workflows/e2e.yml" or run.get("head_branch") != "main":
        raise CanaryError("run {0} is not an e2e run on main".format(chosen))
    return chosen


# ---------------------------------------------------------------- redaction


_LONG_HEX = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32,}(?![0-9A-Fa-f])")
_KEY_B64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=")


def project_needles(project: Path) -> list[str]:
    """The project's secret and every key derived from it, as hex text."""
    from fortressgd.core.config import key_epoch
    from fortressgd.core.export import load_project_config
    from fortressgd.core.leakscan import secret_needles
    from fortressgd.core.secret import load_secret_hex
    from fortressgd.core.version import concrete_godot_tag

    cfg = load_project_config(project)
    secret = bytes.fromhex(load_secret_hex(cwd=project))
    out = []
    for _label, needle in secret_needles(secret, concrete_godot_tag(str(cfg["godot"])), key_epoch=key_epoch(cfg)):
        try:
            text = needle.decode("ascii")
        except UnicodeDecodeError:
            continue
        if text.isalnum() and text not in out:
            out.append(text)
    return out


def redact(text: str, needles: Iterable[str] = ()) -> str:
    """`text` with the given needles, any run of 32 or more hex digits and any
    32-byte base64 value replaced. Keys and secrets are 16 or 32 bytes."""
    for needle in needles:
        if needle:
            text = re.sub(re.escape(needle), "[redacted]", text, flags=re.IGNORECASE)
    text = _LONG_HEX.sub("[hex redacted]", text)
    return _KEY_B64.sub("[base64 redacted]", text)


def trim(text: str, lines: int = TRIM_LINES, chars: int = TRIM_CHARS) -> str:
    """The first line (the test's own message), then the last lines of the
    output. Blank lines, which progress bars leave many of, are dropped."""
    kept = [line.rstrip() for line in text.splitlines() if line.strip()]
    if not kept:
        return ""
    head, rest = kept[0][:chars], kept[1:]
    tail = rest[-(lines - 1):] if lines > 1 else []
    body = "\n".join(tail)
    cut = len(tail) < len(rest)
    budget = max(chars - len(head), 0)
    if len(body) > budget:
        body, cut = body[len(body) - budget:], True
    return head + ("\n[... trimmed ...]" if cut else "") + ("\n" + body if body else "")


# ---------------------------------------------------------------- running the harness


def kind_of(test: str) -> str:
    if test.startswith(CONTROL_PREFIX):
        return "control"
    if test in PROTECTIONS:
        return "protection"
    raise CanaryError("{0} is neither a control nor a known protection test".format(test))


def class_tests(test_path: str) -> list[str]:
    """Test method names of the class a lock entry's "test" names."""
    module, cls = test_path.rsplit(".", 1)
    if module != "tests.test_unpackers":
        raise CanaryError("unexpected test module " + module)
    import tests.test_unpackers as tu

    return sorted(unittest.defaultTestLoader.getTestCaseNames(getattr(tu, cls)))


class _Result(unittest.TestResult):
    def __init__(self) -> None:
        super().__init__()
        self.records: list[tuple[str, str, str]] = []

    def addSuccess(self, test: unittest.TestCase) -> None:
        self.records.append((test._testMethodName, "passed", ""))

    def addFailure(self, test: unittest.TestCase, err: Any) -> None:
        from tests.test_unpackers import ProtectionFell

        outcome = "fell" if isinstance(err[1], ProtectionFell) else "failed"
        self.records.append((test._testMethodName, outcome, str(err[1])))

    def addError(self, test: unittest.TestCase, err: Any) -> None:
        self.records.append((getattr(test, "_testMethodName", str(test)), "error", "{0}: {1}".format(err[0].__name__, err[1])))

    def addSkip(self, test: unittest.TestCase, reason: str) -> None:
        self.records.append((test._testMethodName, "skipped", reason))


def run_case(cls: type, needles: list[str]) -> list[dict]:
    """Run every test of `cls`; one redacted, trimmed record per test."""
    result = _Result()
    unittest.defaultTestLoader.loadTestsFromTestCase(cls).run(result)
    records = []
    for test, outcome, text in result.records:
        try:
            kind = kind_of(test)
        except CanaryError:
            kind = "unknown"  # a class-level error; report ignores it and finds the tests missing
        records.append({
            "test": test,
            "kind": kind,
            "protection": PROTECTIONS.get(test),
            "outcome": outcome,
            "output": trim(redact(text, needles)),
        })
    return records


def run_tools(lock_path: Path, assets: Path, names: list[str], godot: str, project: Path | None) -> dict:
    """Point the harness at the latest-mode lock and its assets and run the
    named tools' tests. The pack inputs come from the environment as usual."""
    import tests.test_unpackers as tu

    lock = tu._latest_lock(lock_path)
    entries = {t["name"]: t for t in lock["tools"]}
    needles = project_needles(project) if project else []
    os.environ["FORTRESSGD_UNPACKER_TESTS"] = "1"
    os.environ[tu.LOCK_OVERRIDE_ENV] = str(lock_path)
    forced = tu._forced()
    out: dict = {"schema": 1, "godot": godot, "forced": forced, "tools": {}, "tests": []}
    for name in names:
        entry = entries.get(name)
        if entry is None:
            raise CanaryError("{0} has no entry for {1}".format(lock_path, name))
        asset = assets / entry["env"] / entry["asset"]
        if not asset.is_file():
            raise CanaryError("no downloaded asset at {0}".format(asset))
        os.environ[entry["env"]] = str(asset)
        out["tools"][name] = {"tag": entry["tag"], "sha256": entry["sha256"]}
        cls = getattr(tu, entry["test"].rsplit(".", 1)[1])
        for rec in run_case(cls, needles):
            rec["tool"] = name
            out["tests"].append(rec)
    return out


# ---------------------------------------------------------------- verdicts


@dataclass
class Verdict:
    tool: str
    tag: str
    entry: dict
    fell: list[tuple[str, str, str, str]] = field(default_factory=list)  # godot, protection, test, output
    held: list[tuple[str, str]] = field(default_factory=list)  # godot, test
    control_failures: list[tuple[str, str, str, str]] = field(default_factory=list)  # godot, test, outcome, output
    errors: list[tuple[str, str, str, str]] = field(default_factory=list)  # godot, test, outcome, output
    missing: list[str] = field(default_factory=list)  # godot versions with no result

    @property
    def clean(self) -> bool:
        return not (self.fell or self.control_failures or self.errors or self.missing)


def load_results(results_dir: Path) -> list[dict]:
    files = sorted(results_dir.rglob("*.json"))
    out = []
    for path in files:
        try:
            out.append(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            print("warning: unreadable result file {0}".format(path.name), file=sys.stderr)
    return out


def verdicts(lock: dict, results: list[dict], godot: list[str]) -> list[Verdict]:
    """One verdict per tool in the latest lock. Result files are untrusted: only
    known tools, Godot versions, test names and outcomes are read from them."""
    out = []
    for entry in lock["tools"]:
        name = entry["name"]
        expected = class_tests(entry["test"])
        v = Verdict(name, entry["tag"], entry)
        for tag in godot:
            seen: dict[str, tuple[str, str]] = {}
            for res in results:
                if res.get("godot") != tag or not isinstance(res.get("tests"), list):
                    continue
                for rec in res["tests"]:
                    if not isinstance(rec, dict) or rec.get("tool") != name:
                        continue
                    test, outcome = rec.get("test"), rec.get("outcome")
                    if test in expected and outcome in OUTCOMES and test not in seen:
                        seen[test] = (outcome, trim(redact(str(rec.get("output") or ""))))
            if not seen:
                v.missing.append(tag)
                continue
            # A control is judged first: if the tool cannot read the vanilla pack,
            # nothing it fails to read proves anything.
            controls_ok = True
            for test in expected:
                if kind_of(test) != "control":
                    continue
                outcome, text = seen.get(test, ("missing", ""))
                if outcome != "passed":
                    controls_ok = False
                    v.control_failures.append((tag, test, outcome, text))
            for test in expected:
                if kind_of(test) != "protection":
                    continue
                outcome, text = seen.get(test, ("missing", ""))
                if outcome == "passed":
                    v.held.append((tag, test))
                elif outcome == "fell" and controls_ok:
                    v.fell.append((tag, PROTECTIONS[test], test, text))
                elif controls_ok:
                    v.errors.append((tag, test, outcome, text))
        out.append(v)
    return out


# ---------------------------------------------------------------- issues


def recovers_title(tool: str, tag: str) -> str:
    return "Canary: {0} {1} {2}".format(tool, tag, RECOVERS)


def control_title(tool: str, tag: str) -> str:
    return "Canary: {0} {1} {2}".format(tool, tag, CONTROL)


def _title_re(tool: str, suffix: str) -> re.Pattern:
    return re.compile(r"^Canary: {0} \S+ {1}$".format(re.escape(tool), re.escape(suffix)))


def _fence(text: str) -> str:
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    ticks = "`" * max(3, longest + 1)
    return "{0}text\n{1}\n{0}".format(ticks, text)


def _status_table(v: Verdict, godot: list[str]) -> list[str]:
    rows = ["| Protection | " + " | ".join("Godot " + g for g in godot) + " |", "|---" * (len(godot) + 1) + "|"]
    for prot in PROTECTION_ORDER:
        tests = [t for t, p in PROTECTIONS.items() if p == prot]
        cells = []
        for g in godot:
            if any(f[0] == g and f[1] == prot for f in v.fell):
                cells.append("**fell**")
            elif any(e[0] == g and e[1] in tests for e in v.errors):
                cells.append("error")
            elif any(h[0] == g and h[1] in tests for h in v.held):
                cells.append("held")
            else:
                cells.append("not tested")
        if set(cells) != {"not tested"}:
            rows.append("| {0} | {1} |".format(prot, " | ".join(cells)))
    return rows


def _details(summary: str, text: str) -> list[str]:
    return ["<details><summary>{0}</summary>".format(summary), "", _fence(text or "(no output)"), "", "</details>", ""]


def recovers_body(v: Verdict, godot: list[str], run_url: str, forced: bool, when: str) -> str:
    e = v.entry
    fell = sorted({f[1] for f in v.fell}, key=PROTECTION_ORDER.index)
    lines = [
        "<!-- fortressgd-canary -->",
        "**{0} {1}**, the latest release ({2}), got past FortressGD on the sample export: "
        "**{3}** fell. The pinned version is {4}.".format(
            v.tool, v.tag, e.get("release_url", e["repo"]), ", ".join(fell), e.get("pinned_tag", "?")),
        "",
    ]
    if forced:
        lines += [
            "> **Forced positive.** This run was started with `force_positive`, which points every "
            "protected-pack input at the vanilla export. It shows the canary can open this issue; it "
            "says nothing about the protections. The next clean run closes it.",
            "",
        ]
    lines += _status_table(v, godot)
    lines += [
        "",
        "- Run: {0} ({1})".format(run_url, when),
        "- Asset: `{0}`, sha256 `{1}` ({2})".format(e["asset"], e["sha256"], e.get("digest_source", "")),
        "",
        "Captured output (trimmed; the sample project's secret, its keys and any long hex value are redacted):",
        "",
    ]
    for g, prot, test, text in sorted(v.fell, key=lambda f: (PROTECTION_ORDER.index(f[1]), f[0])):
        lines += _details("{0}, Godot {1}: {2}".format(prot, g, test), text)
    for g, test, outcome, text in v.errors:
        lines += _details("Not judged, Godot {0}: {1} ({2})".format(g, test, outcome), text)
    lines += [
        "This issue is updated by each canary run that finds a recovery and closed by the next run in "
        "which every protection holds. See docs/ci.md, \"Unpacker canary\".",
    ]
    return "\n".join(lines)[:BODY_LIMIT]


def control_body(v: Verdict, run_url: str, when: str) -> str:
    e = v.entry
    lines = [
        "<!-- fortressgd-canary -->",
        "**{0} {1}**, the latest release ({2}), failed a positive control: it could not read the "
        "vanilla export of the sample project. Until it can, its results on the protected packs "
        "prove nothing, so this is not a recovery.".format(v.tool, v.tag, e.get("release_url", e["repo"])),
        "",
        "- Run: {0} ({1})".format(run_url, when),
        "- Asset: `{0}`, sha256 `{1}`".format(e["asset"], e["sha256"]),
        "",
    ]
    for g, test, outcome, text in v.control_failures:
        lines += _details("Godot {0}: {1} ({2})".format(g, test, outcome), text)
    lines += ["Closed by the next canary run in which every control passes. See docs/ci.md, \"Unpacker canary\"."]
    return "\n".join(lines)[:BODY_LIMIT]


class Issues:
    """Open issues created by the workflow's bot, and the changes made to them."""

    def __init__(self, client: Any, repo: str, bot: str = BOT) -> None:
        self.client = client
        self.repo = repo
        self.bot = bot
        self._open: list[dict] | None = None
        self.actions: list[str] = []

    def open_issues(self) -> list[dict]:
        if self._open is None:
            found: list[dict] = []
            for page in range(1, 11):
                batch = self.client.request(
                    "GET",
                    "/repos/{0}/issues?state=open&creator={1}&per_page=100&page={2}".format(
                        self.repo, urllib.parse.quote(self.bot), page),
                )
                found += [
                    i for i in batch
                    if "pull_request" not in i and (i.get("user") or {}).get("login") == self.bot
                ]
                if len(batch) < 100:
                    break
            self._open = found
        return self._open

    def matching(self, tool: str, suffix: str) -> list[dict]:
        pattern = _title_re(tool, suffix)
        return sorted((i for i in self.open_issues() if pattern.match(i.get("title", ""))), key=lambda i: i["number"])

    def upsert(self, tool: str, suffix: str, title: str, body: str) -> None:
        found = self.matching(tool, suffix)
        if found:
            issue = found[-1]
            patch = {"body": body}
            if issue.get("title") != title:
                patch["title"] = title
            self.client.request("PATCH", "/repos/{0}/issues/{1}".format(self.repo, issue["number"]), patch)
            self.actions.append("updated #{0}: {1}".format(issue["number"], title))
            return
        made = self.client.request("POST", "/repos/{0}/issues".format(self.repo), {"title": title, "body": body})
        self._open = (self._open or []) + [made]
        self.actions.append("opened #{0}: {1}".format(made.get("number"), title))

    def close(self, tool: str, suffix: str, comment: str) -> None:
        for issue in self.matching(tool, suffix):
            n = issue["number"]
            self.client.request("POST", "/repos/{0}/issues/{1}/comments".format(self.repo, n), {"body": comment})
            self.client.request(
                "PATCH", "/repos/{0}/issues/{1}".format(self.repo, n), {"state": "closed", "state_reason": "completed"}
            )
            self._open = [i for i in self.open_issues() if i["number"] != n]
            self.actions.append("closed #{0}: {1}".format(n, issue.get("title")))


def report(
    client: Any, repo: str, lock: dict, results: list[dict], godot: list[str], *,
    run_url: str, forced: bool, now: datetime | None = None, bot: str = BOT,
) -> tuple[list[Verdict], list[str]]:
    """Apply the issue rules; return the verdicts and the changes made.

    - A protection fell (with the tool's controls passing): open or update the
      tool's one "recovers" issue.
    - Every protection held, every control passed, on every Godot version: close it.
    - A control failed: open or update the tool's "cannot read" issue instead;
      close that one once every control passes again.
    - Anything else (errors, missing results) changes no issue.
    """
    when = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M UTC")
    issues = Issues(client, repo, bot)
    out = verdicts(lock, results, godot)
    for v in out:
        if v.fell:
            issues.upsert(v.tool, RECOVERS, recovers_title(v.tool, v.tag), recovers_body(v, godot, run_url, forced, when))
        elif v.clean:
            issues.close(
                v.tool, RECOVERS,
                "Canary run {0} ({1}): {2} {3} fails on every protected pack again. Closing.".format(
                    run_url, when, v.tool, v.tag),
            )
        if v.control_failures:
            issues.upsert(v.tool, CONTROL, control_title(v.tool, v.tag), control_body(v, run_url, when))
        elif not v.missing:
            issues.close(
                v.tool, CONTROL,
                "Canary run {0} ({1}): {2} {3} reads the vanilla export again. Closing.".format(
                    run_url, when, v.tool, v.tag),
            )
    return out, issues.actions


def summary(verdicts_: list[Verdict], actions: list[str], forced: bool) -> str:
    lines = ["## Unpacker canary" + (" (forced positive)" if forced else ""), ""]
    for v in verdicts_:
        if v.fell:
            state = "**recovers**: " + ", ".join(sorted({f[1] for f in v.fell}, key=PROTECTION_ORDER.index))
        elif v.control_failures:
            state = "**control failed** (cannot read the vanilla export)"
        elif v.clean:
            state = "every protection held"
        else:
            state = "not judged: {0} error(s), missing results for {1}".format(
                len(v.errors), ", ".join(v.missing) or "none")
        lines.append("- {0} {1} (pinned {2}): {3}".format(v.tool, v.tag, v.entry.get("pinned_tag", "?"), state))
    lines += ["", "Issues: " + ("; ".join(actions) if actions else "no change")]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- CLI


def _godot(value: str) -> list[str]:
    tags = [t.strip() for t in value.split(",") if t.strip()]
    if not tags or not all(re.fullmatch(r"\d+\.\d+(\.\d+)?", t) for t in tags):
        raise argparse.ArgumentTypeError("expected Godot versions like 4.6.2,4.7.2")
    return tags


def _output(name: str, value: str) -> None:
    print("{0}={1}".format(name, value))
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write("{0}={1}\n".format(name, value))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m tests.canary", description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("inputs")
    p.add_argument("--repo", required=True)
    p.add_argument("--godot", type=_godot, required=True)
    p.add_argument("--run-id", default="")
    p = sub.add_parser("latest-lock")
    p.add_argument("--out", required=True, type=Path)
    p = sub.add_parser("mask")
    p.add_argument("--project", required=True, type=Path)
    p = sub.add_parser("run")
    p.add_argument("--lock", required=True, type=Path)
    p.add_argument("--assets", required=True, type=Path)
    p.add_argument("--tools", required=True)
    p.add_argument("--godot", required=True)
    p.add_argument("--project", type=Path)
    p.add_argument("--out", required=True, type=Path)
    p = sub.add_parser("report")
    p.add_argument("--repo", required=True)
    p.add_argument("--lock", required=True, type=Path)
    p.add_argument("--results", required=True, type=Path)
    p.add_argument("--godot", type=_godot, required=True)
    p.add_argument("--run-url", required=True)
    p.add_argument("--forced", action="store_true")
    p.add_argument("--summary", type=Path)
    args = ap.parse_args(argv)
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    try:
        if args.cmd == "inputs":
            _output("run_id", str(select_inputs_run(GitHub(token), args.repo, args.godot, args.run_id or None)))
        elif args.cmd == "latest-lock":
            lock = resolve_latest(GitHub(token), args.out)
            for t in lock["tools"]:
                print("{0}: latest {1} (pinned {2}), {3}, sha256 {4}".format(
                    t["name"], t["tag"], t["pinned_tag"], t["asset"], t["sha256"]))
        elif args.cmd == "mask":
            # Defense in depth, as in actions/build-templates: the runner redacts
            # these from the log if anything prints one.
            for text in project_needles(args.project):
                print("::add-mask::" + text)
        elif args.cmd == "run":
            names = [n.strip() for n in args.tools.split(",") if n.strip()]
            res = run_tools(args.lock, args.assets, names, args.godot, args.project)
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
            for rec in res["tests"]:
                print("{0} {1}: {2}".format(rec["tool"], rec["test"], rec["outcome"]))
                if rec["outcome"] != "passed" and rec["output"]:
                    print("    " + rec["output"].replace("\n", "\n    "))
        elif args.cmd == "report":
            lock = json.loads(args.lock.read_text(encoding="utf-8"))
            if lock.get("mode") != "latest":
                raise CanaryError("{0} is not a latest-mode lock".format(args.lock))
            verdicts_, actions = report(
                GitHub(token), args.repo, lock, load_results(args.results), args.godot,
                run_url=args.run_url, forced=args.forced,
            )
            text = summary(verdicts_, actions, args.forced)
            print(text)
            if args.summary:
                with args.summary.open("a", encoding="utf-8") as fh:
                    fh.write(text)
            return 0 if all(v.clean for v in verdicts_) else 1
    except CanaryError as exc:
        print("error: {0}".format(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
