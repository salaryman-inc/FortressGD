"""The unpacker canary (#37): tests/canary.py and the harness's latest mode.

Every GitHub call goes to an in-memory fake, so nothing here needs the network
or an unpacker binary.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import tests.canary as canary
import tests.test_unpackers as tu
from tests.support import ROOT

BOT = canary.BOT
SECRET_HEX = "5e" * 32


def _pinned() -> dict:
    return json.loads(tu.LOCK_PATH.read_text(encoding="utf-8"))


class FakeGitHub:
    """Routes the REST calls tests/canary.py makes to in-memory data."""

    def __init__(self, *, releases=None, downloads=None, artifacts=None, runs=None, issues=None):
        self.releases = releases or {}
        self.downloads = downloads or {}
        self.artifacts = artifacts or {}
        self.runs = runs or {}
        self.issues: list[dict] = issues or []
        self.comments: dict[int, list[str]] = {}
        self.calls: list[tuple[str, str, object]] = []

    def download(self, url: str) -> bytes:
        self.calls.append(("DOWNLOAD", url, None))
        return self.downloads[url]

    def request(self, method: str, path: str, body=None):
        self.calls.append((method, path, body))
        m = re.fullmatch(r"/repos/([^/]+/[^/]+)/releases/latest", path)
        if m and method == "GET":
            return self.releases[m.group(1)]
        m = re.fullmatch(r"/repos/o/r/actions/artifacts\?name=([^&]+)&per_page=100", path)
        if m:
            return {"artifacts": self.artifacts.get(m.group(1), [])}
        m = re.fullmatch(r"/repos/o/r/actions/runs/(\d+)", path)
        if m:
            return self.runs[int(m.group(1))]
        m = re.fullmatch(r"/repos/o/r/issues\?state=open&creator=([^&]+)&per_page=100&page=(\d+)", path)
        if m:
            creator = m.group(1).replace("%5B", "[").replace("%5D", "]")
            assert creator == BOT, creator
            if m.group(2) != "1":
                return []
            return [dict(i) for i in self.issues if i["state"] == "open"]
        if path == "/repos/o/r/issues" and method == "POST":
            issue = {"number": len(self.issues) + 100, "title": body["title"], "body": body["body"],
                     "state": "open", "user": {"login": BOT}}
            self.issues.append(issue)
            return dict(issue)
        m = re.fullmatch(r"/repos/o/r/issues/(\d+)", path)
        if m and method == "PATCH":
            issue = self.issue(int(m.group(1)))
            assert issue["user"]["login"] == BOT, "edited an issue the bot did not open"
            issue.update(body)
            return dict(issue)
        m = re.fullmatch(r"/repos/o/r/issues/(\d+)/comments", path)
        if m and method == "POST":
            self.comments.setdefault(int(m.group(1)), []).append(body["body"])
            return {}
        raise AssertionError("unexpected call {0} {1}".format(method, path))

    def issue(self, number: int) -> dict:
        return next(i for i in self.issues if i["number"] == number)

    def open_titles(self) -> list[str]:
        return [i["title"] for i in self.issues if i["state"] == "open"]


# ---------------------------------------------------------------- harness, latest mode


def _zip_with(binary: str, payload: bytes) -> bytes:
    import io

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(binary, payload)
    return buf.getvalue()


def _latest_lock_for(tools: list[dict]) -> dict:
    return {"schema": 2, "mode": "latest", "tools": tools}


def _latest_entry(tool: str, sha: str, **changes) -> dict:
    pin = dict(next(t for t in _pinned()["tools"] if t["name"] == tool))
    pin.update(tag="v9.9.9", version="9.9.9", sha256=sha, pinned_tag=pin["tag"])
    pin.update(changes)
    return pin


class _Probe(unittest.TestCase):
    def runTest(self) -> None:  # pragma: no cover - only a holder for skipTest/assert
        pass


class HarnessLatestModeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, self.tmp, ignore_errors=True)
        env = {k: v for k, v in os.environ.items() if not k.startswith("FORTRESSGD_")}
        patcher = mock.patch.dict(os.environ, env, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _write_lock(self, lock: dict) -> Path:
        path = self.tmp / "latest.json"
        path.write_text(json.dumps(lock), encoding="utf-8")
        return path

    def test_without_the_override_the_pinned_lock_is_used(self) -> None:
        entry, source = tu._active_tool("GDRE Tools")
        self.assertEqual(entry, tu._tool("GDRE Tools"))
        self.assertIn("pinned sha256 in unpackers.lock.json", source)

    def test_the_pinned_digest_still_refuses_another_asset(self) -> None:
        asset = self.tmp / "gdre.zip"
        asset.write_bytes(_zip_with("gdre_tools.x86_64", b"not the pinned release"))
        os.environ.update(FORTRESSGD_UNPACKER_TESTS="1", FORTRESSGD_GDRE=str(asset))
        with self.assertRaises(AssertionError) as cm:
            tu._pinned_tool(_Probe(), "GDRE Tools")
        self.assertIn("pinned sha256 in unpackers.lock.json", str(cm.exception))

    def test_latest_lock_checks_the_asset_against_its_own_sha256(self) -> None:
        data = _zip_with("gdre_tools.x86_64", b"#!/bin/sh\n")
        asset = self.tmp / "GDRE_tools-v9.9.9-linux.zip"
        asset.write_bytes(data)
        sha = hashlib.sha256(data).hexdigest()
        lock = self._write_lock(_latest_lock_for([_latest_entry("GDRE Tools", sha)]))
        os.environ.update(FORTRESSGD_UNPACKER_TESTS="1", FORTRESSGD_GDRE=str(asset), FORTRESSGD_UNPACKER_LOCK=str(lock))
        probe = _Probe()
        binary = tu._pinned_tool(probe, "GDRE Tools")
        self.assertEqual(binary.name, "gdre_tools.x86_64")
        self.assertTrue(os.access(binary, os.X_OK))
        probe.doCleanups()
        # A different download fails the same check.
        asset.write_bytes(_zip_with("gdre_tools.x86_64", b"tampered"))
        with self.assertRaises(AssertionError) as cm:
            tu._pinned_tool(_Probe(), "GDRE Tools")
        self.assertIn("latest-mode lock", str(cm.exception))

    def test_latest_lock_must_say_so_and_match_the_pinned_tools(self) -> None:
        sha = "0" * 64
        bad = [
            {"schema": 2, "tools": [_latest_entry("GDRE Tools", sha)]},  # no "mode"
            _latest_lock_for([_latest_entry("GDRE Tools", sha, name="SomeTool")]),
            _latest_lock_for([_latest_entry("GDRE Tools", sha, env="FORTRESSGD_KEYDOT")]),
            _latest_lock_for([_latest_entry("GDRE Tools", sha, test="tests.test_unpackers.KeyDotTests")]),
            _latest_lock_for([_latest_entry("GDRE Tools", "")]),
        ]
        for lock in bad:
            with self.subTest(lock=lock["tools"][0].get("name")):
                os.environ["FORTRESSGD_UNPACKER_LOCK"] = str(self._write_lock(lock))
                with self.assertRaises(ValueError):
                    tu._active_tool("GDRE Tools")

    def test_force_positive_only_in_latest_mode(self) -> None:
        self.assertFalse(tu._forced())
        os.environ["FORTRESSGD_UNPACKER_FORCE_POSITIVE"] = "1"
        with self.assertRaises(ValueError):
            tu._forced()
        os.environ["FORTRESSGD_UNPACKER_LOCK"] = str(self._write_lock(_latest_lock_for([])))
        self.assertTrue(tu._forced())
        os.environ["FORTRESSGD_UNPACKER_FORCE_POSITIVE"] = "yes"
        with self.assertRaises(ValueError):
            tu._forced()
        os.environ["FORTRESSGD_UNPACKER_FORCE_POSITIVE"] = "0"
        self.assertFalse(tu._forced())

    def test_protection_fell_is_an_assertion(self) -> None:
        # The pinned e2e job fails on it like on any other assertion.
        self.assertTrue(issubclass(tu.ProtectionFell, AssertionError))
        tu._must_hold(True, "unused")
        with self.assertRaises(tu.ProtectionFell):
            tu._must_hold(False, "listed")


# ---------------------------------------------------------------- classification and the runner


class ClassificationTests(unittest.TestCase):
    def test_every_unpacker_test_is_a_control_or_a_known_protection(self) -> None:
        names: list[str] = []
        for t in _pinned()["tools"]:
            if t["test"] == "none":
                continue
            for test in canary.class_tests(t["test"]):
                names.append(test)
                self.assertIn(canary.kind_of(test), ("control", "protection"), test)
        self.assertEqual(sorted(set(canary.PROTECTIONS)), sorted(n for n in set(names) if not n.startswith("test_control_")))
        self.assertEqual(set(canary.PROTECTIONS.values()), set(canary.PROTECTION_ORDER))

    def test_run_case_records_outcomes_and_redacts(self) -> None:
        needle = "ab" * 16

        class Fake(unittest.TestCase):
            def test_control_lists_a_vanilla_pack(self) -> None:
                pass

            def test_recovers_nothing_from_the_derived_key_pack(self) -> None:
                tu._must_hold(False, "GDRE recovered script text:\nkey " + needle.upper() + "\n" + "x" * 10)

            def test_cannot_list_a_dialect_pack(self) -> None:
                self.assertIsNone(1, "FORTRESSGD_DIALECT_PCK is a stock GDPC pack")

            def test_cannot_decompile_nameless_bytecode(self) -> None:
                raise RuntimeError("timeout")

            def test_decompiled_bytecode_holds_no_string_literal(self) -> None:
                self.skipTest("no FORTRESSGD_STRINGS_PCK")

        records = {r["test"]: r for r in canary.run_case(Fake, [needle])}
        self.assertEqual(records["test_control_lists_a_vanilla_pack"]["outcome"], "passed")
        fell = records["test_recovers_nothing_from_the_derived_key_pack"]
        self.assertEqual((fell["outcome"], fell["kind"], fell["protection"]), ("fell", "protection", "derived key"))
        self.assertIn("GDRE recovered script text", fell["output"])
        self.assertNotIn(needle, fell["output"].lower())
        self.assertEqual(records["test_cannot_list_a_dialect_pack"]["outcome"], "failed")
        self.assertEqual(records["test_cannot_decompile_nameless_bytecode"]["outcome"], "error")
        self.assertIn("RuntimeError: timeout", records["test_cannot_decompile_nameless_bytecode"]["output"])
        self.assertEqual(records["test_decompiled_bytecode_holds_no_string_literal"]["outcome"], "skipped")

    def test_project_needles_cover_the_secret_and_derived_keys(self) -> None:
        from fortressgd.core.pack_dialect import dialect_key_for_secret

        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp)
            (proj / ".fortressgd.toml").write_text('schema = 1\ngodot = "4.7.2"\n\n[production]\nkey_epoch = 0\n', encoding="utf-8")
            (proj / ".fortressgd.secret").write_text(SECRET_HEX + "\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {k: v for k, v in os.environ.items() if k != "FORTRESSGD_SECRET"}, clear=True):
                needles = canary.project_needles(proj)
        self.assertIn(SECRET_HEX, needles)
        self.assertIn(SECRET_HEX.upper(), needles)
        key = dialect_key_for_secret(bytes.fromhex(SECRET_HEX), "4.7.2", key_epoch=0).hex()
        self.assertIn(key, needles)


class RedactTests(unittest.TestCase):
    def test_redacts_needles_long_hex_and_base64_keys(self) -> None:
        import base64

        key = bytes(range(32))
        text = "a {0} b {1} c {2} d deadbeef".format("cafe" * 4 + "00" * 8, key.hex().upper(), base64.b64encode(key).decode())
        out = canary.redact(text, ["CAFE" * 4])
        self.assertNotIn("cafe", out.lower())
        self.assertNotIn(key.hex(), out.lower())
        self.assertNotIn(base64.b64encode(key).decode(), out)
        self.assertIn("deadbeef", out)  # short hex is not a key

    def test_trim_keeps_the_message_and_the_tail(self) -> None:
        text = "GDRE listed the pack:\n\n   \n" + "\n".join("line {0}  ".format(i) for i in range(100))
        out = canary.trim(text, lines=5, chars=1000)
        self.assertEqual(out.splitlines(), [
            "GDRE listed the pack:", "[... trimmed ...]", "line 96", "line 97", "line 98", "line 99"])
        self.assertEqual(canary.trim("short\n\nlines"), "short\nlines")
        self.assertEqual(canary.trim(""), "")
        self.assertLessEqual(len(canary.trim("y" * 5000, chars=100)), 100)
        self.assertLessEqual(len(canary.trim("x\n" + "y" * 5000, chars=100)), 100 + len("\n[... trimmed ...]\n"))


# ---------------------------------------------------------------- the latest releases


def _release(slug: str, tag: str, assets: dict[str, str | None]) -> dict:
    return {
        "tag_name": tag,
        "assets": [
            {
                "name": name,
                "browser_download_url": "https://github.com/{0}/releases/download/{1}/{2}".format(slug, tag, name),
                "digest": digest,
            }
            for name, digest in assets.items()
        ],
    }


class ResolveLatestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.out = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, self.out, ignore_errors=True)
        self.blobs = {"gdre": b"gdre zip", "pck": b"pck zip", "keydot": b"MZ keydot"}
        sha = {k: "sha256:" + hashlib.sha256(v).hexdigest() for k, v in self.blobs.items()}
        self.releases = {
            "GDRETools/gdsdecomp": _release("GDRETools/gdsdecomp", "v2.9.0", {
                "GDRE_tools-v2.9.0-linux.zip": sha["gdre"], "GDRE_tools-v2.9.0-windows.zip": None}),
            "DmitriySalnikov/GodotPCKExplorer": _release("DmitriySalnikov/GodotPCKExplorer", "1.7.0", {
                "GodotPCKExplorer_1.7.0_native-console-linux-64.zip": None}),
            "Titoot/KeyDot": _release("Titoot/KeyDot", "v1.1.0", {"keydot.exe": sha["keydot"]}),
        }
        base = "https://github.com/"
        self.downloads = {
            base + "GDRETools/gdsdecomp/releases/download/v2.9.0/GDRE_tools-v2.9.0-linux.zip": self.blobs["gdre"],
            base + "DmitriySalnikov/GodotPCKExplorer/releases/download/1.7.0/"
            "GodotPCKExplorer_1.7.0_native-console-linux-64.zip": self.blobs["pck"],
            base + "Titoot/KeyDot/releases/download/v1.1.0/keydot.exe": self.blobs["keydot"],
        }

    def test_asset_name_follows_the_pinned_pattern(self) -> None:
        tools = {t["name"]: t for t in _pinned()["tools"]}
        self.assertEqual(canary.asset_name_for(tools["GDRE Tools"], "v2.9.0"), "GDRE_tools-v2.9.0-linux.zip")
        self.assertEqual(
            canary.asset_name_for(tools["GodotPCKExplorer"], "1.7.0"),
            "GodotPCKExplorer_1.7.0_native-console-linux-64.zip",
        )
        self.assertEqual(canary.asset_name_for(tools["KeyDot"], "v1.1.0"), "keydot.exe")

    def test_writes_a_latest_lock_with_the_download_sha256(self) -> None:
        client = FakeGitHub(releases=self.releases, downloads=self.downloads)
        lock = canary.resolve_latest(client, self.out)
        self.assertEqual(lock["mode"], "latest")
        tools = {t["name"]: t for t in lock["tools"]}
        self.assertEqual(sorted(tools), ["GDRE Tools", "GodotPCKExplorer", "KeyDot"])  # gdke has no test
        gdre = tools["GDRE Tools"]
        self.assertEqual((gdre["tag"], gdre["version"], gdre["pinned_tag"]), ("v2.9.0", "2.9.0", "v2.7.4"))
        self.assertEqual(gdre["sha256"], hashlib.sha256(self.blobs["gdre"]).hexdigest())
        self.assertIn("published digest", gdre["digest_source"])
        self.assertIn("publishes no digest", tools["GodotPCKExplorer"]["digest_source"])
        self.assertEqual((self.out / "FORTRESSGD_GDRE" / "GDRE_tools-v2.9.0-linux.zip").read_bytes(), self.blobs["gdre"])
        written = json.loads((self.out / canary.LATEST_LOCK_NAME).read_text(encoding="utf-8"))
        self.assertEqual(written, lock)
        # The harness accepts it.
        self.assertEqual(len(tu._latest_lock(self.out / canary.LATEST_LOCK_NAME)["tools"]), 3)
        # The API is asked for the latest release, never a pinned tag.
        gets = [c[1] for c in client.calls if c[0] == "GET"]
        self.assertTrue(all(g.endswith("/releases/latest") for g in gets), gets)

    def test_refuses_a_digest_mismatch(self) -> None:
        self.downloads[next(u for u in self.downloads if "gdsdecomp" in u)] = b"something else"
        with self.assertRaisesRegex(canary.CanaryError, "published digest"):
            canary.resolve_latest(FakeGitHub(releases=self.releases, downloads=self.downloads), self.out)

    def test_refuses_a_missing_asset(self) -> None:
        self.releases["DmitriySalnikov/GodotPCKExplorer"] = _release(
            "DmitriySalnikov/GodotPCKExplorer", "1.7.0", {"GodotPCKExplorer_1.7.0_windows.zip": None})
        with self.assertRaisesRegex(canary.CanaryError, "no asset GodotPCKExplorer_1.7.0_native-console-linux-64.zip"):
            canary.resolve_latest(FakeGitHub(releases=self.releases, downloads=self.downloads), self.out)

    def test_refuses_an_odd_tag_or_a_foreign_url(self) -> None:
        self.releases["Titoot/KeyDot"]["tag_name"] = "v1 ../../x"
        with self.assertRaisesRegex(canary.CanaryError, "unusable tag"):
            canary.resolve_latest(FakeGitHub(releases=self.releases, downloads=self.downloads), self.out)
        self.releases["Titoot/KeyDot"] = _release("Titoot/KeyDot", "v1.1.0", {"keydot.exe": None})
        self.releases["Titoot/KeyDot"]["assets"][0]["browser_download_url"] = "https://example.com/keydot.exe"
        with self.assertRaisesRegex(canary.CanaryError, "not a release download"):
            canary.resolve_latest(FakeGitHub(releases=self.releases, downloads=self.downloads), self.out)


class SelectInputsTests(unittest.TestCase):
    GODOT = ["4.6.2", "4.7.2"]

    def _art(self, name: str, run: int, *, expired=False, branch="main") -> dict:
        return {"name": name, "expired": expired, "workflow_run": {"id": run, "head_branch": branch}}

    def _client(self, extra=()) -> FakeGitHub:
        arts = {
            "canary-inputs-4.6.2": [self._art("canary-inputs-4.6.2", 30), self._art("canary-inputs-4.6.2", 20),
                                    self._art("canary-inputs-4.6.2", 40, expired=True),
                                    self._art("canary-inputs-4.6.2", 50, branch="topic")],
            "canary-inputs-4.7.2": [self._art("canary-inputs-4.7.2", 20), self._art("canary-inputs-4.7.2", 40),
                                    self._art("canary-inputs-4.7.2", 50, branch="topic"),
                                    self._art("canary-inputs-4.7.2", 60)],
        }
        runs = {n: {"path": ".github/workflows/e2e.yml", "head_branch": "main"} for n in (20, 30, 40, 50, 60)}
        runs[30]["path"] = ".github/workflows/ci.yml"
        return FakeGitHub(artifacts=arts, runs=runs)

    def test_newest_run_with_every_godot_version_unexpired_on_main(self) -> None:
        self.assertEqual(canary.select_inputs_run(self._client(), "o/r", self.GODOT), 20)

    def test_a_given_run_must_qualify(self) -> None:
        self.assertEqual(canary.select_inputs_run(self._client(), "o/r", self.GODOT, "20"), 20)
        for bad in ("40", "50", "60", "abc"):
            with self.subTest(run=bad), self.assertRaises(canary.CanaryError):
                canary.select_inputs_run(self._client(), "o/r", self.GODOT, bad)

    def test_no_run_fails(self) -> None:
        with self.assertRaisesRegex(canary.CanaryError, "run the End-to-end workflow"):
            canary.select_inputs_run(FakeGitHub(), "o/r", self.GODOT)

    def test_the_run_must_be_e2e(self) -> None:
        client = self._client()
        client.artifacts["canary-inputs-4.7.2"].append(self._art("canary-inputs-4.7.2", 30))
        with self.assertRaisesRegex(canary.CanaryError, "not an e2e run"):
            canary.select_inputs_run(client, "o/r", self.GODOT)


# ---------------------------------------------------------------- issues


GODOT = ["4.6.2", "4.7.2"]
RUN = "https://github.com/o/r/actions/runs/1"


def _lock(tag="v2.9.0") -> dict:
    tools = []
    for t in _pinned()["tools"]:
        if t["test"] == "none":
            continue
        entry = dict(t)
        entry.update(tag=tag if t["name"] == "GDRE Tools" else t["tag"], sha256="cd" * 32, pinned_tag=t["tag"],
                     release_url=t["repo"] + "/releases/tag/x")
        tools.append(entry)
    return {"schema": 2, "mode": "latest", "tools": tools}


def _records(tool: str, overrides: dict[str, tuple[str, str]] | None = None) -> list[dict]:
    test = next(t["test"] for t in _pinned()["tools"] if t["name"] == tool)
    out = []
    for name in canary.class_tests(test):
        outcome, text = (overrides or {}).get(name, ("passed", ""))
        out.append({"tool": tool, "test": name, "outcome": outcome, "output": text})
    return out


def _results(gdre: dict | None = None, *, godot=GODOT, gdre_godot=None) -> list[dict]:
    out = []
    for g in godot:
        tests = _records("GodotPCKExplorer")
        if gdre_godot is None or g in gdre_godot:
            tests += _records("GDRE Tools", gdre)
        else:
            tests += _records("GDRE Tools")
        out.append({"godot": g, "tests": tests})
        out.append({"godot": g, "tests": _records("KeyDot")})
    return out


FELL = {"test_recovers_nothing_from_the_derived_key_pack": ("fell", "GDRE recovered script text:\nprint(\"FortressGD sample project\")")}


def _bot_issue(number: int, title: str, login: str = BOT, **extra) -> dict:
    issue = {"number": number, "title": title, "body": "", "state": "open", "user": {"login": login}}
    issue.update(extra)
    return issue


class ReportTests(unittest.TestCase):
    def _report(self, client: FakeGitHub, results: list[dict], *, lock=None, forced=False):
        return canary.report(client, "o/r", lock or _lock(), results, GODOT, run_url=RUN, forced=forced)

    def test_clean_run_changes_nothing_when_no_issue_is_open(self) -> None:
        client = FakeGitHub()
        verdicts, actions = self._report(client, _results())
        self.assertTrue(all(v.clean for v in verdicts))
        self.assertEqual(actions, [])
        self.assertEqual([c for c in client.calls if c[0] != "GET"], [])

    def test_recovery_opens_one_issue_then_updates_it(self) -> None:
        client = FakeGitHub()
        verdicts, actions = self._report(client, _results(FELL, gdre_godot=["4.7.2"]))
        title = "Canary: GDRE Tools v2.9.0 recovers the sample export"
        self.assertEqual(client.open_titles(), [title])
        self.assertFalse(next(v for v in verdicts if v.tool == "GDRE Tools").clean)
        body = client.issues[0]["body"]
        self.assertIn("**derived key** fell", body)
        self.assertIn("| derived key | held | **fell** |", body)
        self.assertIn("FortressGD sample project", body)
        self.assertIn("v2.7.4", body)  # the pinned version
        self.assertNotIn("Forced positive", body)
        self.assertEqual(len(actions), 1)
        # Next week, still recovering: the same issue is updated.
        self._report(client, _results(FELL))
        self.assertEqual(client.open_titles(), [title])
        self.assertIn("| derived key | **fell** | **fell** |", client.issues[0]["body"])
        # A newer release still recovers: still one issue, retitled.
        self._report(client, _results(FELL), lock=_lock("v3.0.0"))
        self.assertEqual(client.open_titles(), ["Canary: GDRE Tools v3.0.0 recovers the sample export"])
        self.assertEqual(len(client.issues), 1)

    def test_forced_positive_opens_and_the_next_clean_run_closes(self) -> None:
        # The acceptance criterion of #37: run against a vanilla export, every
        # protection of both tools falls; the next clean run closes the issues.
        fell_all = {
            name: ("fell", "listed res://main.gdc")
            for name in canary.class_tests("tests.test_unpackers.GdreTests") if not name.startswith("test_control_")
        }
        results = _results(fell_all)
        for res in results:
            for rec in res["tests"]:
                if rec["tool"] == "GodotPCKExplorer" and not rec["test"].startswith("test_control_"):
                    rec["outcome"] = "fell"
        client = FakeGitHub()
        self._report(client, results, forced=True)
        self.assertEqual(sorted(client.open_titles()), [
            "Canary: GDRE Tools v2.9.0 recovers the sample export",
            "Canary: GodotPCKExplorer 1.6.0 recovers the sample export",
        ])
        gdre = next(i for i in client.issues if i["title"].startswith("Canary: GDRE"))
        self.assertIn("Forced positive", gdre["body"])
        self.assertIn("derived key, dialect, nameless, strings", gdre["body"])
        verdicts, actions = self._report(client, _results())
        self.assertTrue(all(v.clean for v in verdicts))
        self.assertEqual(client.open_titles(), [])
        self.assertEqual(sorted(i["state_reason"] for i in client.issues), ["completed", "completed"])
        for issue in client.issues:
            self.assertIn(RUN, client.comments[issue["number"]][0])
        self.assertEqual(len([a for a in actions if a.startswith("closed")]), 2)

    def test_control_failure_is_its_own_issue_not_a_recovery(self) -> None:
        open_recovery = _bot_issue(7, "Canary: GDRE Tools v2.8.0 recovers the sample export")
        client = FakeGitHub(issues=[open_recovery])
        broken = {
            "test_control_lists_a_vanilla_pack": ("failed", "GDRE crashed"),
            # Without a working control this proves nothing and must not count.
            "test_recovers_nothing_from_the_derived_key_pack": ("fell", "x"),
        }
        verdicts, _ = self._report(client, _results(broken))
        gdre = next(v for v in verdicts if v.tool == "GDRE Tools")
        self.assertEqual(gdre.fell, [])
        self.assertTrue(gdre.control_failures)
        self.assertEqual(sorted(client.open_titles()), [
            "Canary: GDRE Tools v2.8.0 recovers the sample export",  # untouched
            "Canary: GDRE Tools v2.9.0 cannot read the vanilla export",
        ])
        self.assertEqual(client.issue(7)["body"], "")
        control = next(i for i in client.issues if "cannot read" in i["title"])
        self.assertIn("GDRE crashed", control["body"])
        # Controls pass and every protection holds: both close.
        self._report(client, _results())
        self.assertEqual(client.open_titles(), [])

    def test_errors_or_missing_results_close_nothing(self) -> None:
        gdre = "Canary: GDRE Tools v2.9.0 recovers the sample export"
        keydot = "Canary: KeyDot v1.0.3 recovers the sample export"
        for title, results in (
            (gdre, _results({"test_cannot_list_a_dialect_pack": ("error", "TimeoutExpired")})),
            (gdre, _results({"test_cannot_list_a_dialect_pack": ("skipped", "no FORTRESSGD_DIALECT_PCK")})),
            (gdre, _results({"test_cannot_list_a_dialect_pack": ("failed", "FORTRESSGD_DIALECT_PCK is a stock GDPC pack")})),
            (gdre, _results(godot=["4.7.2"])),
            # The Windows job uploaded nothing: KeyDot is not judged.
            (keydot, [r for r in _results() if not any(t["tool"] == "KeyDot" for t in r["tests"])]),
        ):
            client = FakeGitHub(issues=[_bot_issue(3, title)])
            verdicts, actions = self._report(client, results)
            self.assertEqual(client.open_titles(), [title])
            self.assertFalse(all(v.clean for v in verdicts))
            self.assertEqual([a for a in actions if "recovers" in a], [])

    def test_only_the_bots_issues_are_touched(self) -> None:
        title = "Canary: GDRE Tools v2.9.0 recovers the sample export"
        client = FakeGitHub(issues=[
            _bot_issue(1, title, login="someone"),
            _bot_issue(2, title, pull_request={"url": "x"}),
        ])
        self._report(client, _results())
        self.assertEqual(len(client.open_titles()), 2)
        self._report(client, _results(FELL))
        self.assertEqual(len(client.open_titles()), 3)
        self.assertEqual(client.issue(1)["body"], "")

    def test_result_files_are_untrusted(self) -> None:
        results = _results()
        secret_like = "ef" * 32
        results.append({"godot": "4.7.2", "tests": [
            {"tool": "Evil", "test": "test_recovers_nothing_from_the_derived_key_pack", "outcome": "fell", "output": ""},
            {"tool": "GDRE Tools", "test": "test_made_up", "outcome": "fell", "output": ""},
            {"tool": "GDRE Tools", "test": "test_cannot_list_a_dialect_pack", "outcome": "pwned", "output": ""},
        ]})
        client = FakeGitHub()
        verdicts, _ = self._report(client, results)
        self.assertTrue(all(v.clean for v in verdicts))
        # Output is redacted again before it is posted, and fenced however many
        # backticks it holds. The version in the title comes from the lock.
        fell = {"test_cannot_list_a_dialect_pack": ("fell", "key " + secret_like + "\n```\n@someone ````")}
        results = _results(fell)
        for res in results:
            for rec in res["tests"]:
                rec["tag"] = "v666"
        self._report(client, results)
        body = client.issues[0]["body"]
        self.assertNotIn(secret_like, body)
        self.assertIn("`````text", body)
        self.assertEqual(client.issues[0]["title"], "Canary: GDRE Tools v2.9.0 recovers the sample export")

    def test_summary_names_each_tool(self) -> None:
        client = FakeGitHub()
        verdicts, actions = self._report(client, _results(FELL))
        text = canary.summary(verdicts, actions, forced=False)
        self.assertIn("GDRE Tools v2.9.0 (pinned v2.7.4): **recovers**: derived key", text)
        self.assertIn("GodotPCKExplorer 1.6.0 (pinned 1.6.0): every protection held", text)
        self.assertIn("opened #100", text)


class ReportCliTests(unittest.TestCase):
    def test_report_exits_1_unless_clean_and_writes_the_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "lock.json").write_text(json.dumps(_lock()), encoding="utf-8")
            (tmp / "results").mkdir()
            for i, res in enumerate(_results()):
                (tmp / "results" / "r{0}.json".format(i)).write_text(json.dumps(res), encoding="utf-8")
            argv = ["report", "--repo", "o/r", "--lock", str(tmp / "lock.json"), "--results", str(tmp / "results"),
                    "--godot", "4.6.2,4.7.2", "--run-url", RUN, "--summary", str(tmp / "summary.md")]
            client = FakeGitHub()
            with mock.patch.object(canary, "GitHub", return_value=client), mock.patch("sys.stdout"):
                self.assertEqual(canary.main(argv), 0)
                (tmp / "results" / "r0.json").write_text(json.dumps(_results(FELL)[0]), encoding="utf-8")
                self.assertEqual(canary.main(argv), 1)
            self.assertIn("## Unpacker canary", (tmp / "summary.md").read_text(encoding="utf-8"))
            self.assertEqual(len(client.open_titles()), 1)


# ---------------------------------------------------------------- workflow and docs


def _jobs(text: str) -> dict[str, str]:
    body = text.split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([A-Za-z0-9_-]+):\n", body, flags=re.MULTILINE)
    return dict(zip(parts[1::2], parts[2::2]))


class CanaryWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.wf = (ROOT / ".github" / "workflows" / "canary.yml").read_text(encoding="utf-8")

    def test_triggers(self) -> None:
        self.assertRegex(self.wf, r"(?m)^  schedule:\n    # .*\n    - cron: \"[^\"]+\"")
        self.assertIn("workflow_dispatch:", self.wf)
        self.assertIn("force_positive:", self.wf)
        self.assertIn("FORTRESSGD_UNPACKER_FORCE_POSITIVE=1", self.wf)

    def test_least_privilege(self) -> None:
        self.assertRegex(self.wf, r"(?m)^permissions: \{\}$")
        jobs = _jobs(self.wf)
        self.assertEqual(sorted(jobs), ["keydot", "linux", "prepare", "report"])
        for name, job in jobs.items():
            with self.subTest(job=name):
                self.assertIn("permissions:", job)
                self.assertEqual("issues: write" in job, name == "report")
                self.assertNotIn("contents: write", job)
                self.assertNotIn("FORTRESSGD_SECRET", job)
        # The jobs that run downloaded tools save no cache and get no token in env.
        for name in ("linux", "keydot"):
            self.assertNotIn("actions/cache", jobs[name])
            self.assertNotIn("godot-editor", jobs[name])
            self.assertNotIn("GH_TOKEN", jobs[name])
        self.assertNotIn("tests.canary run", jobs["report"])

    def test_actions_pinned_by_sha(self) -> None:
        for path in ("canary.yml", "e2e.yml"):
            text = (ROOT / ".github" / "workflows" / path).read_text(encoding="utf-8")
            for ref in re.findall(r"uses: (\S+)", text):
                with self.subTest(workflow=path, uses=ref):
                    self.assertTrue(ref.startswith("./") or re.search(r"@[0-9a-f]{40}$", ref), ref)

    def test_e2e_bundles_the_canary_inputs(self) -> None:
        e2e = (ROOT / ".github" / "workflows" / "e2e.yml").read_text(encoding="utf-8")
        job = _jobs(e2e)["canary-inputs"]
        self.assertIn("name: canary-inputs-${{ matrix.godot }}", job)
        self.assertNotIn("permissions:", job)
        for artifact in ("project", "protected-linux", "dialect-pack", "nameless-pack", "strings-pack", "protected-windows"):
            self.assertIn("name: {0}-${{{{ matrix.godot }}}}".format(artifact), job)

    def test_readme_badge_and_docs(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("actions/workflows/canary.yml/badge.svg", readme)
        docs = (ROOT / "docs" / "ci.md").read_text(encoding="utf-8")
        for needle in ("canary.yml", "FORTRESSGD_UNPACKER_LOCK", "FORTRESSGD_UNPACKER_FORCE_POSITIVE",
                       "force_positive", "recovers the sample export", "cannot read the vanilla export"):
            self.assertIn(needle, docs)


if __name__ == "__main__":
    unittest.main()
