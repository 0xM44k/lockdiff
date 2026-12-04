"""pnpm overrides and patches (real pnpm output), and the opt-in --online checks.

No test here touches the network: the registry is replaced by a stub.
"""
import contextlib, datetime, io, json, os, subprocess, sys, tempfile, unittest, urllib.error, urllib.request
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "src")
sys.path.insert(0, SRC)
from lockdiff import online
from lockdiff.cli import main
from lockdiff.core import LockError, _override_risk, _override_target, diff_locks, entry_lines, parse_lock


def path(name):
    return os.path.join(HERE, "fixtures", name)


def read(name):
    with open(path(name), encoding="utf-8") as fh:
        return fh.read()


def settings(old, new):
    result = diff_locks(parse_lock(old, "old"), parse_lock(new, "new"))
    return sorted((f["rule"], f["severity"], f["path"]) for f in result["findings"] if f["rule"] in ("LD012", "LD013"))


class PnpmSettings(unittest.TestCase):
    FILES = ("pnpm-5.4-patched.yaml", "pnpm-6.0-patched.yaml", "pnpm-9.0-patched.yaml", "pnpm-9.0-patched-pnpm12.yaml")

    def test_every_layout_pnpm_writes_is_read(self):
        for name in self.FILES:
            parsed = parse_lock(read(name), name)
            self.assertEqual(parsed["overrides"], {"is-number": "7.0.0", "is-odd>is-number": "6.0.0"}, name)
            self.assertEqual(list(parsed["patches"]), ["is-odd@3.0.1"], name)
            patch = parsed["patches"]["is-odd@3.0.1"]
            self.assertGreaterEqual(len(patch["hash"]), 26, name)
            self.assertEqual(patch["path"], "" if "pnpm12" in name else "patches/is-odd@3.0.1.patch", name)

    def test_unchanged_files_are_quiet(self):
        for name in self.FILES:
            self.assertEqual(settings(read(name), read(name)), [], name)

    def test_changes_made_by_pnpm_itself(self):
        for old, new in (("pnpm-9.0-patched.yaml", "pnpm-9.0-patched-changed.yaml"),
                         ("pnpm-9.0-patched-pnpm12.yaml", "pnpm-9.0-patched-pnpm12-changed.yaml")):
            self.assertEqual(settings(read(old), read(new)), [
                ("LD012", "high", "overrides > is-number"),
                ("LD012", "low", "overrides > is-odd>is-number"),
                ("LD012", "medium", "overrides > left-pad"),
                ("LD013", "medium", "patchedDependencies > is-odd@3.0.1")], new)

    def test_a_patch_appearing_and_disappearing(self):
        self.assertIn(("LD013", "medium", "patchedDependencies > is-odd@3.0.1"), settings(read("pnpm-9.0.yaml"), read("pnpm-9.0-patched.yaml")))
        self.assertIn(("LD013", "low", "patchedDependencies > is-odd@3.0.1"), settings(read("pnpm-9.0-patched.yaml"), read("pnpm-9.0.yaml")))

    def test_a_pnpm_upgrade_that_rewrites_the_fingerprint_is_low(self):
        self.assertEqual(settings(read("pnpm-9.0-patched.yaml"), read("pnpm-9.0-patched-pnpm12.yaml")),
                         [("LD013", "low", "patchedDependencies > is-odd@3.0.1")])
        self.assertEqual(settings(read("pnpm-6.0-patched.yaml"), read("pnpm-9.0-patched.yaml")), [])

    def test_report_lines_point_at_the_setting(self):
        text = read("pnpm-9.0-patched.yaml")
        lines, rows = entry_lines(text), text.splitlines()
        self.assertIn("is-odd>is-number", rows[lines["overrides > is-odd>is-number"] - 1])
        self.assertIn("is-odd@3.0.1", rows[lines["patchedDependencies > is-odd@3.0.1"] - 1])

    def test_override_keys(self):
        for key, target in (("a", "a"), ("a>b", "b"), ("a@>=1>b", "b"), ("b@<2", "b"), ("@s/a@1>@s/b@^2", "@s/b"),
                            ("a@>=1 <3", "a")):
            self.assertEqual(_override_target(key), target, key)

    def test_override_risk(self):
        high = ("npm:other@1.0.0", "npm:@s/other", "https://example.test/x.tgz", "git+ssh://git@example.test/a/b.git",
                "github:a/b", "someone/fork#main")
        medium = ("1.2.3", "^2", ">=1 <3", "npm:pkg@^1", "file:../pkg", "./vendor/pkg", "workspace:*", "$pkg", "catalog:")
        for spec in high:
            self.assertEqual(_override_risk("pkg", spec)[0], "high", spec)
        for spec in medium:
            self.assertEqual(_override_risk("pkg", spec)[0], "medium", spec)
        self.assertEqual(_override_risk("pkg", "-")[0], "low")

    def test_damaged_settings_are_refused(self):
        text = read("pnpm-9.0-patched.yaml")
        for old, new in (("  is-number: 7.0.0", "  is-number:\n    deep: 1"), ("    hash: ", "    nothash: ")):
            with self.assertRaises(LockError):
                parse_lock(text.replace(old, new, 1), "bad")

    def test_a_change_of_package_manager_is_not_a_settings_change(self):
        npm = '{"lockfileVersion": 3, "packages": {}}'
        self.assertEqual(settings(npm, read("pnpm-9.0-patched.yaml")), [])


NOW = datetime.datetime(2026, 11, 30, tzinfo=datetime.timezone.utc)


def lock(*packages):
    entries = {}
    for name, version, *url in packages:
        resolved = url[0] if url else f"https://registry.npmjs.org/{name}/-/{name.split('/')[-1]}-{version}.tgz"
        entries[f"node_modules/{name}"] = {"version": version, "resolved": resolved, "integrity": "sha512-AAAA"}
    return json.dumps({"lockfileVersion": 3, "packages": entries})


class Registry:
    """Stands in for registry.npmjs.org and records what was sent."""

    def __init__(self, times=None, advisories=None, dist=None):
        self.times, self.advisories, self.calls = times or {}, advisories or {}, []
        self.dist = dist or {}          # {(name, version): the "dist" object the registry shows}

    def __call__(self, url, body=None):
        self.calls.append((url, body))
        if body is not None:
            return {name: found for name, versions in body.items()
                    for (n, v), found in self.advisories.items() if n == name and versions == [v]}
        name = url[len(online.REGISTRY) + 1:].replace("%2F", "/")
        if name not in self.times:
            return None
        return {"versions": {v: ({"dist": self.dist[(name, v)]} if (name, v) in self.dist else {}) for v in self.times[name]},
                "time": dict(self.times[name])}


def run(old, new, registry, **options):
    found, notes = online.check(parse_lock(old, "old"), parse_lock(new, "new"), get=registry, now=NOW, **options)
    return sorted((f["rule"], f["severity"], f["package"]) for f in found), found, notes


class Online(unittest.TestCase):
    OLD = lock(("kept", "1.0.0"))

    def test_age(self):
        registry = Registry(times={"fresh": {"2.0.0": "2026-11-28T10:00:00.000Z"}, "old": {"1.0.0": "2020-01-01T00:00:00.000Z"},
                                   "nodate": {"1.0.0": None}})
        new = lock(("kept", "1.0.0"), ("fresh", "2.0.0"), ("old", "1.0.0"), ("nodate", "1.0.0"), ("gone", "9.9.9"))
        got, found, _ = run(self.OLD, new, registry)
        self.assertEqual(got, [("LD014", "low", "nodate"), ("LD014", "medium", "fresh"), ("LD016", "medium", "gone")])
        self.assertIn("1 day ago", [f["title"] for f in found if f["package"] == "fresh"][0])
        self.assertNotIn("LD014", [g[0] for g in run(self.OLD, lock(("fresh", "2.0.0")), registry, min_age_days=0)[0]])
        self.assertEqual(run(self.OLD, lock(("old", "1.0.0")), registry, min_age_days=10000)[0], [("LD014", "medium", "old")])

    def test_advisories(self):
        times = {n: {v: "2020-01-01T00:00:00.000Z"} for n, v in (("bad", "0.1.1"), ("weak", "1.0.0"), ("odd", "1.0.0"))}
        advisory = lambda severity, **more: {"severity": severity, "title": f"{severity} issue", "url": "https://github.com/advisories/x", **more}
        registry = Registry(times=times, advisories={("bad", "0.1.1"): [advisory("moderate", cwe=["CWE-506"])],
                                                     ("weak", "1.0.0"): [advisory("low"), advisory("critical")],
                                                     ("odd", "1.0.0"): [advisory("surprising", cwe="CWE-506")]})
        got, found, _ = run(self.OLD, lock(("bad", "0.1.1"), ("weak", "1.0.0"), ("odd", "1.0.0")), registry)
        self.assertEqual(got, [("LD015", "high", "bad"), ("LD015", "high", "weak"), ("LD015", "medium", "odd")])
        titles = {f["package"]: f["title"] for f in found}
        self.assertIn("malicious", titles["bad"])
        self.assertEqual(titles["weak"], "2 known advisories for this release")
        self.assertTrue([f for f in found if f["package"] == "weak"][0]["detail"].startswith("critical issue"))

    def test_only_new_public_releases_are_sent(self):
        new = lock(("kept", "1.0.0"), ("@corp/secret", "1.0.0", "https://npm.corp.example/@corp/secret/-/secret-1.0.0.tgz"),
                   ("fork", "1.0.0", "git+ssh://git@example.test/a/b.git#" + "a" * 40), ("local", "1.0.0", "file:../local"),
                   ("@mine/lib", "1.0.0"), ("../etc", "1.0.0"), ("wild", "latest"), ("ok", "2.0.0"))
        registry = Registry(times={"ok": {"2.0.0": "2020-01-01T00:00:00.000Z"}})
        got, _, notes = run(self.OLD, new, registry, skip=["@mine/*"])
        self.assertEqual(got, [])
        sent = json.dumps(registry.calls)
        for private in ("corp", "fork", "local", "mine", "etc", "wild", "kept"):
            self.assertNotIn(private, sent)
        self.assertIn("1 new release.", notes[0])
        self.assertIn("skipped 6", notes[1])

    def test_pnpm_lockfiles_send_their_releases(self):
        wanted, _ = online.introduced(parse_lock('{"lockfileVersion": 3, "packages": {}}', "a"), parse_lock(read("pnpm-9.0-patched.yaml"), "b"))
        self.assertEqual(sorted(wanted), [("is-number", "6.0.0"), ("is-odd", "3.0.1"), ("left-pad", "1.3.0")])

    def test_each_advisory_request_names_a_package_once(self):
        registry = Registry()
        new = parse_lock(json.dumps({"lockfileVersion": 3, "packages": {
            "node_modules/a": {"version": "1.0.0"}, "node_modules/b/node_modules/a": {"version": "2.0.0"},
            "node_modules/b": {"version": "1.0.0"}}}), "new")
        online.check(parse_lock(self.OLD, "old"), new, get=registry, now=NOW)
        bodies = [body for _, body in registry.calls if body]
        self.assertEqual(bodies, [{"a": ["1.0.0"], "b": ["1.0.0"]}, {"a": ["2.0.0"]}])

    def test_strange_answers_do_not_crash(self):
        for document in ([], {"versions": []}, {"versions": {"1.0.0": {}}, "time": "x"}, {"versions": {"1.0.0": {}}, "time": {"1.0.0": 5}}):
            get = lambda url, body=None, d=document: {"x": "y"} if body else d
            online.check(parse_lock(self.OLD, "old"), parse_lock(lock(("x", "1.0.0")), "new"), get=get, now=NOW)
        with self.assertRaises(LockError):
            online.check(parse_lock(self.OLD, "old"), parse_lock(lock(("x", "1.0.0")), "new"), get=lambda u, body=None: [], now=NOW)

    def test_redirects_to_another_server_are_refused(self):
        handler = online._OneHost()
        request = urllib.request.Request(online.REGISTRY + "/x")
        for target in ("https://elsewhere.example/x", "http://registry.npmjs.org/x"):
            with self.assertRaises(urllib.error.HTTPError):
                handler.redirect_request(request, None, 302, "Found", {}, target)


class CommandLine(unittest.TestCase):
    def files(self, folder):
        paths = []
        for name, text in (("old.json", lock(("kept", "1.0.0"))), ("new.json", lock(("kept", "1.0.0"), ("bad", "0.1.1")))):
            paths.append(os.path.join(folder, name))
            with open(paths[-1], "w", encoding="utf-8") as fh:
                fh.write(text)
        return paths

    def call(self, args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(args)
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def test_the_default_run_never_opens_a_connection(self):
        with tempfile.TemporaryDirectory() as folder:
            old, new = self.files(folder)
            script = ("import socket, sys\n"
                      "def refuse(*a, **k): raise AssertionError('network used')\n"
                      "socket.socket.connect = socket.create_connection = socket.getaddrinfo = refuse\n"
                      "from lockdiff.cli import main\n"
                      "code = main(sys.argv[1:])\n"
                      "assert 'lockdiff.online' not in sys.modules and 'urllib.request' not in sys.modules\n"
                      "sys.exit(code)\n")
            done = subprocess.run([sys.executable, "-c", script, old, new], capture_output=True, text=True,
                                  env=dict(os.environ, PYTHONPATH=SRC))
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("1 added", done.stdout)

    def test_online_findings_join_the_report_and_gate(self):
        registry = Registry(times={"bad": {"0.1.1": "2018-01-01T00:00:00.000Z"}},
                            advisories={("bad", "0.1.1"): [{"severity": "critical", "title": "Malicious Package", "cwe": ["CWE-506"], "url": "u"}]})
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(online, "fetch", registry):
            old, new = self.files(folder)
            code, out, _ = self.call([old, new, "--online", "--fail-on", "high", "--format", "json"])
            report = json.loads(out)
            self.assertEqual(code, 1)
            self.assertEqual([f["rule"] for f in report["findings"] if f["severity"] == "high"], ["LD015"])
            self.assertEqual(report["summary"]["findings"], len(report["findings"]))
            self.assertIn("registry.npmjs.org", report["scope"])
            code, out, _ = self.call([old, new, "--online", "--format", "markdown"])
            self.assertIn("asked registry.npmjs.org about 1 new release", out)
            code, out, _ = self.call([old, new, "--online", "--format", "sarif"])
            self.assertIn("KnownAdvisory", out)

    def test_a_failed_check_is_an_error_not_a_pass(self):
        def down(url, body=None):
            raise LockError("online check: could not read the registry")
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(online, "fetch", down):
            old, new = self.files(folder)
            code, out, err = self.call([old, new, "--online"])
            self.assertEqual((code, out), (2, ""))
            self.assertIn("could not read", err)

    def test_online_options_need_online(self):
        for extra in (["--min-age-days", "3"], ["--online-skip", "x"], ["--online", "--min-age-days", "-1"]):
            self.assertEqual(self.call(["a", "b", *extra])[0], 2, extra)


if __name__ == "__main__":
    unittest.main()


class RegistryHash(unittest.TestCase):
    """--online: the hash in the lockfile against the one the registry publishes."""
    OLD = lock(("kept", "1.0.0"))
    WHEN = {"p": {"1.0.0": "2020-01-01T00:00:00.000Z"}}

    def lockfile(self, **integrity):
        entries = {"node_modules/p": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/p/-/p-1.0.0.tgz", **integrity}}
        return json.dumps({"lockfileVersion": 3, "packages": entries})

    def test_matching_hashes_are_quiet_and_counted(self):
        registry = Registry(times=self.WHEN, dist={("p", "1.0.0"): {"integrity": "sha512-AAAA", "shasum": "00" * 20}})
        got, _, notes = run(self.OLD, self.lockfile(integrity="sha512-AAAA"), registry)
        self.assertEqual(got, [])
        self.assertIn("compared 1 hash with", notes[-1])

    def test_a_different_hash_is_high(self):
        registry = Registry(times=self.WHEN, dist={("p", "1.0.0"): {"integrity": "sha512-BBBB"}})
        got, found, _ = run(self.OLD, self.lockfile(integrity="sha512-AAAA"), registry)
        self.assertEqual(got, [("LD018", "high", "p")])
        self.assertIn("sha512-AAAA", found[0]["detail"])
        self.assertIn("sha512-BBBB", found[0]["detail"])

    def test_sha1_is_compared_with_the_registry_shasum(self):
        digest = "a" * 40
        good = "sha1-" + __import__("base64").b64encode(bytes.fromhex(digest)).decode()
        bad = "sha1-" + __import__("base64").b64encode(bytes.fromhex("b" * 40)).decode()
        registry = Registry(times=self.WHEN, dist={("p", "1.0.0"): {"shasum": digest.upper()}})
        self.assertEqual(run(self.OLD, self.lockfile(integrity=good), registry)[0], [])
        self.assertEqual(run(self.OLD, self.lockfile(integrity=bad), registry)[0], [("LD018", "high", "p")])

    def test_a_hash_the_registry_does_not_list_cannot_be_compared(self):
        registry = Registry(times=self.WHEN, dist={("p", "1.0.0"): {"shasum": "00" * 20}})       # an old release: SHA-1 only
        got, _, notes = run(self.OLD, self.lockfile(integrity="sha512-AAAA"), registry)
        self.assertEqual(got, [])
        self.assertIn("1 could not be compared", notes[-1])

    def test_a_release_the_registry_has_no_hashes_for_is_not_called_a_mismatch(self):
        registry = Registry(times=self.WHEN)
        got, _, notes = run(self.OLD, self.lockfile(integrity="sha512-AAAA"), registry)
        self.assertEqual(got, [])
        self.assertIn("1 could not be compared", notes[-1])

    def test_junk_from_the_registry_is_ignored(self):
        for dist in ({"integrity": 5, "shasum": ["x"]}, {"integrity": "nonsense", "shasum": "zz"}, "text", None, {"integrity": ""}):
            registry = Registry(times=self.WHEN, dist={("p", "1.0.0"): dist})
            self.assertEqual(run(self.OLD, self.lockfile(integrity="sha512-AAAA"), registry)[0], [])

    def test_a_release_with_no_recorded_hash_is_left_to_ld006(self):
        registry = Registry(times=self.WHEN, dist={("p", "1.0.0"): {"integrity": "sha512-BBBB"}})
        self.assertEqual([r for r in run(self.OLD, self.lockfile(), registry)[0] if r[0] == "LD018"], [])

    def test_yarn_classic_sha1_fragment_is_compared_too(self):
        digest = "c" * 40
        yarn = f'''# yarn lockfile v1


p@^1.0.0:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/p/-/p-1.0.0.tgz#{digest}"
'''
        ok = Registry(times=self.WHEN, dist={("p", "1.0.0"): {"shasum": digest}})
        bad = Registry(times=self.WHEN, dist={("p", "1.0.0"): {"shasum": "d" * 40}})
        self.assertEqual(run(self.OLD, yarn, ok)[0], [])
        self.assertEqual(run(self.OLD, yarn, bad)[0], [("LD018", "high", "p")])


class PnpmHook(unittest.TestCase):
    """pnpmfileChecksum, from lockfiles written by pnpm 9, 10 and 12 with a real .pnpmfile.cjs."""

    def hook(self, old, new):
        result = diff_locks(parse_lock(read(old), "old"), parse_lock(read(new), "new"))
        return [(f["rule"], f["severity"], f["title"]) for f in result["findings"]]

    def test_every_pnpm_version_agrees(self):
        for v in ("9", "10", "12"):
            self.assertEqual(self.hook(f"pnpm-{v}-nohook.yaml", f"pnpm-{v}-hook.yaml"), [("LD017", "high", "New install-time hook")], v)
            self.assertEqual(self.hook(f"pnpm-{v}-hook.yaml", f"pnpm-{v}-hook-edited.yaml"), [("LD017", "high", "Install-time hook changed")], v)
            self.assertEqual(self.hook(f"pnpm-{v}-hook.yaml", f"pnpm-{v}-nohook.yaml"), [("LD017", "low", "Install-time hook removed")], v)
            self.assertEqual(self.hook(f"pnpm-{v}-hook.yaml", f"pnpm-{v}-hook.yaml"), [], v)

    def test_a_pnpm_upgrade_alone_is_low(self):
        self.assertEqual(self.hook("pnpm-9-hook.yaml", "pnpm-10-hook.yaml"),
                         [("LD017", "low", "Hook fingerprint is written differently and cannot be compared")])
        self.assertEqual(self.hook("pnpm-10-hook.yaml", "pnpm-12-hook.yaml"), [])

    def test_the_sarif_location_is_the_checksum_line(self):
        text = read("pnpm-10-hook.yaml")
        lines = entry_lines(text)
        self.assertEqual(text.splitlines()[lines["pnpmfileChecksum"] - 1].split(":")[0], "pnpmfileChecksum")

    def test_other_package_managers_have_no_hook(self):
        self.assertEqual(self.hook("pnpm-10-hook.yaml", "pnpm-10-hook.yaml"), [])
        npm = '{"lockfileVersion": 3, "packages": {}}'
        result = diff_locks(parse_lock(npm, "o"), parse_lock(npm, "n"))
        self.assertEqual([f for f in result["findings"] if f["rule"] == "LD017"], [])

    def test_a_checksum_that_is_not_text_is_refused(self):
        with self.assertRaises(LockError):
            parse_lock(read("pnpm-10-hook.yaml").replace("pnpmfileChecksum: sha256-", "pnpmfileChecksum: [sha256-", 1) , "bad")
