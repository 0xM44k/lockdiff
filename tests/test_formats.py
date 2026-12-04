"""pnpm and Yarn Berry. Fixtures were written by pnpm 7.33.5, 8.15.9, 10.34.9, 12.23.0 and Yarn 3.8.7, 4.19.0."""
import io
import json
import os
import re
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

from lockdiff import cli, miniyaml  # noqa: E402
from lockdiff.core import LockError, diff_locks, entry_lines, parse_lock  # noqa: E402

PNPM = ["pnpm-5.4.yaml", "pnpm-6.0.yaml", "pnpm-9.0.yaml", "pnpm-9.0-git-ssh.yaml", "pnpm-9.0-git-https.yaml"]
BERRY = ["berry-yarn3.lock", "berry-yarn4.lock", "berry-yarn4-patch.lock"]


def path(name):
    return os.path.join(ROOT, "tests", "fixtures", name)


def read(name):
    with open(path(name), encoding="utf-8") as fh:
        return fh.read()


def findings(old, new):
    return diff_locks(parse_lock(old), parse_lock(new))["findings"]


def got(old, new):
    return {(f["rule"], f["severity"]) for f in findings(old, new)}


def edit(text, old, new, count=1):
    assert old in text, old
    return text.replace(old, new, count)


class Parsing(unittest.TestCase):
    def test_every_entry_is_read(self):
        for name in PNPM + BERRY[:2]:
            lock = parse_lock(read(name))
            self.assertEqual(len(lock["packages"]), 37, name)

    def test_every_recorded_hash_is_read(self):
        for name in PNPM:
            lock = parse_lock(read(name))
            self.assertEqual(sum(bool(p["integrity"]) for p in lock["packages"].values()),
                             len(re.findall(r"integrity: sha512-", read(name))), name)
        for name in BERRY:
            lock = parse_lock(read(name))
            self.assertEqual(sum(bool(p["integrity"]) for p in lock["packages"].values()),
                             len(re.findall(r"^  checksum: ", read(name), re.M)), name)

    def test_unchanged_file_has_no_findings(self):
        for name in PNPM + BERRY:
            self.assertEqual(findings(read(name), read(name)), [], name)

    def test_every_entry_has_a_report_line(self):
        for name in PNPM + BERRY:
            lines = entry_lines(read(name))
            self.assertEqual([k for k in parse_lock(read(name))["packages"] if k not in lines], [], name)

    def test_aliases_scopes_git_and_directories(self):
        packages = parse_lock(read("pnpm-9.0-git-ssh.yaml"))["packages"]
        self.assertIn("@types/node@20.11.0", packages)
        self.assertIn("left-pad@1.3.0", packages)
        git = packages["is-number@7.0.0"]
        self.assertTrue(git["resolved"].startswith("git+ssh://git@github.com/jonschlinkert/is-number.git#"))
        self.assertTrue(any(p["resolved"] == "file:local-thing" for p in packages.values()))
        berry = parse_lock(read("berry-yarn4.lock"))["packages"]
        self.assertEqual(berry["pad@npm:left-pad@1.3.0"]["name"], "left-pad")
        self.assertFalse(any("workspace:" in k for k in berry))

    def test_windows_line_endings(self):
        for name in ("pnpm-9.0.yaml", "berry-yarn4.lock"):
            text = read(name)
            self.assertEqual(findings(text, text.replace("\n", "\r\n")), [], name)


class AcrossVersions(unittest.TestCase):
    def test_pnpm_format_upgrades_are_quiet(self):
        for old, new in (("pnpm-5.4.yaml", "pnpm-6.0.yaml"), ("pnpm-6.0.yaml", "pnpm-9.0.yaml")):
            self.assertEqual(findings(read(old), read(new)), [], new)

    def test_git_url_spelling_is_not_a_source_change(self):
        self.assertEqual(findings(read("pnpm-9.0-git-ssh.yaml"), read("pnpm-9.0-git-https.yaml")), [])

    def test_yarn_cache_key_change_gives_one_finding(self):
        result = findings(read("berry-yarn3.lock"), read("berry-yarn4.lock"))
        self.assertEqual([(f["rule"], f["severity"]) for f in result], [("LD011", "medium")])
        self.assertIn("14 unchanged-version entries", result[0]["title"])

    def test_patched_copy_beside_the_original_is_quiet(self):
        text = read("berry-yarn4-patch.lock")
        without = "\n\n".join(b for b in text.split("\n\n") if "@patch:" not in b.split("\n")[0])
        self.assertEqual(findings(without, text), [])


class PnpmTampering(unittest.TestCase):
    def setUp(self):
        self.text = read("pnpm-9.0.yaml")
        self.hash = re.search(r"  react@18\.2\.0:\n    resolution: \{integrity: (sha512-[^}]+)\}", self.text).group(1)

    def test_changed_hash(self):
        other = "sha512-" + "A" * 86 + "=="
        self.assertIn(("LD001", "high"), got(self.text, edit(self.text, self.hash, other)))

    def test_removed_hash(self):
        new = edit(self.text, "{integrity: " + self.hash + "}", "{}")
        self.assertIn(("LD006", "medium"), got(self.text, new))

    def test_tarball_pointed_elsewhere(self):
        new = edit(self.text, self.hash + "}", self.hash + ", tarball: https://evil.example/react.tgz}")
        self.assertIn(("LD002", "high"), got(self.text, new))

    def test_git_repository_moved(self):
        text = read("pnpm-9.0-git-ssh.yaml")
        new = edit(text, "repo: git@github.com:jonschlinkert/is-number.git", "repo: git@evil.example:x/is-number.git")
        self.assertIn(("LD002", "high"), got(text, new))

    def test_tarball_for_another_version(self):
        new = edit(self.text, "ms/-/ms-2.1.2.tgz}", "ms/-/ms-0.7.0.tgz}")
        self.assertIn(("LD010", "high"), got(self.text, new))

    def test_alias_repointed(self):
        new = edit(self.text, "version: left-pad@1.3.0", "version: evil-pad@1.3.0")
        self.assertIn(("LD008", "high"), got(self.text, new))

    def test_dependency_replaced_by_a_local_folder_or_url(self):
        for value in ("link:../vendor/react", "file:vendor/react", "https://evil.example/react.tgz"):
            new = edit(self.text, "        version: 18.2.0\n", f"        version: {value}\n")
            self.assertIn(("LD008", "high"), got(self.text, new), value)

    def test_new_install_script(self):
        text = read("pnpm-5.4.yaml")
        new = edit(text, "  /react/18.2.0:\n", "  /react/18.2.0:\n    requiresBuild: true\n")
        self.assertIn("LD003", {rule for rule, _ in got(text, new)})


class BerryTampering(unittest.TestCase):
    def setUp(self):
        self.text = read("berry-yarn4.lock")
        self.block = next(b for b in self.text.split("\n\n") if b.startswith('"react@npm:'))

    def change(self, old, new):
        return edit(self.text, self.block, edit(self.block, old, new))

    def test_changed_checksum(self):
        digest = re.search(r"checksum: 10c0/(\w+)", self.block).group(1)
        self.assertIn(("LD001", "high"), got(self.text, self.change(digest, digest[::-1])))

    def test_removed_checksum(self):
        line = re.search(r"\n  checksum: \S+", self.block).group(0)
        self.assertIn(("LD006", "medium"), got(self.text, self.change(line, "")))

    def test_checksum_of_a_platform_package_may_come_and_go(self):
        text = read("berry-yarn4-patch.lock")
        block = next(b for b in text.split("\n\n") if b.startswith('"fsevents@npm:'))
        line = re.search(r"\n  checksum: \S+", block).group(0)
        self.assertIn("conditions:", block)
        self.assertEqual(findings(text, edit(text, block, block.replace(line, ""))), [])

    def test_one_checksum_hidden_behind_another_cache_key(self):
        digest = re.search(r"checksum: 10c0/(\w+)", self.block).group(1)
        new = self.change("10c0/" + digest, "99/" + digest[::-1])
        self.assertIn(("LD011", "medium"), got(self.text, new))

    def test_resolution_replaced_by_a_local_folder(self):
        for protocol in ("portal:./vendor/react", "link:./vendor/react", "workspace:vendor/react"):
            new = self.change('resolution: "react@npm:18.2.0"', f'resolution: "react@{protocol}"')
            self.assertIn(("LD002", "high"), got(self.text, new), protocol)

    def test_resolution_names_another_package(self):
        new = self.change('resolution: "react@npm:18.2.0"', 'resolution: "evil-react@npm:18.2.0"')
        self.assertIn(("LD008", "high"), got(self.text, new))

    def test_resolution_moved_to_a_url(self):
        new = self.change('resolution: "react@npm:18.2.0"', 'resolution: "react@https://evil.example/react.tgz"')
        self.assertIn(("LD002", "high"), got(self.text, new))

    def test_unpinned_git_resolution(self):
        new = self.change('resolution: "react@npm:18.2.0"', 'resolution: "react@https://github.com/o/react.git#main"')
        self.assertIn("LD005", {rule for rule, _ in got(self.text, new)})


class Reader(unittest.TestCase):
    def refused(self, body):
        with self.assertRaises(LockError):
            parse_lock("lockfileVersion: '9.0'\npackages:\n" + body)

    def test_constructs_that_readers_disagree_on_are_refused(self):
        for body in ("  a@1.0.0: &x\n    resolution: {}\n", "  a@1.0.0: *x\n", "  a@1.0.0:\n    <<: {name: b}\n",
                     "  a@1.0.0:\n    name: a\n    name: b\n", "  a@1.0.0:\n    resolution: {x: 1, x: 2}\n",
                     "  a@1.0.0:\n\tname: a\n", "  # note\u2028  a@1.0.0: {}\n", "  a@1.0.0:\n    name: a # b\n",
                     "  a@1.0.0:\n    resolution : {}\n", "  a@1.0.0:\n    resolution: {a: b} extra\n"):
            with self.subTest(body=body):
                self.refused(body)

    def test_broken_flow_list_ends(self):
        """This input once made the reader loop for ever."""
        started = time.time()
        self.refused("  a@1.0.0:\n    os: [fr}eebsd]\n")
        self.assertLess(time.time() - started, 2)

    def test_deep_nesting_is_refused(self):
        self.refused("  a: " + "[" * 5000 + "\n")
        self.refused("".join(" " * i + "k:\n" for i in range(2, 300)))

    def test_block_text(self):
        doc = miniyaml.load_all("a:\n  b: |-\n    one\n      two\n\n    three\n  c: >-\n    four\n    five\n")[0]
        self.assertEqual(doc, {"a": {"b": "one\n  two\n\nthree", "c": "four five"}})

    def test_unsupported_pnpm_version(self):
        with self.assertRaises(LockError) as e:
            parse_lock("lockfileVersion: '10.0'\n")
        self.assertIn("10.0", str(e.exception))


class CommandLine(unittest.TestCase):
    def test_sarif_points_at_the_changed_entry(self):
        old = read("pnpm-9.0.yaml")
        digest = re.search(r"  react@18\.2\.0:\n    resolution: \{integrity: (sha512-[^}]+)\}", old).group(1)
        new = edit(old, digest, "sha512-" + "B" * 86 + "==")
        with tempfile.TemporaryDirectory() as folder:
            files = []
            for name, text in (("old.yaml", old), ("pnpm-lock.yaml", new)):
                files.append(os.path.join(folder, name))
                with open(files[-1], "w", encoding="utf-8") as fh:
                    fh.write(text)
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                code = cli.main(files + ["--format", "sarif", "--fail-on", "high"])
        self.assertEqual(code, 1)
        region = json.loads(out.getvalue())["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
        self.assertEqual(new.split("\n")[region["startLine"] - 1], "  react@18.2.0:")


if __name__ == "__main__":
    unittest.main()
