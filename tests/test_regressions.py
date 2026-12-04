"""Regression tests for faults found by review in 0.3.1."""
import json, os, subprocess, sys, tempfile, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from lockdiff.cli import git_show, to_markdown, to_sarif, to_text
from lockdiff.core import diff_locks, entry_lines, parse_lock

A = "sha512-" + "A" * 86 + "=="
B = "sha512-" + "B" * 86 + "=="
URL = "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"


def entry(version="4.17.21", integrity=A, resolved=URL):
    return {"version": version, "integrity": integrity, "resolved": resolved}


def npm_text(packages):
    return json.dumps({"lockfileVersion": 3, "packages": packages}, indent=2)


def npm(packages):
    return parse_lock(npm_text(packages))


def yarn(header, integrity):
    return parse_lock(f'# yarn lockfile v1\n\n{header}:\n  version "4.17.21"\n  resolved "{URL}"\n  integrity {integrity}\n')


def found(old, new):
    return [(f["rule"], f["severity"]) for f in diff_locks(old, new)["findings"]]


class SameReleaseElsewhere(unittest.TestCase):
    def test_moved_entry_with_a_new_hash(self):
        old = npm({"node_modules/a/node_modules/lodash": entry()})
        self.assertIn(("LD001", "high"), found(old, npm({"node_modules/lodash": entry(integrity=B)})))

    def test_moved_entry_with_the_same_hash_is_quiet(self):
        old = npm({"node_modules/a/node_modules/lodash": entry()})
        self.assertEqual(found(old, npm({"node_modules/lodash": entry()})), [])

    def test_yarn_entry_renamed_by_a_new_range(self):
        self.assertIn(("LD001", "high"), found(yarn("lodash@^4.17.0", A), yarn("lodash@^4.0.0, lodash@^4.17.0", B)))

    def test_any_matching_old_copy_is_enough(self):
        old = npm({"node_modules/lodash": entry(), "node_modules/x/node_modules/lodash": entry(integrity=B)})
        self.assertEqual(found(old, npm({"node_modules/y/node_modules/lodash": entry(integrity=B)})), [])

    def test_a_different_algorithm_cannot_be_compared(self):
        old = npm({"node_modules/a/node_modules/lodash": entry(integrity="sha1-" + "C" * 27 + "=")})
        self.assertNotIn(("LD001", "high"), found(old, npm({"node_modules/lodash": entry()})))

    def test_upgrade_into_a_release_seen_elsewhere(self):
        old = npm({"node_modules/lodash": entry("4.0.0", B), "node_modules/a/node_modules/lodash": entry()})
        new = npm({"node_modules/lodash": entry(integrity=B)})
        self.assertIn(("LD001", "high"), found(old, new))


class Sources(unittest.TestCase):
    def test_unrecognised_integrity_on_a_new_package(self):
        self.assertIn(("LD004", "medium"), found(npm({}), npm({"node_modules/lodash": entry(integrity="md5-abc==")})))

    def test_downgrade_to_an_unrecognised_hash(self):
        got = found(npm({"node_modules/lodash": entry()}), npm({"node_modules/lodash": entry(integrity="md5-abc==")}))
        self.assertEqual([g for g in got if g[0] == "LD004"], [("LD004", "medium")])

    def test_ftp(self):
        new = npm({"node_modules/lodash": entry(resolved="ftp://evil.example/lodash.tgz")})
        self.assertEqual(sorted(found(npm({}), new)), [("LD002", "medium"), ("LD005", "high")])

    def test_unparseable_url_is_a_finding_not_a_crash(self):
        new = npm({"node_modules/lodash": entry(resolved="https://[bad/lodash.tgz")})
        self.assertIn(("LD002", "high"), found(npm({}), new))

    def test_move_to_a_github_shorthand_names_the_source(self):
        new = npm({"node_modules/lodash": entry(integrity=None, resolved="github:evil/lodash")})
        titles = [f["title"] for f in diff_locks(npm({"node_modules/lodash": entry()}), new)["findings"]]
        self.assertIn("Download source changed from registry.npmjs.org to github:evil/lodash", titles)


class Output(unittest.TestCase):
    HOSTILE = "node_modules/a|b`\n| high | LD000 | x | injected\x1b[2K"

    def result(self):
        return diff_locks(npm({}), npm({self.HOSTILE: entry(resolved="https://evil.example/x.tgz")}))

    def test_markdown_keeps_one_row_per_finding(self):
        rows = [l for l in to_markdown(self.result()).splitlines() if l.startswith("|")]
        self.assertEqual(len(rows), 2 + len(self.result()["findings"]))
        for row in rows:
            self.assertEqual(row.replace("\\|", "").count("|"), 5, row)

    def test_text_has_no_control_characters(self):
        self.assertNotIn("\x1b", to_text(self.result()))

    def test_sarif_rules_are_fixed_and_results_have_lines(self):
        text = npm_text({"node_modules/a": entry(resolved="http://registry.npmjs.org/a/-/a-1.tgz"),
                         "node_modules/b": entry(resolved="git+https://x.example/y.git")})
        result = diff_locks(npm({}), parse_lock(text))
        run = json.loads(to_sarif(result, "package-lock.json", entry_lines(text)))["runs"][0]
        self.assertIn("UnsafeFetch", [r["name"] for r in run["tool"]["driver"]["rules"]])
        lines = text.splitlines()
        for item in run["results"]:
            location = item["locations"][0]["physicalLocation"]
            self.assertIn("node_modules/", lines[location["region"]["startLine"] - 1])
            self.assertEqual(run["tool"]["driver"]["rules"][item["ruleIndex"]]["id"], item["ruleId"])

    def test_yarn_entry_lines(self):
        text = '# yarn lockfile v1\n\n"a@^1", a@^1.2:\n  version "1.2.0"\n'
        self.assertEqual(entry_lines(text), {"a@^1": 3, "a@^1.2": 3})


class Git(unittest.TestCase):
    def test_absolute_path(self):
        folder = tempfile.mkdtemp()
        path = os.path.join(folder, "package-lock.json")
        with open(path, "w") as fh:
            fh.write(npm_text({}))
        git = ["git", "-C", folder, "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "x"]):
            subprocess.run(git + args, check=True, capture_output=True)
        self.assertEqual(git_show("HEAD", path), npm_text({}))


if __name__ == "__main__":
    unittest.main()


class RealHistoryRegressions(unittest.TestCase):
    """Cases taken from lockfiles in real project history (npm 5 and 6)."""

    def test_bundled_dependency_with_resolved_false(self):
        text = json.dumps({"lockfileVersion": 1, "dependencies": {
            "a": {"version": "1.0.0", "resolved": URL, "integrity": A,
                  "dependencies": {"b": {"version": "2.0.0", "resolved": False, "bundled": True}}}}})
        lock = parse_lock(text)
        self.assertEqual(len(lock), 2)
        self.assertEqual(found(lock, lock), [])

    def old_http(self, resolved):
        return npm({"node_modules/lodash": entry(resolved=resolved)})

    def test_default_registry_over_http_with_a_hash_is_medium(self):
        http = URL.replace("https://", "http://")
        self.assertEqual(found(npm({}), self.old_http(http)), [("LD005", "medium")])

    def test_http_without_a_hash_stays_high(self):
        http = URL.replace("https://", "http://")
        new = npm({"node_modules/lodash": {"version": "4.17.21", "resolved": http}})
        self.assertIn(("LD005", "high"), found(npm({}), new))

    def test_other_host_over_http_stays_high(self):
        self.assertIn(("LD005", "high"), found(npm({}), self.old_http("http://example.com/lodash-4.17.21.tgz")))

    def test_downgrade_from_https_to_http_in_an_existing_entry_stays_high(self):
        old = self.old_http(URL)
        new = self.old_http(URL.replace("https://", "http://"))
        self.assertIn(("LD005", "high"), found(old, new))
