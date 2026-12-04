"""Cases taken from comparing 1,811 pairs of real lockfiles (0.5.0).

Each has the shape of a change found in the history of a public project:
false alarms that must stay quiet, beside the tampering that must still fail.
"""
import base64, json, os, re, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from lockdiff.core import diff_locks, parse_lock

A = "sha512-" + "A" * 86 + "=="
B = "sha512-" + "B" * 86 + "=="
HEX = "2a02643368de80916162be70865c97774f3adbd9"
S = "sha1-" + base64.b64encode(bytes.fromhex(HEX)).decode()
OTHER = "sha1-" + "C" * 27 + "="
NPM = "https://registry.npmjs.org/a/-/a-1.0.0.tgz"
YARN = "https://registry.yarnpkg.com/a/-/a-1.0.0.tgz"


def entry(version="1.0.0", integrity=A, resolved=NPM, **extra):
    return dict(version=version, integrity=integrity, resolved=resolved, **extra)


def npm(packages):
    return parse_lock(json.dumps({"lockfileVersion": 3, "packages": packages}))


def yarn(integrity, url=f"{YARN}#{HEX}"):
    return parse_lock(f'# yarn lockfile v1\n\na@^1.0.0:\n  version "1.0.0"\n  resolved "{url}"\n  integrity {integrity}\n')


def pnpm(resolution, dependency="1.0.0"):
    return parse_lock(f"lockfileVersion: '6.0'\n\ndependencies:\n  a:\n    specifier: ^1.0.0\n    version: {dependency}\n\n"
                      f"packages:\n\n  /a@1.0.0:\n    resolution: {{{resolution}}}\n    dev: false\n")


def found(old, new):
    return sorted((f["rule"], f["severity"]) for f in diff_locks(old, new)["findings"])


def one(integrity):
    return npm({"node_modules/a": entry(integrity=integrity)})


class ReplacedHashes(unittest.TestCase):
    def test_a_stronger_algorithm_is_low(self):
        self.assertEqual(found(one(OTHER), one(A)), [("LD011", "low")])

    def test_a_weaker_algorithm_stays_high(self):
        self.assertIn(("LD011", "high"), found(one(A), one(OTHER)))
        self.assertIn(("LD004", "medium"), found(one(A), one(OTHER)))

    def test_many_entries_give_one_finding(self):
        names = [f"p{i}" for i in range(30)]
        old = npm({f"node_modules/{n}": entry(integrity=OTHER, resolved=None) for n in names})
        new = npm({f"node_modules/{n}": entry(integrity=A, resolved=None) for n in names})
        result = diff_locks(old, new)["findings"]
        self.assertEqual([(f["rule"], f["severity"]) for f in result], [("LD011", "low")])
        self.assertIn("30 unchanged-version entries", result[0]["title"])
        self.assertEqual(result[0]["entries"], sorted(f"node_modules/{n}" for n in names))

    def test_an_unrecognised_hash_is_still_a_changed_hash(self):
        self.assertIn(("LD001", "high"), found(one(A), one("md5-abc==")))

    def test_the_same_algorithm_is_still_a_changed_hash(self):
        self.assertEqual(found(one(A), one(B)), [("LD001", "high")])

    def test_yarn_url_fragment_proves_a_weaker_hash_is_the_same_file(self):
        self.assertEqual(found(yarn(A), yarn(S)), [("LD004", "medium")] * 2)     # weakened, and SHA-1

    def test_yarn_url_fragment_exposes_a_different_file(self):
        self.assertIn(("LD001", "high"), found(yarn(A), yarn(OTHER)))

    def test_a_kept_fragment_does_not_vouch_for_a_new_sha512(self):
        self.assertIn(("LD011", "low"), found(yarn(S), yarn(B)))

    def test_a_new_fragment_that_contradicts_the_old_hash_is_high(self):
        moved = yarn(B, f"{YARN}#{'0' * 40}")
        self.assertEqual(found(yarn(S), moved), [("LD001", "high")])

    def test_a_copy_at_a_new_path_with_a_contradicting_fragment_is_high(self):
        added = parse_lock(f'# yarn lockfile v1\n\na@^1.0.0:\n  version "1.0.0"\n  resolved "{YARN}#{HEX}"\n  integrity {S}\n\n'
                           f'a@~1.0.0:\n  version "1.0.0"\n  resolved "{YARN}#{"0" * 40}"\n  integrity {B}\n')
        self.assertIn(("LD001", "high"), found(yarn(S), added))


class Patches(unittest.TestCase):
    def berry(self, patch, checksum):
        res = f"a@patch:a@npm%3A1.0.0#./x.patch::version=1.0.0&hash={patch}&locator=r%40workspace%3A."
        return parse_lock(f'__metadata:\n  version: 8\n  cacheKey: 10c0\n\n"a@patch:a@^1.0.0#./x.patch":\n  version: 1.0.0\n'
                          f'  resolution: "{res}"\n  checksum: 10c0/{checksum}\n')

    def test_a_changed_patch_is_medium(self):
        self.assertEqual(found(self.berry("aaaaaa", "1" * 64), self.berry("bbbbbb", "2" * 64)), [("LD001", "medium")])

    def test_a_changed_checksum_under_the_same_patch_is_high(self):
        self.assertEqual(found(self.berry("aaaaaa", "1" * 64), self.berry("aaaaaa", "2" * 64)), [("LD001", "high")])


class PnpmRegistryPaths(unittest.TestCase):
    base = f"integrity: {A}"

    def with_tarball(self, value):
        return pnpm(f"{self.base}, tarball: '{value}'")

    def test_a_path_on_the_configured_registry_is_not_a_new_source(self):
        self.assertEqual(found(pnpm(self.base), self.with_tarball("a/-/a-1.0.0.tgz")), [])
        self.assertEqual(found(self.with_tarball("https://registry.npmjs.org/a/-/a-1.0.0.tgz"), self.with_tarball("/a/-/a-1.0.0.tgz")), [])

    def test_ways_of_naming_another_server_are_still_high(self):
        for value in ("//evil.example/a.tgz", "\\\\evil.example\\a.tgz", "https://evil.example/a.tgz",
                      "https:evil.example/a.tgz", " //evil.example/a.tgz"):
            self.assertIn(("LD002", "high"), found(pnpm(self.base), self.with_tarball(value)), repr(value))

    def test_a_path_naming_another_package_or_version_is_high(self):
        self.assertIn(("LD009", "high"), found(pnpm(self.base), self.with_tarball("evil/-/evil-1.0.0.tgz")))
        self.assertIn(("LD010", "high"), found(pnpm(self.base), self.with_tarball("a/-/a-0.0.1.tgz")))


class Folders(unittest.TestCase):
    def test_a_workspace_folder_gaining_a_name_or_version_is_quiet(self):
        old = npm({"src/tool": {"version": "1.0.0"}})
        new = npm({"src/tool": {"name": "@scope/tool", "version": "0.1.0"}})
        self.assertEqual(found(old, new), [])

    def test_a_linked_yarn_folder_changing_version_is_quiet(self):
        lock = lambda v: parse_lock(f'# yarn lockfile v1\n\n"a@link:./packages/a":\n  version "{v}"\n')
        self.assertEqual(found(lock("1.0.0"), lock("0.0.0")), [])

    def test_a_downloaded_yarn_entry_with_a_lower_version_is_still_reported(self):
        lock = lambda v: parse_lock(f'# yarn lockfile v1\n\na@^1.0.0:\n  version "{v}"\n  resolved "{YARN}"\n  integrity {A}\n')
        self.assertIn(("LD007", "medium"), found(lock("1.0.1"), lock("1.0.0")))

    def test_an_installed_entry_that_changes_package_is_still_high(self):
        new = npm({"node_modules/a": entry(integrity=B, name="evil", resolved="https://registry.npmjs.org/evil/-/evil-1.0.0.tgz")})
        self.assertIn(("LD008", "high"), found(one(A), new))


class Moves(unittest.TestCase):
    def tree(self, top, nested):
        return npm({"node_modules/a": entry(top, "sha512-" + top[0] * 86 + "==", None),
                    "node_modules/x/node_modules/a": entry(nested, "sha512-" + nested[0] * 86 + "==", None)})

    def test_two_versions_trading_places_is_low(self):
        self.assertEqual([f for f in found(self.tree("2.0.0", "1.0.0"), self.tree("1.0.0", "2.0.0")) if f[0] == "LD007"],
                         [("LD007", "info"), ("LD007", "low")])

    def test_a_version_that_was_not_there_before_is_a_downgrade(self):
        old = npm({"node_modules/a": entry("2.0.0")})
        self.assertIn(("LD007", "medium"), found(old, npm({"node_modules/a": entry("1.0.0", B)})))


class RegistryAliases(unittest.TestCase):
    def test_public_registry_alias_with_the_same_hash_is_info(self):
        self.assertEqual(found(one(A), npm({"node_modules/a": entry(resolved=YARN)})), [("LD002", "info")])

    def test_alias_with_a_different_hash_or_path_is_not_info(self):
        self.assertIn(("LD002", "medium"), found(one(A), npm({"node_modules/a": entry(integrity=B, resolved=YARN)})))
        self.assertIn(("LD002", "medium"), found(one(A), npm({"node_modules/a": entry(resolved=YARN + "x")})))


if __name__ == "__main__":
    unittest.main()
