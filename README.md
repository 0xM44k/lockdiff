# lockdiff

A pull request that "just updates dependencies" can change thousands of lockfile lines, and nobody reads them. lockdiff compares two npm, Yarn or pnpm lockfiles and points at the few changes that deserve a person's attention: a hash that changed while the version did not, a download that moved to another server, a package that newly runs install scripts.

It needs Python 3.9 or newer and has no dependencies. By default it makes no network requests.

## Install and run

```bash
pip install git+https://github.com/0xM44k/lockdiff

lockdiff old-lock.json new-lock.json
lockdiff --git origin/main package-lock.json --fail-on high   # gate a pull request
lockdiff --git origin/main pnpm-lock.yaml --format markdown   # paste into a comment
lockdiff old.json new.json --registry-host npm.internal.example
lockdiff old.json new.json --format sarif                     # code-scanning viewers
lockdiff old.json new.json --online                           # see "Online checks"
```

To try it on the bundled example:

```bash
git clone https://github.com/0xM44k/lockdiff && cd lockdiff
lockdiff examples/old-lock.json examples/new-lock.json
```

```text
lockdiff: 1 added, 0 removed, 1 version changes, 3 findings
Compares two lockfiles offline. It does not check advisories, release dates or registries.
HIGH   LD001 node_modules/left-pad: Integrity changed but the version did not
       left-pad@1.3.0 now has a different hash. Published versions are meant to be immutable; this can mean a re-publish, a different registry copy, or tampering.
HIGH   LD002 node_modules/left-pad: Download host changed from registry.npmjs.org to cdn.example.net
       The same package now comes from a different server. The new host is not in the allowlist.
MEDIUM LD003 node_modules/tiny-helper: New package runs install scripts
       It declares hasInstallScript, so npm runs code when installing it (unless --ignore-scripts is set).
```

## Formats

| Lockfile | Versions read | Install scripts recorded |
| --- | --- | --- |
| npm `package-lock.json` | lockfileVersion 1, 2, 3 | in 2 and 3 |
| Yarn Classic `yarn.lock` | v1 | no |
| Yarn Berry `yarn.lock` | 2 and later (tested with 3.8.7 and 4.19.0) | no |
| `pnpm-lock.yaml` | 5.x, 6.0, 9.0 (tested with pnpm 7 to 12) | in 5.x and 6.0 |

The format is detected from the content.

## Checks

| ID | Signal | Severity |
| --- | --- | --- |
| LD001 | Integrity hash changed but the version did not, in the same entry or the same release recorded elsewhere in the old file. Medium when a Yarn Berry patch changed with it | high / medium |
| LD002 | Download source changed, host not on the allowlist (`registry.npmjs.org` and `registry.yarnpkg.com` by default), or an unreadable URL. A move between those two names with the same path and hash is info | high / medium / info |
| LD003 | A package newly runs install scripts | high / medium |
| LD004 | SHA-1 or unrecognised integrity, or a weaker algorithm | medium |
| LD005 | Plain HTTP or FTP, or a git dependency not pinned to a commit. `http://` on the default registry with a recognised hash that was not `https://` before is medium | high / medium |
| LD006 | No integrity hash, or a hash removed | medium |
| LD007 | Downgrade (low when both versions were already present and still are); major upgrade is info | medium / low / info |
| LD008 | An existing entry now installs a differently named package | high |
| LD009 | The registry tarball path names a different package from the entry | high |
| LD010 | The registry tarball file name states a different version from the entry | high |
| LD011 | Hashes that cannot be compared, such as another algorithm or another Yarn cache key. Weaker is high, equal is medium, stronger is low | high / medium / low |
| LD012 | A pnpm override was added or changed. High when it swaps in another package or fetches from outside the registry; removal is low | high / medium / low |
| LD013 | A pnpm patch was added or its contents changed. Removal, or a fingerprint rewritten by a pnpm upgrade, is low | medium / low |
| LD014 | `--online`: a new release was published inside the waiting period, or has no date | medium / low |
| LD015 | `--online`: the registry has a security advisory for a new release. A release marked as malicious is high | high / medium / low |
| LD016 | `--online`: the public registry does not list a new release | medium |
| LD017 | pnpm install-time hook (`pnpmfileChecksum`) added, changed or removed. A fingerprint written by another pnpm version is low | high / low |
| LD018 | `--online`: the lockfile hash differs from the one the registry publishes for that release | high |

## Online checks

Age and advisories cannot be known from a lockfile, so they are a separate, opt-in step:

```bash
lockdiff old.json new.json --online --min-age-days 7 --online-skip '@myorg/*' --fail-on high
```

With `--online`, lockdiff sends the names and versions of the releases that the new file introduces to `registry.npmjs.org`, and asks when each was published and whether an advisory covers it. Without the flag, the networking code is not even loaded; a test enforces that.

Releases downloaded from any other server, from git or from a folder are not sent. pnpm and Yarn Berry do not record where "the configured registry" is, so if yours is private, exclude those names with `--online-skip`. If the registry cannot be reached the run fails with exit status 2; it never passes silently.

## Checked on real history

lockdiff was run over 1,811 consecutive lockfile changes (3,196 distinct files) from the git history of ten public projects: React, Babel, Jest, Vite, Vue core, axios, Chrome DevTools MCP, Sentry MCP, and the Model Context Protocol servers and TypeScript SDK.

- With version 0.5.0, every file was read the same way as by an independent parser (Python's `json`, PyYAML or Yarn's own `@yarnpkg/lockfile`), comparing names, versions and hashes.
- Version 0.4.0 had raised 1,110 high-severity "integrity changed" findings. 1,107 were a hash switching algorithm, 2 were patched packages and 1 was different content under the same algorithm (React replacing `jsdom` with a fork). Since 0.5.0 only the last is reported that way.
- Version 0.6.0 reports everything 0.5.0 did, plus 57 override and 18 patch findings. One override finding is high: Vite pointing `debug` at the package `obug`, which is a real swap.
- Findings are facts about the files. Whether each change was intended was not judged, and most were not reviewed one by one.

The online checks are tested against a stand-in registry. A manual run against the real one reported the known malicious releases `event-stream@3.3.6` and `flatmap-stream@0.1.1`.

## Limits

- A Yarn entry is identified by its first descriptor (for example `lodash@^4.17.0`). If a regeneration changes the descriptors, entries show as added and removed, although a changed hash for the same release is still reported.
- Yarn Berry and pnpm record no URL for packages from the configured registry, so a change in `.yarnrc.yml` or `.npmrc` is invisible here. Review those files too.
- Yarn Berry checksums are hashes of Yarn's cache archive and are compared only between equal cache keys.
- In Yarn Berry a direct URL dependency is known only by the name you gave it, so a registry tarball under another name reports `LD009`.
- pnpm patch findings compare fingerprints. The patch file itself is not read; review it in the same pull request.
- `pnpmfileChecksum` is compared as a fingerprint; the hook file itself is not read. Yarn patches are compared only as entries.
- The pnpm and Berry reader accepts the YAML those tools write and refuses anything else (anchors, tags, merge keys, repeated keys). Refusing a hand-edited file is deliberate.
- `--online` covers releases the diff introduces, not everything already installed. Use `npm audit` or similar for that. An advisory or publication date is only as good as the registry's data.
- `LD001` can have an innocent cause, such as a mirror re-packing a release. It asks for a human decision.
- Install scripts are not recorded in npm v1, Yarn or pnpm 9 files, so `LD003` cannot be judged there, and the report says so.
- The tool has not been independently reviewed.

## Still to do

- Nothing open from the first list. Ideas under consideration are in the changelog.

## Development

```bash
python -m unittest discover -s tests
```

There are 150 tests, including real `git` round trips, lockfiles written by Yarn 1, 3 and 4 and by pnpm, and cases modelled on real history. None of them uses the network. [docs/RESEARCH.md](docs/RESEARCH.md) records what was read and compared.

## Licence

MIT. Written by Maak ([0xM44k](https://github.com/0xM44k)).
