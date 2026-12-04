# Changelog

## 0.7.0 — 2026-12
- New `LD017`: a pnpm install-time hook (`pnpmfileChecksum`) added, changed or removed. Read from pnpm 9 (short form) and pnpm 10 and later (`sha256-`).
- New `LD018` with `--online`: the lockfile hash is compared with the one the registry publishes. Checked against the live registry on 222 entries, all matching, and tampered hashes were caught.
- Fixed a crash on npm lockfileVersion 1 files that write `"resolved": false` for bundled dependencies.
- `LD005` is medium, not high, for `http://` on the default registry when the entry has a recognised hash and was not `https://` before. Real npm 5 and 6 lockfiles contain thousands of these. Other hosts, FTP, missing hashes and an `https://` to `http://` change stay high. Review any `--fail-on high` gate.
- Run over 912 pairs from real project history: no crashes, none slower than 2 seconds.

## 0.6.0 — 2026-11
- pnpm `overrides` and `patchedDependencies` are compared (`LD012`, `LD013`), in the layouts written by pnpm 7 to 12. An override that swaps in another package or fetches from outside the registry is high, so review any `--fail-on high` gate.
- New opt-in `--online` mode: reports very recent releases (`LD014`, `--min-age-days`), registry advisories including malicious releases (`LD015`) and releases the public registry does not list (`LD016`). `--online-skip` keeps names from being sent. The default run still makes no network requests.

21 new tests (132 total).
## 0.5.0 — 2026-11
Fixes found by comparing 1,811 pairs of real lockfiles from ten public projects.

Changed severities. Review any `--fail-on` gate:

- A hash replaced by one of another algorithm is now `LD011`, not `LD001`: low if stronger, medium if equally strong, high if weaker. One finding per level, listing the entries. A different hash under the same algorithm, or an unrecognised one, is still `LD001` high.
- A changed checksum on a Yarn Berry patch whose patch also changed is `LD001` medium.
- A move between versions that were both already present is `LD007` low.
- A move between `registry.npmjs.org` and `registry.yarnpkg.com` with the same path and hash is `LD002` info.

False alarms removed:

- pnpm tarball paths relative to the configured registry were reported as a new download source. Their package name and version are now checked (`LD009`, `LD010`).
- npm workspace folders and Yarn `link:` folders were reported as package swaps or downgrades.

Added:

- A Yarn Classic URL fragment that contradicts the old hash is reported (`LD001`), including for a new copy of a release.

Fixed:

- Piping the output into a command that stops reading early, such as `head`, ended in a Python traceback. On Linux and macOS it now exits quietly with status 141.
- Packaging uses the current licence format (building from source needs setuptools 77 or newer). Tests now also run on Python 3.14.

24 new tests (111 total).

## 0.4.0 — 2026-11
- Reads `pnpm-lock.yaml` (5.x, 6.0, 9.0) and Yarn Berry `yarn.lock`, which earlier versions refused. No new dependencies.
- New rule `LD010`: a registry tarball for another version than the entry states (all formats).
- New rule `LD011`: Yarn checksums that cannot be compared because the cache key differs.
- A package replaced by a local folder or a direct URL is reported.
- Format upgrades that do not change what is installed (pnpm 5.4 to 6.0 to 9.0, git URL spelling) produce no findings.
- 32 new tests (87 total) using lockfiles written by pnpm and Yarn.

## 0.3.2 — 2026-11
Fixes from a review of 0.3.1:

- A release moved to another path (hoisting) or renamed by a new Yarn range, with a different hash, is now reported (`LD001`).
- Unrecognised integrity values such as `md5-…` are reported (`LD004`); FTP URLs and unlisted hosts on any scheme are reported.
- An unparseable URL is a finding instead of a traceback; moves to `github:` or `file:` sources name the source.
- Markdown and text output escape table, markup and control characters taken from the lockfile.
- SARIF rules have stable names and descriptions, and results point at the entry's line.
- `--git` accepts an absolute path.
- 16 new tests (55 total).

## 0.3.1 — 2026-11
Fixes cases that earlier versions missed or misread:

- `--git` run in a subfolder compared against the file of the same name at the repository root.
- An existing entry that gained a download URL on an unlisted host was not reported.
- New rule `LD008`: an entry that now installs a differently named package.
- Git and URL dependencies in lockfileVersion 1 were not checked; `ssh:` git sources were not recognised.
- Aliases (`npm:real@1.0.0`) no longer raise a false `LD009`; adding a second hash no longer raises `LD001`.
- A downgrade to a pre-release is reported.
- Non-UTF-8 files and wrong value types give an error instead of a traceback.
- 9 new tests (39 total).
## 0.3.0 — 2026-11
- Yarn Classic (`yarn.lock` v1) support with automatic format detection; Yarn Berry and pnpm lockfiles are rejected with an explicit message.
- `registry.yarnpkg.com` added to the default trusted hosts.
- Reported tool version now comes from the package, not a hard-coded string (it previously said 0.1.0).
- 13 new tests (30 total), including a lockfile generated by Yarn 1.

## 0.2.0 — 2026-10
Added `--format sarif`, so findings can go straight into GitHub code scanning or another SARIF viewer.

## 0.1.0 — 2026-10
Initial release. See the README for features and limits.
