# Research record (2026-10-26)

Method: web searches plus page fetches by an automated tool. Search result pages gave titles only; claims below come from fetched pages. I did not run any competing tool or read source code.

## Observed

- [lockvet](https://pkg.go.dev/github.com/matteo-sung/lockvet@v0.4.5) (fetched): diffs two lockfiles (including Cargo.lock) and reports version changes, advisories via OSV.dev, release age, deprecations/yanks, licence changes, unlisted versions, typosquat suspects, newly added install scripts, dropped provenance. Its page describes no check for **integrity changing while the version stays the same**, nor for **a package switching registry host**.
- Search results also surfaced lockfile-lint-style tools, an "octoscope" lockfile reader and others; I did not open them, so I make no claim about what they check.

## Gap targeted

An offline, dependency-free reviewer for the structural tamper signals in a lockfile diff, designed to run on every pull request without network access: same-version integrity change, host change, plain-HTTP or unpinned git sources, tarball path naming a different package than the entry, SHA-1 or missing integrity, newly appearing install scripts, downgrades. It is a complement to advisory-based tools, not a replacement, and does not claim to catch anything those tools catch.

## Lockfile formats (added for 0.4.0)

Observed by generating lockfiles from small sample projects with pnpm 7.33.5, 8.15.9, 9.15.9, 10.34.9 and 12.23.0 and Yarn 3.8.7 and 4.19.0, with install scripts disabled; copies are in `tests/fixtures`. These are observations of those files, not a reading of each tool's specification.

- pnpm 9 files record no tarball URL for the default registry and no install-script flag; 5.4 and 6.0 record `requiresBuild`.
- pnpm 7 and 8 recorded no integrity for a direct tarball URL on another registry host, which is reported as `LD006`.
- pnpm 10 wrote a GitHub dependency with an SSH address and pnpm 12 with HTTPS.
- Yarn Berry records no URL for registry packages; its checksum prefix differs between Yarn 3 and 4.

The reader's output matched PyYAML on those files and on damaged copies that both accepted.

## Real lockfile history (added for 0.5.0)

Public git histories of ten projects, 13 lockfile paths, up to 160 consecutive changes each: 1,811 pairs, 3,196 distinct files in npm lockfileVersion 2 and 3, pnpm 5.3, 5.4, 6.0 and 9.0, Yarn Classic and Yarn Berry (metadata versions 4, 5, 6, 8, 9 and 10). Parsed names, versions and hashes were compared with independent parsers. Findings were reviewed by rule, sampling individual cases; this is not a measurement of precision.

## pnpm settings and registry checks (0.6.0)

pnpm 7.33.7, 8.15.9, 9.15.9, 10.34.9, 11.29.0 and 12.25.1 were run on a sample project with two overrides and one patch (install scripts disabled). Versions up to 10 write each patch as `hash` and `path`; 11 and 12 write only the hash. Up to 9 the hash is 26 base32 characters, from 10 it is 64 hexadecimal characters.

Registry endpoints used by `--online`, as observed on 2026-11-30: the package document at `registry.npmjs.org/<name>` has a `time` map with a publication date per version; `POST /-/npm/v1/security/advisories/bulk` takes `{name: [versions]}` and returns advisories with `severity`, `vulnerable_versions` and `cwe`, filtered to the versions sent. This is the endpoint `npm audit` uses; its response format is not something these notes found documented as stable.

## Not verified

- npm lockfileVersion 1 on real projects, and lockfiles from tools or format versions that did not appear in the history below.

- Whether other tools already implement every check here (I only read lockvet's page).
- npm's exact behaviour for every lockfile edge case; npm support covers lockfileVersion 1, 2 and 3 as I understand them, tested mainly on hand-written fixtures.
