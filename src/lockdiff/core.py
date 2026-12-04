"""Offline diff of two lockfiles for tamper signals.

Reads lockfiles only. No network, no registry lookups, no code execution (the
opt-in registry checks live in online.py).
Supports npm lockfileVersion 2/3 (`packages`) and 1 (`dependencies`), Yarn
Classic and Berry `yarn.lock`, and `pnpm-lock.yaml` 5.x, 6.0 and 9.0.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from urllib.parse import unquote, urlparse

from . import __version__, berry, pnpm

SEV = {"high": 0, "medium": 1, "low": 2, "info": 3}
# id -> (name, description). Individual findings carry the specifics and their own severity.
RULES = {
    "LD001": ("IntegrityChanged", "A release has a different integrity hash from the one recorded before."),
    "LD002": ("UnexpectedSource", "A package is downloaded from a new or unlisted server."),
    "LD003": ("InstallScript", "A package runs scripts when it is installed."),
    "LD004": ("WeakIntegrity", "The integrity value is weak, weakened or unrecognised."),
    "LD005": ("UnsafeFetch", "A package is fetched without transport encryption or from an unpinned git source."),
    "LD006": ("MissingIntegrity", "No integrity hash is recorded for a download."),
    "LD007": ("VersionJump", "A version was downgraded or moved to a new major version."),
    "LD008": ("PackageSwapped", "An entry now installs a differently named package."),
    "LD009": ("TarballNameMismatch", "The tarball path names a different package from the entry."),
    "LD010": ("TarballVersionMismatch", "The tarball file name states a different version from the entry."),
    "LD011": ("ChecksumsNotComparable", "Old and new hashes use different algorithms or Yarn cache keys, so the content cannot be compared."),
    "LD012": ("OverrideChanged", "A pnpm override that decides what gets installed was added, changed or removed."),
    "LD013": ("PatchChanged", "A pnpm patch that modifies an installed package was added, changed or removed."),
    "LD017": ("InstallHookChanged", "The pnpm install-time hook file (.pnpmfile.cjs) was added, changed or removed."),
    "LD014": ("RecentRelease", "A new release was published very recently, or its date is unknown (--online only)."),
    "LD015": ("KnownAdvisory", "The registry holds a security advisory for a new release (--online only)."),
    "LD016": ("NotInRegistry", "The public registry does not list a new release (--online only)."),
    "LD018": ("RegistryHashMismatch", "The hash in the lockfile is not the one the registry publishes for that release (--online only)."),
}
WEAK_ALGOS = {"sha1": 1, "sha256": 2, "sha384": 3, "sha512": 4}
# registry.yarnpkg.com is the official Yarn mirror of the npm registry and is
# what Yarn Classic writes into yarn.lock by default.
DEFAULT_HOSTS = ("registry.npmjs.org", "registry.yarnpkg.com")


class LockError(Exception):
    pass


def name_from_key(key: str) -> str:
    return key.split("node_modules/")[-1]


_YARN_HEADER = re.compile(r"^\s*#\s*yarn lockfile v1", re.M)


def detect_format(text: str) -> str:
    """Return "npm", "yarn1", "yarn-berry" or "pnpm" from the file contents."""
    head = text.lstrip("\ufeff")[:4000]
    if head.lstrip().startswith("{"):
        return "npm"
    if _YARN_HEADER.search(head):
        return "yarn1"
    if re.search(r'^"?__metadata"?:', text, re.M):
        return "yarn-berry"
    if re.search(r"^lockfileVersion:", head, re.M):
        return "pnpm"
    return "npm"


def _unquote(tok: str) -> str:
    tok = tok.strip()
    if len(tok) >= 2 and tok[0] == tok[-1] == '"':
        try:
            return json.loads(tok)
        except json.JSONDecodeError:
            return tok[1:-1]
    return tok


def _yarn_name(descriptor: str) -> str:
    """The package that gets installed: `@scope/name@^1.0.0` -> `@scope/name`;
    for an alias, `alias@npm:real@1` -> `real`."""
    at = descriptor.find("@", 1)
    if at < 0:
        return descriptor
    spec = descriptor[at + 1:]
    if spec.startswith("npm:") and spec.find("@", 5) > 0:
        return _yarn_name(spec[4:])
    return descriptor[:at]


# Resolved or version strings that fetch from a git repository.
GIT_PREFIXES = ("git+", "git:", "git@", "github:", "gitlab:", "bitbucket:", "ssh:")


def _entry(label, key, name, version, resolved, integrity, **flags):
    for field, value in (("name", name), ("version", version), ("resolved", resolved), ("integrity", integrity)):
        if value is not None and not isinstance(value, str):
            raise LockError(f"{label}: {key}: `{field}` is not a string")
    return {"name": name, "version": version, "resolved": resolved, "integrity": integrity, **flags}


def _sha1_hex_to_integrity(hexdigest: str):
    try:
        return "sha1-" + base64.b64encode(binascii.unhexlify(hexdigest)).decode("ascii")
    except (binascii.Error, ValueError):
        return None


def parse_yarn_lock(text: str, label: str = "yarn.lock"):
    """Parse a Yarn Classic (v1) lockfile.

    Identity is the first (alphabetical) descriptor of an entry, for example
    `lodash@^4.17.0`, so a version bump inside the same range is a version
    change rather than an add plus a remove. Yarn v1 records no install-script
    data and no dev flag, so those stay unknown. When an entry has no
    `integrity` field (older Yarn), the SHA-1 fragment of the resolved URL is
    used as `sha1-...` integrity, which the weak-hash rule then reports.
    """
    pkgs, blocks, cur = {}, [], None
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw.startswith(" "):
            if not raw.rstrip().endswith(":"):
                raise LockError(f"{label}: unexpected line {raw[:60]!r}; not a Yarn v1 lockfile")
            header = raw.rstrip()[:-1]
            descs = sorted(_unquote(t) for t in re.split(r",\s*(?=(?:\"|[@\w]))", header))
            cur = {"descs": descs, "fields": {}}
            blocks.append(cur)
        elif cur is not None and len(raw) - len(raw.lstrip()) == 2:
            m = re.match(r"^\s{2}(\S+)\s+(.*)$", raw)
            if m:
                cur["fields"][m.group(1).strip('"')] = _unquote(m.group(2))
    for b in blocks:
        f, descs = b["fields"], b["descs"]
        if not descs or "version" not in f:
            continue
        resolved = f.get("resolved")
        integrity = f.get("integrity")
        fragment = None
        if resolved and "#" in resolved:
            frag = resolved.rsplit("#", 1)[1]
            if re.fullmatch(r"[0-9a-f]{40}", frag):
                fragment = _sha1_hex_to_integrity(frag)
        if not integrity:
            integrity = fragment
        local = not resolved and not integrity and descs[0][len(_yarn_name(descs[0])) + 1:].startswith(("link:", "file:", "portal:", "workspace:"))
        pkgs[descs[0]] = {"name": _yarn_name(descs[0]), "version": f["version"], "resolved": resolved, "folder": local,
                          "integrity": integrity, "also_recorded": fragment, "install": False, "install_known": False, "dev": False}
    if not pkgs and blocks:
        raise LockError(f"{label}: no package entries with a version were found")
    return {"lockfileVersion": "yarn1", "packages": pkgs}


def entry_lines(text: str):
    """{entry key: line number} for report locations. Entries it cannot place are left out."""
    out = {}
    fmt = detect_format(text)
    if fmt == "pnpm":
        return pnpm.entry_lines(text)
    if fmt == "yarn-berry":
        return berry.entry_lines(text)
    if fmt == "yarn1":
        for number, raw in enumerate(text.splitlines(), 1):
            if raw and not raw.startswith((" ", "#")) and raw.rstrip().endswith(":"):
                for token in re.split(r",\s*(?=(?:\"|[@\w]))", raw.rstrip()[:-1]):
                    out.setdefault(_unquote(token), number)
        return out
    for number, raw in enumerate(text.splitlines(), 1):
        m = re.match(r'^\s*("(?:[^"\\]|\\.)*node_modules/(?:[^"\\]|\\.)*")\s*:\s*\{', raw)
        if m:
            out.setdefault(_unquote(m.group(1)), number)
    return out


def parse_lock(text: str, label: str = "lockfile"):
    fmt = detect_format(text)
    if fmt == "yarn1":
        return parse_yarn_lock(text, label)
    if fmt == "yarn-berry":
        return berry.parse(text, label, _entry, LockError)
    if fmt == "pnpm":
        return pnpm.parse(text, label, _entry, LockError)
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise LockError(f"{label}: not valid JSON ({e.msg} at line {e.lineno})") from e
    except RecursionError as e:
        raise LockError(f"{label}: JSON is nested too deeply") from e
    if not isinstance(data, dict):
        raise LockError(f"{label}: expected a JSON object")
    version = data.get("lockfileVersion")
    pkgs = {}
    if isinstance(data.get("packages"), dict):
        for key, meta in data["packages"].items():
            if key == "" or not isinstance(meta, dict):
                continue
            if meta.get("link"):
                continue
            pkgs[key] = _entry(label, key, meta.get("name") or name_from_key(key), meta.get("version"),
                               meta.get("resolved"), meta.get("integrity"),
                               install=bool(meta.get("hasInstallScript")), install_known=True, dev=bool(meta.get("dev")),
                               # a workspace or local folder of the repository, not something downloaded
                               folder="node_modules/" not in key and not meta.get("resolved") and not meta.get("integrity"))
    elif isinstance(data.get("dependencies"), dict):
        def walk(deps, prefix):
            for n, meta in deps.items():
                if not isinstance(meta, dict):
                    continue
                key = f"{prefix}node_modules/{n}"
                name, ver, resolved = n, meta.get("version"), meta.get("resolved")
                if resolved is False:
                    resolved = None             # npm 6 writes `"resolved": false` for a package bundled inside its parent
                if isinstance(ver, str) and ver.startswith("npm:") and "@" in ver[5:]:
                    name, ver = ver[4:].rsplit("@", 1)          # alias: "npm:real@1.0.0"
                elif isinstance(ver, str) and not resolved and (ver.startswith(GIT_PREFIXES) or "://" in ver):
                    resolved = ver                              # v1 records git and URL sources as the version
                pkgs[key] = _entry(label, key, name, ver, resolved, meta.get("integrity"),
                                   install=False, install_known=False, dev=bool(meta.get("dev")))
                if isinstance(meta.get("dependencies"), dict):
                    walk(meta["dependencies"], key + "/")
        try:
            walk(data["dependencies"], "")
        except RecursionError as e:
            raise LockError(f"{label}: dependencies are nested too deeply") from e
    else:
        raise LockError(f"{label}: no `packages` or `dependencies` section; is this an npm package-lock.json?")
    return {"lockfileVersion": version, "packages": pkgs}


def _parse(url):
    """urlparse, or None for text that is not a URL (for example `https://[bad`)."""
    try:
        return urlparse(url)
    except ValueError:
        return None


def _host(url):
    parsed = _parse(url)
    return (parsed.hostname or "").lower() if parsed else ""


def _source(url):
    """Where a download comes from, for messages: a host name, else the value itself."""
    return _host(url) or url[:80]


def printable(text):
    """Make control and bidirectional characters visible, so a lockfile cannot rewrite a report."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in str(text))


def _hashes(integrity):
    """{algorithm: set of digests}; an integrity string may list several."""
    out = {}
    for item in (integrity or "").split():
        m = re.match(r"^(sha\d+|berry[0-9a-z]*)-(.+)$", item)
        if m:
            out.setdefault(m.group(1), set()).add(m.group(2))
    return out


def _strength(algorithm):
    return 4 if algorithm.startswith("berry") else WEAK_ALGOS.get(algorithm, 0)      # Yarn Berry uses SHA-512


def _recached(old, new):
    """True for two Yarn Berry checksums made with different cache keys: they cannot be compared."""
    a, b = set(_hashes(old)), set(_hashes(new))
    return bool(a and b) and not a & b and all(x.startswith("berry") for x in a | b)


def _algo(integrity):
    """The strongest recognised algorithm listed, or None."""
    return max((a for a in _hashes(integrity) if _strength(a)), key=_strength, default=None)


def _integrity_changed(old, new):
    """False only when every algorithm both sides list has the same digest."""
    if old == new or _recached(old, new):
        return False
    a, b = _hashes(old), _hashes(new)
    shared = set(a) & set(b)
    return not shared or any(a[k] != b[k] for k in shared)


def _evidence(pkg):
    """Every hash the old file recorded for an entry, including Yarn Classic's SHA-1 URL fragment."""
    listed, extra = pkg.get("integrity") or "", pkg.get("also_recorded")
    return f"{listed} {extra}" if extra and "sha1" not in _hashes(listed) else listed


def _top_strength(integrity):
    return max((_strength(a) for a in _hashes(integrity)), default=0)


def _patch_hash(pkg):
    """The patch fingerprint in a Yarn Berry `patch:` resolution, else None."""
    variant = pkg.get("variant") or ""
    found = re.search(r"[?&:]hash=([0-9a-f]+)", variant) if variant.startswith("patch:") else None
    return found.group(1) if found else None


def _registry_path(pkg):
    """True for a tarball written as a path, which pnpm resolves against the configured registry."""
    url = pkg.get("resolved")
    if not (url and pkg.get("implicit_registry")):
        return False
    url = re.sub(r"[\t\r\n]", "", url).strip("".join(map(chr, range(33)))).replace("\\", "/")
    return not url.startswith("//") and not re.match(r"[A-Za-z][A-Za-z0-9+.-]*:", url)


def _vkey(v):
    """Sortable version: numbers first, then a pre-release sorts before its release."""
    core, _, pre = (v or "").split("+", 1)[0].partition("-")
    out = [int(p) if p.isdigit() else 0 for p in core.split(".")[:3]]
    ids = [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")] if pre else []
    return out + [0] * (3 - len(out)) + [0 if pre else 1, ids]


def _f(rule, sev, key, pkg, title, detail):
    return {"rule": rule, "severity": sev, "package": pkg["name"], "path": key,
            "version": pkg.get("version"), "title": title, "detail": detail}


def _differs_from_every_copy(integrity, copies):
    """True when other copies of this release can be compared and none of them matches."""
    mine = set(_hashes(integrity))
    comparable = [c for c in copies if mine & set(_hashes(c))]
    return bool(comparable) and all(_integrity_changed(c, integrity) for c in comparable)


def _registry_tarball_name(url):
    """For https://host/<name>/-/<file>-<ver>.tgz return <name>, else None."""
    path = urlparse(url).path
    m = re.match(r"^/((?:@[^/]+/)?[^/]+)/-/", path)
    return m.group(1).replace("%2f", "/").replace("%2F", "/") if m else None


def _tarball_version(url, name):
    """The version in .../-/<name without scope>-<version>.tgz, else None."""
    file = urlparse(url).path.rsplit("/", 1)[-1]
    prefix = name.rsplit("/", 1)[-1] + "-"
    if not (file.startswith(prefix) and file.endswith(".tgz")):
        return None
    version = file[len(prefix):-4]
    return version if re.match(r"^\d+\.\d+\.\d+", version) else None


def static_checks(key, pkg, allowed_hosts, is_new, before=None):
    """Checks that apply to a package as it is in the NEW lockfile."""
    out = []
    url = pkg.get("resolved") or ""
    if _registry_path(pkg):                             # same server as every other package: check the name and version
        path = "https://registry.invalid/" + unquote(url).lstrip("/")
        tname = _registry_tarball_name(path)
        if tname and tname != pkg["name"]:
            out.append(_f("LD009", "high", key, pkg, f"Tarball path names {tname} but the entry is {pkg['name']}", "A registry path for one package under another package's name can install different code than the name suggests."))
        elif tname:
            file_version = _tarball_version(path, tname)
            if file_version and pkg["version"] and file_version.split("+")[0] != pkg["version"].split("+")[0] and pkg["version"][:1].isdigit():
                out.append(_f("LD010", "high", key, pkg, f"Tarball file is version {file_version} but the entry says {pkg['version']}",
                              "The download would install a different release from the one the lockfile appears to pin."))
    elif url and _parse(url) is None:
        out.append(_f("LD002", "high", key, pkg, "Download URL cannot be parsed", "The resolved value is not a valid URL, so its server cannot be checked."))
    elif url:
        scheme = _parse(url).scheme
        host = _host(url)
        if scheme in ("http", "ftp"):
            label = "plain HTTP" if scheme == "http" else "unencrypted FTP"
            # Real npm 5 and 6 lockfiles are full of http://registry.npmjs.org addresses that were never an attack,
            # and every one still carries a hash that has to match. That is medium, unless the entry was https before.
            tolerated = (scheme == "http" and host in allowed_hosts and _algo(pkg.get("integrity")) is not None
                         and not str((before or {}).get("resolved") or "").startswith("https://"))
            out.append(_f("LD005", "medium" if tolerated else "high", key, pkg, f"Package is fetched over {label}",
                          f"resolved URL uses {scheme}:// ({host}); " + (
                              "the recorded hash still has to match, but the request itself can be read or redirected."
                              if tolerated else "contents can be altered in transit.")))
        if url.startswith(GIT_PREFIXES):
            pinned = bool(re.search(r"#[0-9a-f]{40}$", url))
            if not pinned:
                out.append(_f("LD005", "medium", key, pkg, "Git dependency is not pinned to a commit", "A branch or tag can move; pin a full commit hash."))
        elif host and host not in allowed_hosts:
            out.append(_f("LD002", "medium", key, pkg, f"Package comes from non-allowlisted host {host}", "Only hosts passed with --registry-host (default registry.npmjs.org and registry.yarnpkg.com) are expected."))
        tname = _registry_tarball_name(url) if host in allowed_hosts else None
        if tname and tname != pkg["name"]:
            out.append(_f("LD009", "high", key, pkg, f"Tarball path names {tname} but the entry is {pkg['name']}", "A registry URL for one package under another package's name can install different code than the name suggests."))
        elif tname:
            file_version = _tarball_version(url, tname)
            if file_version and pkg["version"] and file_version.split("+")[0] != pkg["version"].split("+")[0] and pkg["version"][:1].isdigit():
                out.append(_f("LD010", "high", key, pkg, f"Tarball file is version {file_version} but the entry says {pkg['version']}",
                              "The download would install a different release from the one the lockfile appears to pin."))
    if url and not pkg.get("integrity") and not url.startswith(GIT_PREFIXES + ("file:",)):
        out.append(_f("LD006", "medium", key, pkg, "No integrity hash recorded", "Without an integrity value the download cannot be verified."))
    if pkg.get("integrity") and _algo(pkg["integrity"]) is None:
        out.append(_f("LD004", "medium", key, pkg, "Integrity value is not a recognised SHA hash", "npm records sha512 or sha1; anything else may not be verified at install."))
    elif pkg.get("integrity") and _algo(pkg["integrity"]) == "sha1":
        out.append(_f("LD004", "medium", key, pkg, "Integrity uses SHA-1", "SHA-1 is weak against deliberate collisions; modern npm records sha512."))
    return out


def _paired_by_name(old, new):
    """{new key: old key} where exactly one version of a name left and one arrived.

    pnpm keys contain the version, so without this a version change looks like an add and a removal.
    """
    gone, came = {}, {}
    for source, other, out in ((old, new, gone), (new, old, came)):
        for key, pkg in source.items():
            if key not in other:
                out.setdefault(pkg["name"], []).append(key)
    return {keys[0]: gone[name][0] for name, keys in came.items() if len(keys) == 1 and len(gone.get(name, [])) == 1}


# pnpm splits "parent>child" at a ">" that is not part of a version range such as "a@>=1".
_OVERRIDE_SPLIT = re.compile(r"[^ |@]>")


def _override_target(key):
    """The package an override replaces: "a@1>@s/b@<2" -> "@s/b"."""
    found = _OVERRIDE_SPLIT.search(key)
    child = key[found.start() + 2:] if found else key
    at = child.find("@", 1)
    return child[:at] if at > 0 else child


def _override_risk(key, spec):
    """(severity, explanation) for an override that now says `spec`."""
    target = _override_target(key)
    if spec == "-":
        return "low", f"{target} is removed from the dependency tree."
    if spec.startswith("npm:"):
        at = spec.find("@", 5)
        other = spec[4:at] if at > 0 else spec[4:]
        if other != target and (at > 0 or not spec[4:5].isdigit()):
            return "high", f"Every use of {target} covered by this override installs {other} instead."
        return "medium", f"The override forces a chosen version of {target}."
    if spec.startswith(("file:", "link:", "workspace:", "portal:", "./", "../", "/")):
        return "medium", f"{target} is taken from a folder or workspace package, not from the registry."
    if spec.startswith(GIT_PREFIXES) or "://" in spec or re.match(r"^(?!@)[\w.-]+/[\w.-]+(#.*)?$", spec):
        return "high", f"{target} is fetched from outside the registry."
    return "medium", f"The override forces which version of {target} is installed."


def _settings_findings(old, new):
    """Compare pnpm `overrides` and `patchedDependencies`."""
    out = []

    def add(rule, severity, section, key, name, title, detail):
        out.append(_f(rule, severity, f"{section} > {key}", {"name": name, "version": None}, title, detail))

    was, now = old.get("overrides", {}), new.get("overrides", {})
    for key in sorted(set(was) | set(now)):
        name = _override_target(key)
        if key not in now:
            add("LD012", "low", "overrides", key, name, f"Override removed (was {was[key][:80]})",
                f"{name} is no longer forced to that value and may resolve to something else.")
        elif was.get(key) != now[key]:
            severity, detail = _override_risk(key, now[key])
            title = (f"New override: {key} is set to {now[key][:80]}" if key not in was else
                     f"Override changed from {was[key][:80]} to {now[key][:80]}")
            add("LD012", severity, "overrides", key, name, title, detail)
    was, now = old.get("patches", {}), new.get("patches", {})
    for key in sorted(set(was) | set(now)):
        name = key[:key.find("@", 1)] if key.find("@", 1) > 0 else key
        if key not in now:
            add("LD013", "low", "patchedDependencies", key, name, "Patch removed", f"{key} is installed unmodified again.")
            continue
        file = now[key]["path"] or "the patch file named in the project settings"
        if key not in was:
            add("LD013", "medium", "patchedDependencies", key, name, "New patch changes an installed package",
                f"{key} is modified at install time. Review {file}.")
        elif was[key]["hash"] != now[key]["hash"]:
            if len(was[key]["hash"]) != len(now[key]["hash"]):
                add("LD013", "low", "patchedDependencies", key, name, "Patch fingerprint is written differently and cannot be compared",
                    f"Expected after a pnpm upgrade. This does not show that {file} is unchanged.")
            else:
                add("LD013", "medium", "patchedDependencies", key, name, "Patch contents changed",
                    f"The fingerprint of the patch for {key} changed. Review {file}.")
    was, now = old.get("hook"), new.get("hook")
    if was != now:
        who = {"name": "pnpmfile", "version": None}
        if not now:
            out.append(_f("LD017", "low", "pnpmfileChecksum", who, "Install-time hook removed",
                          "The project no longer has a .pnpmfile.cjs that rewrites packages as they are installed."))
        elif not was:
            out.append(_f("LD017", "high", "pnpmfileChecksum", who, "New install-time hook",
                          ".pnpmfile.cjs runs code on every install and can rewrite any package's dependencies. "
                          "Review it in the same pull request."))
        elif len(was) != len(now) or was.startswith("sha256-") != now.startswith("sha256-"):
            out.append(_f("LD017", "low", "pnpmfileChecksum", who, "Hook fingerprint is written differently and cannot be compared",
                          "Expected after a pnpm upgrade. This does not show that .pnpmfile.cjs is unchanged."))
        else:
            out.append(_f("LD017", "high", "pnpmfileChecksum", who, "Install-time hook changed",
                          "The fingerprint of .pnpmfile.cjs changed, so the code that rewrites packages at install time is "
                          "different. Review the file."))
    return out


def diff_locks(old, new, allowed_hosts=DEFAULT_HOSTS):
    allowed = {h.lower() for h in allowed_hosts}
    op, np_ = old["packages"], new["packages"]
    findings, added, removed, changed, incomparable = [], [], [], [], []
    swapped = {}    # severity -> entries whose hash was replaced by one of another algorithm
    old_releases = {(o["name"], o["version"]) for o in op.values()}
    new_releases = {(n["name"], n["version"]) for n in np_.values()}
    releases = {}   # (name, version) -> every integrity the old file recorded, at any path
    for o in op.values():
        if o["integrity"]:
            releases.setdefault((o["name"], o["version"], o.get("variant")), []).append(_evidence(o))
    renamed = _paired_by_name(op, np_) if all(str(x["lockfileVersion"]).startswith("pnpm") for x in (old, new)) else {}
    for key, pkg in np_.items():
        before = op.get(renamed.get(key, key))
        # Hoisting moves packages and Yarn renames entries, so a release is also compared across paths.
        same_here = before is not None and before["name"] == pkg["name"] and before["version"] == pkg["version"] and before["integrity"]
        copies = releases.get((pkg["name"], pkg["version"], pkg.get("variant")), [])
        fragment = pkg.get("also_recorded") or ""        # Yarn Classic writes the tarball's SHA-1 into the URL
        if not same_here and pkg["integrity"] and any(_differs_from_every_copy(h, copies) for h in (pkg["integrity"], fragment)):
            findings.append(_f("LD001", "high", key, pkg, "Integrity differs from the same release elsewhere in the old lockfile",
                               f"{pkg['name']}@{pkg['version']} was recorded with a different hash under another entry. This can mean a re-publish, a different registry copy, or tampering."))
        if before is None:
            added.append(key)
            findings += static_checks(key, pkg, allowed, True)
            if pkg["install"]:
                findings.append(_f("LD003", "medium", key, pkg, "New package runs install scripts", "It declares hasInstallScript, so npm runs code when installing it (unless --ignore-scripts is set)."))
            continue
        folder = bool(before.get("folder") and pkg.get("folder"))
        if before["name"] != pkg["name"] and not folder:
            findings.append(_f("LD008", "high", key, pkg, f"Entry now installs {pkg['name']} instead of {before['name']}",
                               "The same path in the tree is filled by a different package (an alias). Confirm this was intended."))
        if before["version"] == pkg["version"]:
            if before["integrity"] and pkg["integrity"] and _recached(before["integrity"], pkg["integrity"]):
                incomparable.append((key, pkg))
            elif before["integrity"] and pkg["integrity"] and before["integrity"] != pkg["integrity"]:
                recorded = _evidence(before)
                shared = set(_hashes(recorded)) & set(_hashes(pkg["integrity"]))
                strength = _top_strength(pkg["integrity"])
                contradicted = _differs_from_every_copy(fragment, [recorded])
                if not shared and strength and not contradicted:    # a different algorithm: nothing to compare with
                    was = _top_strength(before["integrity"])
                    level = "low" if strength > was else "medium" if strength == was else "high"
                    swapped.setdefault(level, []).append((key, pkg))
                elif contradicted or _integrity_changed(recorded, pkg["integrity"]):
                    patched = _patch_hash(before) and _patch_hash(pkg) and _patch_hash(before) != _patch_hash(pkg)
                    if patched:
                        findings.append(_f("LD001", "medium", key, pkg, "Patched copy changed together with its patch",
                                           f"The checksum of {pkg['name']}@{pkg['version']} and the patch fingerprint in its resolution both changed. Review the change to the patch."))
                    else:
                        findings.append(_f("LD001", "high", key, pkg, "Integrity changed but the version did not",
                                           f"{pkg['name']}@{pkg['version']} now has a different hash. Published versions are meant to be immutable; this can mean a re-publish, a different registry copy, or tampering."))
            if before["integrity"] and not pkg["integrity"] and not (before.get("optional_hash") and pkg.get("optional_hash")):
                findings.append(_f("LD006", "medium", key, pkg, "Integrity hash was removed", "The previous lockfile had a hash for this exact version."))
        else:
            changed.append(key)
            a, b = _vkey(before["version"]), _vkey(pkg["version"])
            if folder or any(str(x.get("resolved") or "").startswith("file:") for x in (before, pkg)):
                pass                                    # a local directory has no release order
            elif b < a and (before["name"], before["version"]) in new_releases and (pkg["name"], pkg["version"]) in old_releases:
                findings.append(_f("LD007", "low", key, pkg, f"Entry moved from {before['version']} to {pkg['version']}",
                                   "Both versions were in the old lockfile and both are still in the new one, so this entry now resolves to the older of the two."))
            elif b < a:
                findings.append(_f("LD007", "medium", key, pkg, f"Downgrade {before['version']} to {pkg['version']}", "Downgrades are unusual in a lockfile update; confirm it is intended."))
            elif b[0] > a[0]:
                findings.append(_f("LD007", "info", key, pkg, f"Major upgrade {before['version']} to {pkg['version']}", "Breaking changes are possible."))
        # a registry path means "the configured registry", the same as recording no URL
        old_url, new_url = (None if _registry_path(x) else x["resolved"] for x in (before, pkg))
        moved = bool(old_url and new_url and _host(old_url) != _host(new_url))
        # pnpm and Yarn Berry record no URL for the configured registry, so a new URL is a change of source
        left_registry = bool(before.get("implicit_registry") and not old_url and new_url
                             and before["version"] == pkg["version"] and _host(new_url) not in allowed)
        if left_registry:
            moved = True
            findings.append(_f("LD002", "high", key, pkg, f"Download source changed from the configured registry to {_source(pkg['resolved'])}",
                               "The same version is now fetched from somewhere else, which is not in the allowlist."))
        elif moved:
            nh = _host(pkg["resolved"])
            was, now = _source(before["resolved"]), _source(pkg["resolved"])
            kind = "host" if nh and _host(before["resolved"]) else "source"
            # the two public npm registry names serve the same files; an unchanged hash proves the content did not change
            alias = (nh in DEFAULT_HOSTS and _host(before["resolved"]) in DEFAULT_HOSTS and bool(_hashes(pkg["integrity"]))
                     and before["integrity"] == pkg["integrity"]
                     and urlparse(before["resolved"]).path == urlparse(pkg["resolved"]).path)
            findings.append(_f("LD002", "info" if alias else "medium" if nh in allowed else "high", key, pkg,
                               f"Download {kind} changed from {was} to {now}",
                               "The same package now comes from a different server." + ("" if nh in allowed else " The new host is not in the allowlist.")))
        wa, wb = WEAK_ALGOS.get(_algo(before["integrity"]) or "", 0), WEAK_ALGOS.get(_algo(pkg["integrity"]) or "", 0)
        weakened = bool(wa and pkg["integrity"] and wb < wa)
        if weakened:
            findings.append(_f("LD004", "medium", key, pkg, "Integrity algorithm weakened",
                               f"{_algo(before['integrity'])} became {_algo(pkg['integrity']) or 'an unrecognised value'}."))
        if pkg["install"] and not before["install"] and before["install_known"] and pkg["install_known"]:
            findings.append(_f("LD003", "high" if before["version"] == pkg["version"] else "medium", key, pkg, "Package newly runs install scripts",
                               "It did not declare install scripts before. Only the transition is flagged."))
        rehashed = before["integrity"] != pkg["integrity"] and not _recached(before["integrity"], pkg["integrity"])
        if rehashed or any(before[k] != pkg[k] for k in ("version", "resolved", "name")):
            # A host change already has its own LD002; a host seen for the first time does not.
            findings += [f for f in static_checks(key, pkg, allowed, False, before)
                         if not (moved and f["rule"] == "LD002") and not (weakened and _algo(pkg["integrity"]) is None and f["rule"] == "LD004")]
    if incomparable:
        names = ", ".join(sorted({p["name"] for _, p in incomparable})[:5])
        findings.append(dict(_f("LD011", "medium", incomparable[0][0], incomparable[0][1],
                                f"Checksums of {len(incomparable)} unchanged-version entries cannot be compared",
                                f"They were made with a different Yarn cache key ({names}"
                                f"{', ...' if len({p['name'] for _, p in incomparable}) > 5 else ''}). Expected after a Yarn upgrade; "
                                "otherwise treat it as a changed hash. `yarn install --check-cache` re-verifies downloads."),
                             entries=sorted(key for key, _ in incomparable)))
    reasons = {"high": ("a weaker one", "Protection was lowered. Find out why, and compare with a fresh install from a trusted registry."),
               "medium": ("one of another kind", "Expected when a project changes package manager; otherwise treat it as a changed hash."),
               "low": ("a stronger one", "Expected when a package manager upgrades old hashes. This comparison cannot show that the content is the same.")}
    for level, entries in sorted(swapped.items(), key=lambda item: SEV[item[0]]):
        names = sorted({p["name"] for _, p in entries})
        what, advice = reasons[level]
        findings.append(dict(_f("LD011", level, entries[0][0], entries[0][1],
                                f"Hashes of {len(entries)} unchanged-version entries were replaced by {what} and cannot be compared",
                                f"Packages: {', '.join(names[:5])}{', ...' if len(names) > 5 else ''}. {advice}"),
                             entries=sorted(key for key, _ in entries)))
    for key, reference in new.get("local", {}).items():
        if key in op:
            findings.append(_f("LD002", "high", key, op[key], f"Download source changed from the registry to the local {reference[:80]}",
                               "A package that was downloaded is now taken from a folder in the repository."))
    for key in op:
        if key not in np_ and key not in renamed.values():
            removed.append(key)
    for edge, names in new.get("edges", {}).items():
        was = old.get("edges", {}).get(edge)
        for name in sorted(names - was) if was else []:
            context, dependency = edge
            findings.append(_f("LD008", "high", f"{context} > {dependency}", {"name": name, "version": None},
                               f"Dependency {dependency} now installs {name} instead of {', '.join(sorted(was))}",
                               "An alias changed which package fills this dependency. Confirm this was intended."))
    if all(str(x["lockfileVersion"]).startswith("pnpm") for x in (old, new)):
        findings += _settings_findings(old, new)
    findings.sort(key=ordering)
    notes = []
    versions = [str(x["lockfileVersion"]) for x in (old, new)]
    no_scripts = lambda v: v in ("None", "1", "yarn1") or v.startswith(("berry", "pnpm 9"))
    if any(no_scripts(v) for v in versions):
        notes.append("At least one file (npm lockfileVersion 1, yarn.lock or pnpm 9) does not record install scripts, so LD003 cannot be fully evaluated.")
    family = lambda v: v.split()[0] if v.startswith(("berry", "pnpm")) else ("yarn1" if v == "yarn1" else "npm")
    if family(versions[0]) != family(versions[1]):
        notes.append("The two files use different lockfile formats; package identity is matched by key, so most entries will show as added and removed.")
    return {"tool": "lockdiff", "version": __version__,
            "scope": "Compares two lockfiles offline. It does not check advisories, release dates or registries.",
            "summary": {"added": len(added), "removed": len(removed), "changed": len(changed), "findings": len(findings)},
            "added": sorted(added), "removed": sorted(removed), "changed": sorted(changed),
            "findings": findings, "notes": notes}


def ordering(finding):
    return (SEV[finding["severity"]], finding["rule"], finding["path"])


def worst(result):
    return min((f["severity"] for f in result["findings"]), key=lambda s: SEV[s], default=None)
