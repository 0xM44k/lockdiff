"""Opt-in registry checks, used only with ``--online``.

Nothing in the default run imports this module. When it is asked for, it sends
the names and versions of releases that the new lockfile introduces to
registry.npmjs.org, and asks two things: when was each release published, and
does the registry hold a security advisory for it.

Releases fetched from any other server, from git or from a folder are never
sent. Everything the registry returns is treated as untrusted data.
"""
from __future__ import annotations

import datetime
import fnmatch
import http.client
import json
import re
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, urlparse

from . import __version__
from .core import DEFAULT_HOSTS, SEV, LockError, _evidence, _f, _hashes, _registry_path, _sha1_hex_to_integrity

REGISTRY = "https://registry.npmjs.org"
TIMEOUT = 30
LIMIT = 100 * 1024 * 1024          # the largest package documents are tens of megabytes
BATCH = 200                        # names per advisory request
_NAME = re.compile(r"^(@[a-z0-9~-][a-z0-9._~-]*/)?[A-Za-z0-9~-][A-Za-z0-9._~-]*$")
_VERSION = re.compile(r"^\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]*)?$")
_LEVEL = {"critical": "high", "high": "high", "moderate": "medium", "low": "low", "info": "info"}
MALICIOUS = "CWE-506"              # "embedded malicious code"
_ORDER = {"critical": 0, "high": 1, "moderate": 2, "low": 3, "info": 4}


class _OneHost(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urlparse(newurl)
        if target.scheme != "https" or target.hostname != urlparse(REGISTRY).hostname:
            raise urllib.error.HTTPError(req.full_url, code, "redirect away from the registry refused", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url, body=None):
    """Return the decoded JSON at `url`, None for 404. Raise LockError on anything else."""
    request = urllib.request.Request(url, data=None if body is None else json.dumps(body).encode("utf-8"),
                                     headers={"User-Agent": f"lockdiff/{__version__}", "Accept": "application/json",
                                              "Content-Type": "application/json"})
    try:
        with urllib.request.build_opener(_OneHost).open(request, timeout=TIMEOUT) as response:
            data = response.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise LockError(f"online check: response from {url} is too large")
        return json.loads(data)
    except urllib.error.HTTPError as e:
        if e.code == 404 and body is None:
            return None
        raise LockError(f"online check: {url} answered {e.code} {e.reason}") from e
    except (OSError, ValueError, RecursionError, http.client.HTTPException) as e:      # URLError and timeouts are OSError
        raise LockError(f"online check: could not read {url} ({getattr(e, 'reason', e)})") from e


def _public(pkg):
    """True when the download is from the public registry, or from "the configured registry"."""
    url = pkg.get("resolved") or ""
    if not url or url.startswith("patch:") or _registry_path(pkg):
        return True
    try:
        parsed = urlparse(url)
        return parsed.scheme in ("https", "http") and (parsed.hostname or "").lower() in DEFAULT_HOSTS
    except ValueError:
        return False


def introduced(old, new, skip=()):
    """({(name, version): entry key}, [names left out]) for releases the new file adds."""
    before = {(p["name"], p["version"]) for p in old["packages"].values()}
    wanted, left_out = {}, set()
    for key, pkg in sorted(new["packages"].items()):
        name, version = pkg["name"], pkg.get("version")
        if (name, version) in before or pkg.get("folder"):
            continue
        if (not _public(pkg) or not isinstance(version, str) or not _VERSION.match(version) or len(name) > 214 or not _NAME.match(name)
                or any(fnmatch.fnmatchcase(name, pattern) for pattern in skip)):
            left_out.add(name)
            continue
        wanted.setdefault((name, version), key)
    return wanted, sorted(left_out)


def _published(document, version):
    """(listed, publication time or None)."""
    if not isinstance(document, dict):
        return False, None
    versions, times = document.get("versions"), document.get("time")
    if not isinstance(versions, dict) or version not in versions:
        return False, None
    stamp = times.get(version) if isinstance(times, dict) else None
    try:
        when = datetime.datetime.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc)
    except (TypeError, ValueError):
        return True, None
    return True, when


def _registry_hashes(document, version):
    """{algorithm: digests} the registry publishes for a release: its integrity string and its SHA-1."""
    dist = ((document or {}).get("versions") or {}).get(version, {}).get("dist")
    if not isinstance(dist, dict):
        return {}
    out = {}
    listed = dist.get("integrity")
    shasum = dist.get("shasum")
    pieces = [listed] if isinstance(listed, str) else []
    if isinstance(shasum, str) and shasum.strip():
        pieces.append(_sha1_hex_to_integrity(shasum.strip().lower()) or "")
    for piece in pieces:
        for algorithm, digests in _hashes(piece).items():
            out.setdefault(algorithm, set()).update(digests)
    return out


def _advisories(wanted, get):
    """{(name, version): [advisory, ...]}. Each request names a package once, so answers map to one version."""
    rounds = []
    seen = {}
    for name, version in sorted(wanted):
        index = seen[name] = seen.get(name, -1) + 1
        if index == len(rounds):
            rounds.append({})
        rounds[index][name] = [version]
    out = {}
    for asked in rounds:
        names = sorted(asked)
        for start in range(0, len(names), BATCH):
            part = {name: asked[name] for name in names[start:start + BATCH]}
            answer = get(f"{REGISTRY}/-/npm/v1/security/advisories/bulk", part)
            if not isinstance(answer, dict):
                raise LockError("online check: the advisory answer is not a JSON object")
            for name, found in answer.items():
                if name in part and isinstance(found, list):
                    out[(name, part[name][0])] = [a for a in found if isinstance(a, dict)]
    return out


def check(old, new, min_age_days=7, skip=(), get=None, now=None):
    """Return (findings, notes) for the releases that `new` introduces."""
    get = get or fetch
    wanted, left_out = introduced(old, new, skip)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    names = sorted({name for name, _ in wanted})
    with ThreadPoolExecutor(max_workers=8) as pool:
        documents = dict(zip(names, pool.map(lambda n: get(f"{REGISTRY}/{quote(n, safe='@')}"), names)))
    advisories = _advisories(wanted, get)
    findings = []
    compared = incomparable = 0
    for (name, version), key in sorted(wanted.items()):
        pkg = new["packages"][key]
        listed, when = _published(documents.get(name), version)
        if not listed:
            findings.append(_f("LD016", "medium", key, pkg, "The public registry does not list this release",
                               f"registry.npmjs.org has no {name}@{version}. It may be private, unpublished or removed."))
        elif when is None:
            findings.append(_f("LD014", "low", key, pkg, "Publication date unknown",
                               f"The registry lists {name}@{version} without a readable date, so its age could not be checked."))
        else:
            age = (now - when).total_seconds() / 86400
            if min_age_days and age < min_age_days:
                days = max(0, int(age))
                findings.append(_f("LD014", "medium", key, pkg, f"Published {days} day{'' if days == 1 else 's'} ago",
                                   f"{name}@{version} was published on {when:%Y-%m-%d}, inside the {min_age_days}-day waiting period."))
        mine = _hashes(_evidence(pkg))
        if listed and mine:
            theirs = _registry_hashes(documents.get(name), version)
            shared = sorted(set(mine) & set(theirs))
            if not shared:
                incomparable += 1
            else:
                compared += 1
                wrong = [a for a in shared if not mine[a] & theirs[a]]
                if wrong:
                    a = wrong[0]
                    findings.append(_f("LD018", "high", key, pkg, "The hash differs from the one the registry publishes",
                                       f"The lockfile has {a}-{sorted(mine[a])[0][:16]}... for {name}@{version}; "
                                       f"registry.npmjs.org publishes {a}-{sorted(theirs[a])[0][:16]}... for the same release. "
                                       f"The file may have been edited, or it came from somewhere else."))
        found = advisories.get((name, version))
        if found:
            malicious = any(MALICIOUS in (a.get("cwe") or []) for a in found if isinstance(a.get("cwe"), list))
            level = "high" if malicious else min((_LEVEL.get(str(a.get("severity")), "medium") for a in found), key=SEV.get)
            title = ("A registry advisory marks this release as containing malicious code" if malicious else
                     f"{len(found)} known {'advisory' if len(found) == 1 else 'advisories'} for this release")
            found = sorted(found, key=lambda a: _ORDER.get(str(a.get("severity")), 2))
            listing = "; ".join(f"{str(a.get('title'))[:120]} ({str(a.get('url'))[:100]})" for a in found[:3])
            more = f"; and {len(found) - 3} more" if len(found) > 3 else ""
            findings.append(_f("LD015", level, key, pkg, title, listing + more))
    notes = [f"Online check: asked registry.npmjs.org about {len(wanted)} new release{'' if len(wanted) == 1 else 's'}."]
    if left_out:
        shown = ", ".join(left_out[:5]) + (", ..." if len(left_out) > 5 else "")
        notes.append(f"Online check skipped {len(left_out)} package name{'' if len(left_out) == 1 else 's'} "
                     f"(another server, git, a folder, an unusual version or --online-skip): {shown}.")
    if compared or incomparable:
        notes.append(f"Online check compared {compared} hash{'' if compared == 1 else 'es'} with the registry's"
                     + (f"; {incomparable} could not be compared (another kind of hash, such as a Yarn Berry checksum, or none the registry lists)."
                        if incomparable else "."))
    return findings, notes
