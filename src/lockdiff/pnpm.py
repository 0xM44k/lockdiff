"""pnpm-lock.yaml, lockfile versions 5.x, 6.0 and 9.0."""
from __future__ import annotations

import re

from . import miniyaml

_ALIAS = re.compile(r"^((?:@[^/@]+/)?[^/@(]+)@")
SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")


def _name_version(key, major):
    """Name and version from a `packages` key, or (None, None) for URL and file entries."""
    key = key[1:] if key.startswith("/") else key
    if major < 6:                                   # /name/1.0.0_peer@2 and /@scope/name/1.0.0
        parts = key.split("/")
        size = 2 if key.startswith("@") else 1
        if len(parts) != size + 1 or not parts[size][:1].isdigit():
            return None, None
        return "/".join(parts[:size]), parts[size].split("_", 1)[0].split("(", 1)[0]
    at = key.find("@", 1)
    if at < 0:
        return None, None
    version = key[at + 1:]
    if version[:1].isdigit():
        version = version.split("(", 1)[0]
    return key[:at], version


def _real_name(dependency, value, major):
    """What a dependency edge installs: a package name, a local path, or the words "a URL download"."""
    if value.startswith(("link:", "file:", "workspace:")):
        return value.split("(", 1)[0]
    if "://" in value:
        return "a URL download"
    if value.startswith("/"):
        return _name_version(value, major)[0] or "a URL download"
    if value[:1].isdigit() and "/" not in value.split("(", 1)[0].split("_", 1)[0]:
        return dependency
    match = _ALIAS.match(value) if major >= 6 else None
    if match and value[match.end():][:1].isdigit():
        return match.group(1)
    return "a URL download"


def _map(value, label, what):
    if value in ("", None):
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"`{what}` is not a map")
    return value


def parse(text, label, entry, error):
    try:
        docs = miniyaml.load_all(text)
        if not docs:
            raise ValueError("the file is empty")
        packages, edges, majors = {}, {}, []
        overrides, patches = {}, {}
        hook = None
        for doc in docs:
            version = doc.get("lockfileVersion")
            match = re.match(r"^(\d+)(\.\d+)?$", version) if isinstance(version, str) else None
            if not match or int(match.group(1)) not in (5, 6, 9):
                raise ValueError(f"unsupported pnpm lockfileVersion {version!r}; 5.x, 6.0 and 9.0 are supported")
            major = int(match.group(1))
            majors.append(version)
            for key, spec in _map(doc.get("overrides"), label, "overrides").items():
                if not isinstance(spec, str):
                    raise ValueError(f"override {key} has no text value")
                overrides[key] = spec
            for key, value in _map(doc.get("patchedDependencies"), label, "patchedDependencies").items():
                if isinstance(value, str):                  # pnpm 11 and later write only the fingerprint
                    value = {"hash": value}
                if not isinstance(value, dict) or not isinstance(value.get("hash"), str) or not isinstance(value.get("path", ""), str):
                    raise ValueError(f"patched dependency {key} has no fingerprint")
                patches[key] = {"hash": value["hash"], "path": value.get("path", "")}
            checksum = doc.get("pnpmfileChecksum")
            if checksum not in (None, ""):
                if not isinstance(checksum, str):
                    raise ValueError("`pnpmfileChecksum` is not text")
                hook = checksum
            importers = _map(doc.get("importers"), label, "importers") or {".": doc}
            graph = [(f"importer {name}", body) for name, body in importers.items()]
            for key, meta in _map(doc.get("packages"), label, "packages").items():
                meta = _map(meta, label, key)
                resolution = _map(meta.get("resolution"), label, "resolution")
                name, ver = _name_version(key, major)
                name, ver = meta.get("name") or name or key, meta.get("version") or ver
                resolved = resolution.get("tarball")
                variant = ""
                if resolution.get("type") == "git":
                    repo = str(resolution.get("repo", ""))
                    scp = re.match(r"^([\w.-]+@[\w.-]+):(?!//)(.*)$", repo)      # git@host:owner/repo
                    if scp:
                        repo = f"ssh://{scp.group(1)}/{scp.group(2)}"
                    resolved, variant = f"git+{repo}#{resolution.get('commit', '')}", "git"
                elif resolution.get("type") == "directory":
                    resolved, variant, ver = f"file:{resolution.get('directory', '')}", "directory", None
                item = entry(label, key, name, ver, resolved, resolution.get("integrity"),
                             install=str(meta.get("requiresBuild")).lower() == "true", install_known=major < 9,
                             dev=str(meta.get("dev")).lower() == "true")
                item.update(variant=variant, implicit_registry=True)
                identity = f"{name}@{ver}" if ver else key
                other = packages.get(identity)
                if other and (other["integrity"], other["resolved"]) != (item["integrity"], item["resolved"]):
                    identity = key                  # same release recorded two different ways: keep both
                packages[identity] = item
                graph.append((_name_version(key, major)[0] or name, meta))
            for key, meta in _map(doc.get("snapshots"), label, "snapshots").items():
                graph.append((_name_version(key, major)[0] or key, _map(meta, label, key)))
            for context, body in graph:
                for section in SECTIONS:
                    for dependency, value in _map(_map(body, label, context).get(section), label, section).items():
                        if isinstance(value, dict):
                            value = value.get("version", "")
                        if not isinstance(value, str):
                            raise ValueError(f"dependency {dependency} has no version text")
                        real = _real_name(dependency, value, major)
                        if real:
                            edges.setdefault((context, dependency), set()).add(real)
    except ValueError as e:
        raise error(f"{label}: cannot read this pnpm lockfile ({e})") from e
    return {"lockfileVersion": f"pnpm {majors[-1]}", "packages": packages, "edges": edges,
            "overrides": overrides, "patches": patches, "hook": hook}


def entry_lines(text):
    """{entry key: line number}, under both the raw key and the name@version the report uses."""
    out, blocks, inside, settings = {}, [], False, None
    version = re.search(r"^lockfileVersion: '?(\d+)", text, re.M)
    major = int(version.group(1)) if version else 9
    for number, raw in enumerate(text.splitlines(), 1):
        if raw and not raw.startswith(" "):
            inside = raw.rstrip() == "packages:"
            settings = raw.rstrip()[:-1] if raw.rstrip() in ("overrides:", "patchedDependencies:") else None
            if raw.startswith("pnpmfileChecksum:"):
                out.setdefault("pnpmfileChecksum", number)
            continue
        if settings:
            match = re.match(r"^  ('(?:[^']|'')*'|\"(?:[^\"\\]|\\.)*\"|\S.*?):(?: .*)?$", raw)
            if match:
                out.setdefault(f"{settings} > {match.group(1).strip(chr(39) + chr(34))}", number)
        if not inside:
            continue
        match = re.match(r"^  (\S.*?):(?: \{\})?$", raw)
        if match:
            key = match.group(1).strip("'\"")
            name, ver = _name_version(key, major)
            blocks.append({"key": key, "line": number, "name": name, "version": ver})
            continue
        field = re.match(r"^    (name|version): (.+)$", raw)
        if field and blocks:
            blocks[-1][field.group(1)] = field.group(2).strip().strip("'\"")
    for block in blocks:
        out.setdefault(block["key"], block["line"])
        if block["name"] and block["version"]:
            out.setdefault(f"{block['name']}@{block['version']}", block["line"])
    return out
