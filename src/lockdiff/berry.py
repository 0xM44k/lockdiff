"""Yarn Berry (v2 and later) yarn.lock."""
from __future__ import annotations

import re
from urllib.parse import unquote

from . import miniyaml

LOCAL = ("workspace:", "portal:", "link:")          # folders in the repository, nothing is downloaded


def _split(descriptor):
    """("@scope/name", "protocol:reference")."""
    at = descriptor.find("@", 1)
    return (descriptor, "") if at < 0 else (descriptor[:at], descriptor[at + 1:])


def _resolved(reference):
    """The download location a resolution names, or None for the configured registry."""
    if reference.startswith("npm:"):
        match = re.search(r"::.*?__archiveUrl=([^&]+)", reference)
        return unquote(match.group(1)) if match else None
    commit = re.search(r"#commit=([0-9a-f]{40})", reference)
    if commit:
        return "git+" + reference.split("#", 1)[0] + "#" + commit.group(1)
    if reference.startswith(("http://", "https://")):
        url = reference.split("::", 1)[0]
        if url.split("#", 1)[0].endswith(".git"):
            return "git+" + url
        return url
    return reference


def parse(text, label, entry, error):
    try:
        docs = miniyaml.load_all(text)
        if len(docs) != 1 or not isinstance(docs[0].get("__metadata"), dict):
            raise ValueError("no __metadata section")
        meta = docs[0].pop("__metadata")
        cache = str(meta.get("cacheKey", ""))
        packages, local = {}, {}
        for header, body in docs[0].items():
            if not isinstance(body, dict) or not isinstance(body.get("resolution"), str):
                raise ValueError(f"entry {header[:60]!r} has no resolution")
            name, reference = _split(body["resolution"])
            identity = sorted(header.split(", "))[0]
            if reference.startswith(LOCAL):
                local[identity] = body["resolution"]
                continue
            checksum = body.get("checksum") or None
            if checksum is not None:
                if not isinstance(checksum, str):
                    raise ValueError("checksum is not text")
                key, slash, digest = checksum.rpartition("/")
                # a hash of Yarn's cache archive, comparable only between equal cache keys
                checksum = f"berry{re.sub(r'[^0-9a-z]', '', (key if slash else cache).lower())}-{digest}"
            item = entry(label, identity, name, body.get("version"), _resolved(reference), checksum,
                         install=False, install_known=False, dev=False)
            # platform-specific packages gain and lose checksums depending on where the file was written
            item["optional_hash"] = bool(body.get("conditions"))
            # a patched or git copy of a release has its own checksum
            protocol = reference.split(":", 1)[0]
            item["variant"] = "" if protocol == "npm" else (reference if protocol == "patch" else protocol)
            item["implicit_registry"] = True
            packages[identity] = item
    except ValueError as e:
        raise error(f"{label}: cannot read this Yarn lockfile ({e})") from e
    return {"lockfileVersion": f"berry {meta.get('version', '?')}", "packages": packages, "local": local}


def entry_lines(text):
    """{entry key: line number}."""
    out = {}
    for number, raw in enumerate(text.splitlines(), 1):
        if raw and not raw.startswith((" ", "#")) and raw.rstrip().endswith(":"):
            header = raw.rstrip()[:-1].strip('"')
            out.setdefault(sorted(header.split(", "))[0], number)
    return out
