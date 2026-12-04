from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

from . import __version__
from .core import DEFAULT_HOSTS, RULES, SEV, LockError, diff_locks, entry_lines, ordering, parse_lock, printable, worst


def read(path):
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            return fh.read()
    except OSError as e:
        raise LockError(f"{path}: {e.strerror}") from e
    except UnicodeDecodeError as e:
        raise LockError(f"{path}: not a UTF-8 text file") from e


def git_show(rev, path):
    if rev.startswith("-") or path.startswith("-"):
        raise LockError("revision and path must not start with '-'")
    try:
        # "./" makes git resolve the path from the current directory, as `read` does.
        # git does not accept an absolute path here, so run it from that file's folder.
        folder = None
        if os.path.isabs(path):
            folder, spec = os.path.dirname(path), f"./{os.path.basename(path)}"
        else:
            spec = path if path.startswith(("./", "../")) else f"./{path}"
        p = subprocess.run(["git", "show", f"{rev}:{spec}"], capture_output=True, encoding="utf-8-sig", timeout=30, cwd=folder)
    except (OSError, UnicodeDecodeError, subprocess.TimeoutExpired) as e:
        raise LockError(f"git failed: {e}") from e
    if p.returncode != 0:
        raise LockError(f"git show {rev}:{path} failed: {p.stderr.strip() or 'unknown error'}")
    return p.stdout


def to_text(r):
    s = r["summary"]
    out = [f"lockdiff: {s['added']} added, {s['removed']} removed, {s['changed']} version changes, {s['findings']} findings", r["scope"]]
    for n in r["notes"]:
        out.append("Note: " + n)
    for f in r["findings"]:
        out.append(printable(f"{f['severity'].upper():<6} {f['rule']} {f['path']}: {f['title']}"))
        out.append(printable(f"       {f['detail']}"))
    return "\n".join(out) + "\n"


def to_markdown(r):
    s = r["summary"]
    out = ["## lockdiff", "", f"{s['added']} added, {s['removed']} removed, {s['changed']} version changes, **{s['findings']} findings**.", ""]
    if r.get("online"):                      # say what was asked about and what was left out
        out += [f"- {printable(note).replace('<', '&lt;').replace('@', '&#64;')}" for note in r["notes"]] + [""]
    if r["findings"]:
        out += ["| Severity | Rule | Package | Finding |", "| --- | --- | --- | --- |"]
        for f in r["findings"]:
            path = printable(f["path"]).replace("`", "'").replace("|", "\\|")
            title = re.sub(r"([\\`*_\[\]|~])", r"\\\1", printable(f["title"])).replace("<", "&lt;")
            out.append(f"| {f['severity']} | {f['rule']} | `{path}` | {title} |")
    else:
        out.append("No findings." if r.get("online") else "No tamper signals found. This does not check advisories or release dates.")
    return "\n".join(out) + "\n"


SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_sarif(r, path, lines=None):
    lines = lines or {}
    used = sorted({f["rule"] for f in r["findings"]})
    rules = [{"id": i, "name": RULES[i][0], "shortDescription": {"text": RULES[i][1]}} for i in used]
    results = []
    for f in r["findings"]:
        location = {"artifactLocation": {"uri": path}}
        if f["path"] in lines:
            location["region"] = {"startLine": lines[f["path"]]}
        results.append({"ruleId": f["rule"], "ruleIndex": used.index(f["rule"]), "level": SARIF_LEVEL.get(f["severity"], "note"),
                        "message": {"text": printable(f"{f['title']} ({f['path']}). {f['detail']}")},
                        "locations": [{"physicalLocation": location}]})
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
                       "runs": [{"tool": {"driver": {"name": "lockdiff", "version": __version__, "rules": rules}},
                                "results": results}]}, indent=2)


def main(argv=None):
    try:
        try:
            return _run(argv)
        finally:
            sys.stdout.flush()
    except BrokenPipeError:
        # The reader went away, as in `lockdiff ... | head`: stop quietly, and keep
        # the interpreter's last flush from raising again.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 141


def _run(argv):
    p = argparse.ArgumentParser(prog="lockdiff", description="npm, Yarn and pnpm lockfile diff for tamper signals. Offline unless --online is given.")
    p.add_argument("old", nargs="?", help="old lockfile (or the lockfile path when --git is used)")
    p.add_argument("new", nargs="?", help="new lockfile (default with --git: the working copy)")
    p.add_argument("--git", metavar="REV", help="compare the file at REV (via `git show`) with the working copy")
    p.add_argument("--registry-host", action="append", default=[], help="additional trusted registry host (repeatable)")
    p.add_argument("--format", choices=["text", "json", "markdown", "sarif"], default="text")
    p.add_argument("--fail-on", choices=["high", "medium", "low", "never"], default="never")
    p.add_argument("--online", action="store_true",
                   help="also ask registry.npmjs.org about the age of, and advisories for, newly introduced releases (sends their names and versions)")
    p.add_argument("--min-age-days", type=int, metavar="N", help="with --online, report releases younger than N days (default 7; 0 turns the age check off)")
    p.add_argument("--online-skip", action="append", default=[], metavar="PATTERN",
                   help="with --online, never send package names matching PATTERN, such as '@myorg/*' (repeatable)")
    p.add_argument("--version", action="version", version=f"lockdiff {__version__}")
    a = p.parse_args(argv)
    if not a.online and (a.min_age_days is not None or a.online_skip):
        p.error("--min-age-days and --online-skip need --online")
    if a.min_age_days is not None and a.min_age_days < 0:
        p.error("--min-age-days cannot be negative")
    try:
        if a.git:
            path = a.old or "package-lock.json"
            old_text, new_text = git_show(a.git, path), read(a.new or path)
            labels = (f"{a.git}:{path}", a.new or path)
        else:
            if not a.old or not a.new:
                print("lockdiff: give OLD and NEW lockfiles, or use --git REV [PATH]", file=sys.stderr)
                return 2
            old_text, new_text, labels = read(a.old), read(a.new), (a.old, a.new)
        old, new = parse_lock(old_text, labels[0]), parse_lock(new_text, labels[1])
        result = diff_locks(old, new, tuple(DEFAULT_HOSTS) + tuple(a.registry_host))
        if a.online:
            from . import online                        # the only code that opens a network connection
            found, notes = online.check(old, new, 7 if a.min_age_days is None else a.min_age_days, a.online_skip)
            result["findings"] = sorted(result["findings"] + found, key=ordering)
            result["summary"]["findings"] = len(result["findings"])
            result["notes"] += notes
            result["online"] = True
            result["scope"] = "Compares two lockfiles, then asks registry.npmjs.org about the age of, and advisories for, newly introduced releases."
    except LockError as e:
        print(f"lockdiff: {e}", file=sys.stderr)
        return 2
    out_path = labels[1]
    sys.stdout.write(
        json.dumps(result, indent=2) + "\n" if a.format == "json" else
        to_markdown(result) if a.format == "markdown" else
        to_sarif(result, out_path, entry_lines(new_text)) + "\n" if a.format == "sarif" else
        to_text(result)
    )
    w = worst(result)
    return 1 if a.fail_on != "never" and w and SEV[w] <= SEV[a.fail_on] else 0
