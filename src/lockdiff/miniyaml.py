"""A strict reader for the YAML subset that pnpm and Yarn write in lockfiles.

Block maps, block lists, one-line flow maps and lists, quoted and plain scalars,
`? key` entries and block scalars. Scalars stay strings. Anything else, including
anchors, tags, tabs and repeated keys, raises ValueError: a lockfile that this
reader and the package manager could understand differently must not be guessed.
"""
from __future__ import annotations

import json
import re

MAX_DEPTH = 40
_BLOCK_SCALAR = re.compile(r"^[|>][-+]?[0-9]?$")
# characters that one YAML reader treats as a line break or refuses and another does not
_UNSAFE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029\ufeff]")


def _quoted(text, start):
    """(value, index after the closing quote) for a quoted scalar starting at *start*."""
    quote, i = text[start], start + 1
    while i < len(text):
        if quote == '"' and text[i] == "\\":
            i += 2
            continue
        if text[i] == quote:
            if quote == "'" and text[i + 1:i + 2] == "'":
                i += 2
                continue
            raw = text[start:i + 1]
            if quote == "'":
                return raw[1:-1].replace("''", "'"), i + 1
            return json.loads(raw), i + 1
        i += 1
    raise ValueError("unterminated quoted value")


def _flow(text, i, depth):
    """Parse a flow value starting at text[i]; returns (value, next index)."""
    if depth > MAX_DEPTH:
        raise ValueError("nested too deeply")
    while text[i:i + 1] == " ":
        i += 1
    head = text[i:i + 1]
    if head in ("{", "["):
        close = "}" if head == "{" else "]"
        out = {} if head == "{" else []
        i += 1
        first = True
        while True:
            while text[i:i + 1] == " ":
                i += 1
            if not first and text[i:i + 1] != close:
                if text[i:i + 1] != ",":
                    raise ValueError("expected ',' in a flow collection")
                i += 1
                while text[i:i + 1] == " ":
                    i += 1
            if text[i:i + 1] == close:
                return out, i + 1
            if i >= len(text):
                raise ValueError("unterminated flow collection")
            first = False
            if head == "[":
                value, i = _flow(text, i, depth + 1)
                out.append(value)
                continue
            if text[i] in "'\"":
                key, i = _quoted(text, i)
                if text[i:i + 1] != ":":
                    raise ValueError("expected ':' in flow map")
                i += 1
            else:
                end = text.find(": ", i)
                if end < 0:
                    raise ValueError("expected ':' in flow map")
                key, i = text[i:end], end + 1
                if any(c in key for c in "{}[],"):
                    raise ValueError("unsupported key in flow map")
                _plain(key)
            if key == "<<":
                raise ValueError("merge keys are not supported")
            if key in out:
                raise ValueError(f"repeated key {key[:60]!r}")
            out[key], i = _flow(text, i, depth + 1)
    if head in ("'", '"'):
        return _quoted(text, i)
    end = i
    while end < len(text) and text[end] not in ",{}[]":
        end += 1
    value = text[i:end].strip()
    if not value or value[0] in "&*!":
        raise ValueError("empty or unsupported value in a flow collection")
    return _plain(value), end


def _plain(text):
    """Refuse a plain key or value that a full YAML reader would cut short or read differently."""
    if (not text or text != text.strip() or text[0] in "#&*!|>%@`,[]{}\"'" or text in ("-", "?", ":")
            or text.startswith(("- ", "? ", ": ")) or text.endswith(":")
            or ": " in text or " #" in text or "\t" in text):
        raise ValueError(f"unsupported plain value {text[:40]!r}")
    return text


def _scalar(text):
    if text[0] in "&*!":
        raise ValueError("anchors, aliases and tags are not supported")
    if text[0] in "{[\"'":
        value, end = _flow(text, 0, 0)
        if text[end:].strip():
            raise ValueError("unexpected text after a value")
        return value
    return _plain(text)


def _split_key(content):
    if content[0] in "'\"":
        key, end = _quoted(content, 0)
        rest = content[end:]
        if rest != ":" and not rest.startswith(": "):
            raise ValueError("expected ':' after a quoted key")
        return key, rest[1:].strip()
    if content[0] in "&*!{[":
        raise ValueError("unsupported key syntax")
    colon = content.find(": ")
    if colon >= 0:
        return _plain(content[:colon]), content[colon + 2:].strip()
    if content.endswith(":"):
        return _plain(content[:-1]), ""
    raise ValueError("expected 'key: value'")


def load_all(text):
    """Return the list of documents in *text*; each is a dict."""
    docs, lines = [], []
    text = text[1:] if text.startswith("\ufeff") else text
    text = text.replace("\r\n", "\n")
    unsafe = _UNSAFE.search(text)
    if unsafe:
        line = text.count("\n", 0, unsafe.start()) + 1
        raise ValueError(f"line {line}: control or unusual line-break character U+{ord(unsafe.group()):04X}")
    for number, raw in enumerate(text.split("\n"), 1):
        stripped = raw.strip()
        if raw.rstrip() == "---":
            docs.append(lines)
            lines = []
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        lines.append((number, indent, raw[indent:].rstrip(), bool(stripped) and not stripped.startswith("#")))
    docs.append(lines)
    out = []
    for doc in docs:
        if any(real for *_, real in doc):
            value, end = _block(doc, 0, 0, 0)
            rest = [l for l in doc[end:] if l[3]]
            if rest or not isinstance(value, dict):
                raise ValueError(f"line {(rest or doc)[0][0]}: unexpected structure")
            out.append(value)
    return out


def _next(lines, i):
    while i < len(lines) and not lines[i][3]:
        i += 1
    return i


def _block_scalar(lines, i, indent, header):
    """The text of a `|` or `>` block. pnpm uses these only for notes such as deprecation messages."""
    parts, first = [], None
    while i < len(lines) and (not lines[i][2] or lines[i][1] > indent):
        _, level, content, _ = lines[i]
        if content:
            first = level if first is None else first
            if level < first:
                raise ValueError("uneven indentation in a block value")
        parts.append(" " * (level - first) + content if content else "")
        i += 1
    kept = len(parts)
    while parts and not parts[-1]:
        parts.pop()
    if header[0] == "|":
        text = "\n".join(parts)
    else:
        text = ""
        for n, part in enumerate(parts):
            if n:
                text += "\n" if not part or part[0] == " " or parts[n - 1][:1] == " " else (" " if parts[n - 1] else "")
            text += part
    if "-" not in header and parts:
        text += "\n" * (1 + (kept - len(parts) if "+" in header else 0))
    return text, i


def _block(lines, i, indent, depth):
    if depth > MAX_DEPTH:
        raise ValueError("nested too deeply")
    result = None
    while True:
        i = _next(lines, i)
        if i >= len(lines) or lines[i][1] < indent:
            return ({} if result is None else result), i
        number, level, content, _ = lines[i]
        try:
            if level != indent or content.startswith("\t"):
                raise ValueError("unexpected indentation")
            if content == "-" or content.startswith("- "):
                result = [] if result is None else result
                if not isinstance(result, list):
                    raise ValueError("list item inside a map")
                item = content[2:].strip()
                if not item:
                    raise ValueError("nested lists are not supported")
                result.append(_scalar(item))
                i += 1
                continue
            result = {} if result is None else result
            if not isinstance(result, dict):
                raise ValueError("map entry inside a list")
            if content.startswith("? "):
                key = _scalar(content[2:].strip())
                i = _next(lines, i + 1)
                if i >= len(lines) or lines[i][1] != indent or not lines[i][2].startswith(":"):
                    raise ValueError("expected ':' after a '?' key")
                value = lines[i][2][1:].strip()
            else:
                key, value = _split_key(content)
            if not isinstance(key, str):
                raise ValueError("keys must be text")
            if key == "<<":
                raise ValueError("merge keys are not supported")
            if key in result:
                raise ValueError(f"repeated key {key[:60]!r}")
            i += 1
            if _BLOCK_SCALAR.match(value):
                result[key], i = _block_scalar(lines, i, indent, value)
            elif value:
                result[key] = _scalar(value)
            else:
                j = _next(lines, i)
                if j < len(lines) and (lines[j][1] > indent or (lines[j][1] == indent and lines[j][2].startswith("- "))):
                    result[key], i = _block(lines, j, lines[j][1], depth + 1)
                else:
                    result[key] = ""
        except (ValueError, IndexError) as e:
            if str(e).startswith("line "):
                raise
            raise ValueError(f"line {number}: {e}") from e
