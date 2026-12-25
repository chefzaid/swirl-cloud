#!/usr/bin/env python3
"""Localized console text (French and German) for the installer engine and the verification report.

English stays the source and the default; SWIRL_CLOUD_LANG=fr or de (set by
./install.sh --lang fr|de) switches the installer's [STEP]/[INFO]/[WARN]/[ERROR]
messages and the ./install.sh --status report to the chosen language. Each table
under i18n/ maps an English message to its translation, one tab-separated pair
per line; shell-style variables ($name, ${...}, $(...)) stand for values and are
carried over. A message without an entry stays in English, so a missing entry
never hides information. JSON output and run records stay in English.

  console_i18n.py MESSAGE    print an installer message in the selected language
"""
import os
from pathlib import Path
import re
import sys

TABLES = Path(__file__).resolve().parent / "i18n"
SUPPORTED_LANGUAGES = ("fr", "de")
TOKEN = re.compile(r"\$\(\([^)]*\)\)|\$\([^)]*\)|\$\{[^}]*\}|\$[A-Za-z_]\w*|\$[0-9@*#?]", re.ASCII)
BASH_ESCAPE = re.compile(r'\\([\\"$`])')
_loaded = {}


def language():
    return (os.environ.get("SWIRL_CLOUD_LANG") or "en").lower()[:2]


def unescape(text):
    """The text a double-quoted shell string prints; harmless for Python-side tables."""
    return BASH_ESCAPE.sub(r"\1", text)


def load(name, lang=None):
    """Exact entries and value patterns of i18n/<name>.<lang>.tsv, the most specific pattern first."""
    lang = (lang or language() or "fr").lower()[:2]
    key = (name, lang)
    if key not in _loaded:
        table_path = TABLES / f"{name}.{lang}.tsv"
        exact, patterns = {}, []
        if table_path.is_file():
            for line in table_path.read_text(encoding="utf-8").splitlines():
                if not line or line.startswith("#"):
                    continue
                english, localized = line.split("\t", 1)
                literals, tokens = TOKEN.split(english), TOKEN.findall(english)
                if not tokens:
                    exact[unescape(english)] = unescape(localized)
                elif any(part.strip() for part in literals):  # A bare "$VAR" would match every message.
                    regex = "(.*?)".join(re.escape(unescape(part)) for part in literals)
                    patterns.append((len("".join(literals)), re.compile(regex, re.S), tokens, localized))
            patterns.sort(key=lambda pattern: -pattern[0])
        _loaded[key] = exact, [pattern[1:] for pattern in patterns]
    return _loaded[key]


def translate(text, name):
    lang = language()
    if lang not in SUPPORTED_LANGUAGES or not text:
        return text
    exact, patterns = load(name, lang)
    if text in exact:
        return exact[text]
    for regex, tokens, localized in patterns:
        match = regex.fullmatch(text)
        if match:
            values = {}
            for token, value in zip(tokens, match.groups()):
                values.setdefault(token, value)
            out, end = [], 0
            for token in TOKEN.finditer(localized):
                out += [unescape(localized[end:token.start()]), values.get(token[0], token[0])]
                end = token.end()
            return "".join(out) + unescape(localized[end:])
    return text


if __name__ == "__main__":
    print(translate(" ".join(sys.argv[1:]), "installer"))
