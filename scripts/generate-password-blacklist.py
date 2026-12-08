#!/usr/bin/env python3
"""Predictable passwords that still pass the realm's policy, for Keycloak's
password blacklist (TODO §47, refuse known breached passwords).

  generate-password-blacklist.py            rewrite k8s/files/password-blacklist.txt
  generate-password-blacklist.py --check    fail when the file is out of date

The realm asks for 12 characters with a digit, a symbol and both cases, which
common-password lists barely touch (they are short or lowercase). What people
pick to satisfy such a rule is a word, a year or a count, and a symbol:
"Password2026!", "Welcome@123", "Summer2025#", "Azerty123456!". This list is
generated from those patterns in English and French, so it needs no breach
corpus (whose licences rarely allow redistribution) and no outside service.
Keycloak compares case-insensitively, so entries are lowercase; only entries
that pass the policy's length and character classes are kept, since the policy
already refuses the rest.
"""
import argparse
from itertools import product
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "k8s/files/password-blacklist.txt"
MIN_LENGTH = 12

WORDS = """
password passw0rd motdepasse welcome bienvenue letmein changeme admin administrator
administrateur root master secret qwerty azerty qwertyuiop azertyuiop abcdef abc
iloveyou jetaime sunshine soleil princess football soccer baseball dragon monkey
shadow superman batman starwars pokemon computer ordinateur internet hello bonjour
salut coucou freedom liberte trustno1 whatever nothing access login connexion
summer winter spring autumn fall ete hiver printemps automne
january february march april may june july august september october november december
janvier fevrier mars avril mai juin juillet aout septembre octobre novembre decembre
monday tuesday wednesday thursday friday saturday sunday
lundi mardi mercredi jeudi vendredi samedi dimanche
company entreprise societe office bureau team equipe service support helpdesk
paris lyon marseille toulouse nice nantes bordeaux lille strasbourg france
cloud platform plateforme
""".split()
# The installation's own name: a placeholder that rendering replaces with its
# organization slug (Helm and scripts/render-identity.py), so each installation
# refuses its own name and no other's. Its entries are kept whatever their length.
ORGANIZATION = ["__ORGANIZATION_SLUG__", "__ORGANIZATION_SLUG__cloud"]
# Counts and dates people append to reach the length and the digit.
# Kept under a ConfigMap's 1 MiB with the most common choices only.
YEARS = [str(year) for year in range(1995, 2031)] + [f"{year % 100:02d}" for year in range(2018, 2031)]
SEQUENCES = ["1", "12", "123", "1234", "12345", "123456", "01", "0", "00", "11"]
SYMBOLS = ["!", "@", "#", ".", "*", "$"]
MAX_BYTES = 900_000


def entries():
    numbers = YEARS + SEQUENCES
    found = set()
    for word, number, symbol in product(WORDS + ORGANIZATION, numbers, SYMBOLS):
        found.update((word + number + symbol, word + symbol + number))
    # Keyboard walks and repeats that pass the policy with a capital.
    for walk in ("qwerty", "azerty", "qwertyuiop", "azertyuiop", "asdfgh", "zxcvbn", "1qaz2wsx", "1q2w3e4r", "a1b2c3d4"):
        for number, symbol in product(["123", "1234", "123456", "2025", "2026"], SYMBOLS):
            found.add(walk + number + symbol)
    return sorted(e for e in found if acceptable(e))


def acceptable(entry):
    """Would the realm's policy let it through (case aside)? Only those are worth listing."""
    if entry.startswith("__ORGANIZATION_SLUG__"):
        return True
    return (len(entry) >= MIN_LENGTH and any(c.isdigit() for c in entry) and any(c.isalpha() for c in entry)
            and any(not c.isalnum() for c in entry))


def render():
    text = "".join(entry + "\n" for entry in entries())
    if len(text.encode()) > MAX_BYTES:
        raise SystemExit(f"The list is {len(text.encode())} bytes; keep it under {MAX_BYTES} so its ConfigMap fits")
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="fail when the committed list differs from the generator")
    args = parser.parse_args()
    text = render()
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_text() != text:
            print(f"{OUTPUT.relative_to(ROOT)} is out of date; run scripts/generate-password-blacklist.py", file=sys.stderr)
            return 1
        print(f"{OUTPUT.relative_to(ROOT)}: {text.count(chr(10))} entries, up to date")
        return 0
    OUTPUT.write_text(text)
    print(f"Wrote {text.count(chr(10))} entries ({len(text.encode())} bytes) to {OUTPUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
