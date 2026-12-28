#!/usr/bin/env python3
"""Leak scan: refuse secrets and machine-specific paths in tracked files.

Runs over every git-tracked text file and exits 1 on any hit. It looks for
40-hex addresses that are not on the allow list, home-folder paths, dotenv
files, private-key or token shapes, and 64-hex strings that are not known
public storage slots or Safe runtime hashes. Maintainers may add literal words to refuse in an
untracked file at .work/internal-words.txt, one per line.
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES = [
    ("address", re.compile(r"0x[0-9a-fA-F]{40}\b")),
    ("private path", re.compile(r"/Users/[^/\s]+|~/[A-Za-z._-]")),
    ("key material", re.compile(r"(?i)(BEGIN (RSA |EC )?PRIVATE KEY|sk-[A-Za-z0-9]{20,}|xox[abp]-|ghp_[A-Za-z0-9]{20,})")),
    ("hex secret", re.compile(r"(?<![0-9a-fA-F])(?:0x)?([0-9a-fA-F]{64})(?![0-9a-fA-F])")),
]
TEXT = {".md", ".py", ".txt", ".json", ".toml", ".yaml", ".yml", ".sh", ".sol", ".js", ".ts", ".cfg", ".ini", ""}
ALLOWLIST = os.path.join(ROOT, "tools", "allowed_addresses.txt")
PUBLIC_STORAGE_SLOTS = {
    "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
    "b53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103",
    "a3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50",
    "7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3",
    "10d6a54a4754c8869d6886b5f5d7fbfa5b4522237ea5c60d11bc4e7a1ff9390b",
}
# Published keccak test vectors and hashes of fixed test inputs, used by the tests.
PUBLIC_TEST_HASHES = {
    "34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446",
    "47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218",
    "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
    "60b3cbf8b4a223d68d641b3b6ddf9a298e7f33710cf3d3a9d1146b5a6150fbca",
    "9486faff9ad7c145f480135644cc618003faa0806aead43ba22a62a9137b84f8",
    "96ea54061def936c4be90b518992fdc6f12f535068a256229aca54267b4d084d",
    "a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e",
    "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
    "f9ac7073395a3735f3affa7195672361f076663aa2f3af0a865f3f8280ce167a",
}
PUBLIC_SAFE_HASHES = {
    "5b8bff324e02136edb0775bd77aa0fe773c1e23092305fe63f50a9e92f5b8faf",
    "a8a0fbd3cdf49e751346664e01b529a58322a814cf8df8d85deb20e63bd6415e",
    "65cedaa2f11564271df8dc0c105817ad693d119253dd50eb8ca2b232e97f7b7f",
    "2c242392114e17787f9b23e6cbbab269d734c5483753277932545332f4d77afb",
    "382183ad763afbcc7f7728a6dbd6fd51b46843b0e1ebdc33a0def6e7939f4aa2",
    "79756c276443953adde61bbc2bfa134c03b35cf45181dab9d4f9503df22f45c8",
    "c44b4d05d68c38405960653358247a004d6cf74c9ee508c250b7999f1aa8d524",
    "d0e4c02941ed62451756b19546f44c928cba43d509e64db0b5fd44487cb89df4",
}


def low_entropy(value):
    # A padded selector, a mask or a curve constant: a run of 24 or more of one
    # hex digit, or eight or fewer distinct digits. A real key has neither.
    return bool(re.search(r"(.)\1{23}", value)) or len(set(value)) <= 8


def tracked():
    # Tracked files plus anything not yet tracked and not ignored, so a brand-new
    # file is scanned before it is ever added or committed.
    out = subprocess.run(["git", "-C", ROOT, "ls-files", "--cached", "--others", "--exclude-standard"],
                         capture_output=True, text=True, check=True).stdout
    return sorted({p for p in out.split("\n") if p})


def allowed_addresses():
    addresses = set()
    try:
        with open(ALLOWLIST, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return addresses
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        address, separator, reason = stripped.partition(" ")
        if separator and reason.strip() and RULES[0][1].fullmatch(address):
            addresses.add(address.lower())
    return addresses


WORDS_FILE = os.path.join(ROOT, ".work", "internal-words.txt")


def maintainer_words():
    """Literal words to refuse, from an untracked file; empty when the file is absent."""
    try:
        with open(WORDS_FILE, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return []
    return [line.strip() for line in lines if line.strip() and not line.startswith("#")]


def main():
    hits = 0
    allowed = allowed_addresses()
    rules = list(RULES)
    words = maintainer_words()
    if words:
        rules.append(("maintainer word", re.compile("|".join(re.escape(w) for w in words), re.IGNORECASE)))
    for rel in tracked():
        if rel in {"tools/leakscan.py", "tools/allowed_addresses.txt"}:
            continue  # the rule list and the allow list are read, not scanned
        if os.path.basename(rel).startswith(".env"):
            print(f"FAIL {rel}: dotenv file is tracked")
            hits += 1
            continue
        if os.path.splitext(rel)[1] not in TEXT:
            continue
        path = os.path.join(ROOT, rel)
        try:
            text = open(path, encoding="utf-8", errors="ignore").read()
        except OSError:
            continue
        for n, line in enumerate(text.split("\n"), 1):
            for name, rx in rules:
                if rx.search(line):
                    if name == "address" and any(
                        address in line.lower() for address in allowed
                    ):
                        continue
                    if name == "hex secret" and all(
                        value in PUBLIC_STORAGE_SLOTS
                        or (rel == "openwatch/check_keys.py" and value in PUBLIC_SAFE_HASHES)
                        or (rel.startswith("tests/") and value in PUBLIC_TEST_HASHES)
                        or low_entropy(value)
                        for value in (v.lower() for v in rx.findall(line))
                    ):
                        continue
                    print(f"FAIL {rel}:{n}: {name}")
                    hits += 1
    print(f"leakscan: {len(tracked())} tracked files, {hits} hits")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
