#!/usr/bin/env python3
"""Refuse anything confidential in a tree: forbidden files, personal build paths,
private keys and the confidential terms of the CONTEXT_TERMS secret.

Usage: scan.py <dir> [<dir> ...]   exit 1 when something is found.

The logs of a public repository are public: a finding names the rule and the file,
never the matched text.
"""
import os
import re
import sys

FORBIDDEN_NAMES = re.compile(
    r"(?i)^(\.env(\..+)?|creds.*|credentials\.md|mdpaegis\.txt|\.secrets\.json|deploy-config\.json"
    r"|.*\.(pdb|pem|key|pfx|p12|kdbx|db|sqlite|sqlite3|ovpn|rdp|ppk))$"
)
ALLOWED_NAMES = re.compile(r"(?i)^\.env\.example$")

# A user profile or a synced company folder in a build path names a person or an organisation.
GENERIC_USERS = {"public", "default", "default user", "all users", "runneradmin", "runner",
                 "administrator", "user", "username", "<user>", "%username%", "{user}", "$env:username"}
PATH_RULES = [
    ("chemin de profil Windows", re.compile(rb"(?i)[a-z]:\\{1,2}users\\{1,2}([^\\/:*?\"<>|\r\n\x00]{1,40})\\")),
    ("chemin de profil Unix", re.compile(rb"/(?:home|Users)/([A-Za-z0-9._-]{1,40})/")),
]
# `[ ]` is a plain space, written so that this line does not match itself.
ONEDRIVE = re.compile(rb"(?i)OneDrive[ ]- [^\\/\r\n\x00]{2,60}")
PRIVATE_KEY = re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")


def load_terms():
    raw = os.environ.get("CONTEXT_TERMS", "")
    terms = [t.strip() for t in raw.splitlines() if t.strip() and not t.strip().startswith("#")]
    return [(re.compile(re.escape(t.encode("latin-1", "ignore")), re.I),
             re.compile(re.escape(t.encode("utf-16-le", "ignore")), re.I)) for t in terms]


def as_utf16(data):
    """UTF-16 strings in a binary, read as single bytes, so the byte rules see them too."""
    return data[0::2] if data.count(b"\x00") > len(data) // 8 else b""


def scan(roots):
    terms = load_terms()
    findings = 0

    def report(rule, path):
        nonlocal findings
        findings += 1
        print(f"::error::{rule} : {path}")

    for root in roots:
        for base, dirs, files in os.walk(root):
            # Skip a folder named exactly .git; .github, .githooks and the like are scanned.
            dirs[:] = [d for d in dirs if d != ".git"]
            for name in files:
                path = os.path.join(base, name)
                rel = os.path.relpath(path, root)
                if FORBIDDEN_NAMES.match(name) and not ALLOWED_NAMES.match(name):
                    report("fichier interdit", rel)
                try:
                    with open(path, "rb") as fh:
                        data = fh.read()
                except OSError:
                    continue
                views = (data, as_utf16(data), as_utf16(data[1:]))
                for label, rx in PATH_RULES:
                    for view in views:
                        if any(m.group(1).decode("latin-1").strip().lower() not in GENERIC_USERS
                               for m in rx.finditer(view)):
                            report(label, rel)
                            break
                if any(ONEDRIVE.search(v) for v in views):
                    report("dossier OneDrive d'une organisation", rel)
                if PRIVATE_KEY.search(data):
                    report("clé privée", rel)
                for i, (latin, utf16) in enumerate(terms, 1):
                    if latin.search(data) or utf16.search(data):
                        report(f"terme confidentiel n°{i}", rel)
    return findings


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: scan.py <dir> [<dir> ...]")
    if not os.environ.get("CONTEXT_TERMS", "").strip():
        print("::error::le secret CONTEXT_TERMS est vide : la liste des termes confidentiels manque")
        sys.exit(1)
    n = scan(sys.argv[1:])
    print(f"{n} problème(s) trouvé(s)" if n else "Rien de confidentiel trouvé.")
    sys.exit(1 if n else 0)
