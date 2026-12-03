"""Fail on a weak or deprecated algorithm (section 11.3).

    python3 scripts/crypto_check.py [--root DIR] [--policy FILE] [--rules FILE] [--today YYYY-MM-DD]

Two checks, against config/crypto-rules.toml:
1. Policy settings: every value in config/crypto-policy.toml must be allowed for that setting, or be covered by a
   legacy entry that has not expired. The value of a rollout flag ([rollout], section 12.3) too, even while it is off.
2. Code and configuration: a list of patterns finds algorithms named in the code (comments and docstrings are
   skipped), in ssh/ and in the scripts. Outside the registry (crypto_policy.py), every quantum-vulnerable or weak
   algorithm needs a legacy entry for that file. A forbidden one (SHA-1, MD5, ...) always fails.
Legacy entries themselves must have an expiry date, and for quantum-vulnerable algorithms that date may not be
later than `quantum_vulnerable_until` (NIST IR 8547). Exit code 1 if anything fails: that is what CI looks at.
Since section 13 the report ends with the watch list: every legacy entry still in use, why it stays, what it waits
for, and its review date. A review date that has passed is a note, not a failure (exercise 13, part B).

Standard library only, so it runs in any CI job with Python 3.11 or newer.
"""

from __future__ import annotations

import argparse
import datetime as dt
import io
import re
import sys
import tokenize
import tomllib
from collections import defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

# Algorithm names in the policy -> the families they belong to. Families decide what a legacy entry covers.
FAMILIES = {
    "ES256": ["ECDSA"], "ECDSA-P256": ["ECDSA"], "ECDSA-P384": ["ECDSA"],
    "RSA-2048": ["RSA"], "RSA-3072": ["RSA"], "RSA-1024": ["RSA"], "RSA-3072-PSS-SHA256": ["RSA"],
    "X25519": ["ECDH"], "X448": ["ECDH"], "P-256": ["ECDH"], "P-384": ["ECDH"], "secp256r1": ["ECDH"], "secp384r1": ["ECDH"],
    "harbor-backup-v1": ["RSA", "AES-128"],
    "SHA-1": ["SHA-1"], "MD5": ["MD5"], "TLSv1.2": ["TLS 1.2"], "TLSv1.1": ["TLSv1.1"], "TLSv1.0": ["TLSv1.0"],
}
QUANTUM_VULNERABLE = {"RSA", "ECDSA", "EdDSA", "ECDH"}

# Patterns for code. (family, regex). Python files are matched on code only: no comments, no docstrings.
PYTHON_PATTERNS = [
    ("SHA-1", r"\bhashes\.SHA1\b|\bhashlib\.sha1\b|[\"']SHA-?1[\"']"),
    ("MD5", r"\bhashes\.MD5\b|\bhashlib\.md5\b"),
    ("AES-128", r"AES-128|\bbit_length\s*=\s*128\b"),
    ("RSA", r"\brsa\.generate_private_key\b|\bpadding\.(OAEP|PSS|PKCS1v15)\b|\bRSA-\d{4}"),
    ("ECDSA", r"\bec\.generate_private_key\b|\bec\.ECDSA\b|\bSECP\d{3}R1\b|\bES256\b|\bECDSA-P\d{3}"),
    ("EdDSA", r"\bEd(25519|448)PrivateKey\b"),
    ("ECDH", r"\bX25519PrivateKey\b|\bset_ecdh_curve\("),
]
# SSH configuration and shell scripts: key types by their OpenSSH names. ssh-mldsa44-ed25519 is post-quantum hybrid.
SSH_PATTERNS = [
    ("EdDSA", r"(?<!mldsa44-)(?<!mldsa44_)\bed25519\b|ssh-ed25519"),
    ("RSA", r"\bssh-rsa\b|\brsa-sha2-\d+|\b-t\s+rsa\b"),
    ("ECDSA", r"\becdsa-sha2-nistp\d+|\b-t\s+ecdsa\b"),
    ("SHA-1", r"\bhmac-sha1\b|\bdiffie-hellman-group1"),
]


def code_lines(path: Path) -> list[tuple[int, str]]:
    """(line number, text) of the code in a file, without comments (and, for Python, without docstrings)."""
    text = path.read_text()
    if path.suffix != ".py":
        return [(i, line) for i, line in enumerate(text.splitlines(), 1)
                if line.strip() and not line.lstrip().startswith("#") and not line.lstrip().startswith("echo ")]
    lines = text.splitlines()
    statement_start = True  # a string that starts a statement is a docstring (or a bare string): not code
    for tok in tokenize.generate_tokens(io.StringIO(text).readline):
        if tok.type in (tokenize.NL, tokenize.ENCODING):
            continue
        if tok.type in (tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT):
            statement_start = True
            continue
        blank = tok.type == tokenize.COMMENT or (statement_start and tok.type == tokenize.STRING)
        statement_start = False
        if blank:  # replace the comment or docstring with spaces, keep everything else as written
            (r0, c0), (r1, c1) = tok.start, tok.end
            for r in range(r0, r1 + 1):
                line = lines[r - 1]
                start, end = (c0 if r == r0 else 0), (c1 if r == r1 else len(line))
                lines[r - 1] = line[:start] + " " * (end - start) + line[end:]
    return [(i, line) for i, line in enumerate(lines, 1) if line.strip()]


def scan_code(root: Path, rules: dict) -> list[tuple[str, int, str, str]]:
    """Every algorithm found: (file, line, family, text)."""
    found = []
    registry = set(rules.get("registry", [])) | set(rules.get("not_scanned", []))
    for top in rules.get("scan", []):
        for path in sorted((root / top).rglob("*")):
            rel = path.relative_to(root).as_posix()
            if not path.is_file() or rel in registry or "__pycache__" in rel:
                continue
            if path.suffix == ".py":
                patterns = PYTHON_PATTERNS
            elif path.suffix == ".sh" or path.parent.name == "ssh":
                patterns = SSH_PATTERNS
            else:
                continue
            for n, text in code_lines(path):
                for family, regex in patterns:
                    if re.search(regex, text):
                        found.append((rel, n, family, text.strip()))
    return found


def check_ssh_kex(sshd_config: str) -> list[str]:
    """Exercise 11, part B: problems with the SSH key exchange in an sshd_config text (empty list: fine).

    A KexAlgorithms line must put a post-quantum hybrid first (mlkem768x25519-sha256 or sntrup761x25519-sha512).
    No KexAlgorithms line is fine: OpenSSH 10 puts mlkem768x25519-sha256 first by default.
    """
    return []  # TODO (exercise 11, part B)


def review_due(entries: list[dict], today: dt.date) -> list[dict]:
    """Exercise 13, part B: the legacy entries that are due for review on `today`, earliest first (empty: none).

    Due: the review date is today or earlier, or the entry has no review date at all.
    """
    def when(e: dict) -> dt.date:
        return e["review"] if isinstance(e.get("review"), dt.date) else dt.date.min  # no review date: first

    return sorted((e for e in entries if when(e) <= today), key=lambda e: (when(e), e.get("id", "")))


class Report:
    def __init__(self):
        self.lines: list[str] = []
        self.failures = 0
        self.legacy_used: set[str] = set()

    def add(self, status: str, what: str, note: str = "") -> None:
        if status == "FAIL":
            self.failures += 1
        self.lines.append(f"  {status:<7} {what:<44} {note}".rstrip())


def run(root: Path, policy_path: Path, rules_path: Path, today: dt.date) -> Report:
    policy = tomllib.loads(policy_path.read_text())
    rules = tomllib.loads(rules_path.read_text())
    allowed, forbidden = rules["allowed"], set(rules.get("forbidden", []))
    limit = rules["quantum_vulnerable_until"]
    entries = rules.get("legacy", [])
    r = Report()

    # 0. The legacy entries themselves.
    for e in entries:
        if not isinstance(e.get("expires"), dt.date):
            r.add("FAIL", f"legacy {e.get('id')}", "no expiry date")
        elif set(e.get("uses", [])) & QUANTUM_VULNERABLE and e["expires"] > limit:
            r.add("FAIL", f"legacy {e['id']}", f"expires {e['expires']}, after {limit} (NIST IR 8547)")

    def covering(families: list[str], *, setting: str | None = None, file: str | None = None):
        """The legacy entry that allows this use: (entry, expired?) or (None, False)."""
        best = None
        for e in entries:
            if setting is not None and setting not in e.get("settings", []):
                continue
            if file is not None and (file not in e.get("files", []) or not set(families) <= set(e.get("uses", []))):
                continue
            expired = isinstance(e.get("expires"), dt.date) and e["expires"] < today
            if best is None or (best[1] and not expired):
                best = (e, expired)
        return best or (None, False)

    def judge(what: str, families: list[str], entry, expired: bool) -> None:
        if entry is None:
            r.add("FAIL", what, f"{', '.join(families)}: no legacy entry allows this here")
        elif expired:
            r.add("FAIL", what, f"{entry['id']} expired on {entry['expires']}")
        else:
            r.legacy_used.add(entry["id"])
            r.add("legacy", what, f"{entry['id']}, until {entry['expires']}")

    def check_value(setting: str, v, what: str) -> None:
        ok_values = allowed.get(setting, [])
        if v in forbidden:
            r.add("FAIL", what, "forbidden everywhere")
        elif v in ok_values:
            r.add("ok", what)
        else:
            entry, expired = covering(FAMILIES.get(v, [str(v)]), setting=f"{setting}={v}")
            if entry is None:
                r.add("FAIL", what, f"not allowed; allowed: {', '.join(x for x in ok_values if x) or '(none)'}")
            else:
                judge(what, FAMILIES.get(v, [str(v)]), entry, expired)

    # 1. Policy settings.
    r.lines.append("Policy settings")
    for setting in allowed:
        section, key = setting.split(".")
        value = policy.get(section, {}).get(key)
        for v in value if isinstance(value, list) else [value]:
            check_value(setting, v, f"{setting} = {v}" if v != "" else f"{setting} = (none)")
    # A rollout flag (section 12.3) is checked like the setting it changes, even while it is off: turning it on
    # is a one-line change that should not skip the review.
    flag = policy.get("rollout")
    if flag:
        if flag.get("setting") not in allowed:
            r.add("FAIL", f"rollout.setting = {flag.get('setting')}", "not a setting in [allowed]")
        else:
            for v in flag.get("value", []):
                check_value(flag["setting"], v, f"rollout {flag['setting']} = {v}")

    # 2. Code and configuration, grouped by file and family.
    r.lines.append("Code and configuration")
    grouped: dict[tuple[str, str], list[int]] = defaultdict(list)
    for file, line, family, _text in scan_code(root, rules):
        grouped[(file, family)].append(line)
    for (file, family), lines in sorted(grouped.items()):
        what = f"{file}:{lines[0]}" + (f" (+{len(lines) - 1})" if len(lines) > 1 else "")
        if family in forbidden or family in ("SHA-1", "MD5"):
            r.add("FAIL", f"{what}  {family}", "forbidden everywhere")
            continue
        entry, expired = covering([family], file=file)
        judge(f"{what}  {family}", [family], entry, expired)
    sshd = root / "ssh" / "sshd_config"
    if sshd.exists():
        for problem in check_ssh_kex(sshd.read_text()):
            r.add("FAIL", "ssh/sshd_config  key exchange", problem)

    # 3. Legacy entries that nothing uses any more can go; entries past their review date need a look.
    for e in entries:
        if e.get("id") not in r.legacy_used and isinstance(e.get("expires"), dt.date):
            r.lines.append(f"  note    legacy {e['id']} is not used any more: remove it")
    for e in review_due(entries, today):
        when = f"since {e['review']}" if isinstance(e.get("review"), dt.date) else "(no review date)"
        r.lines.append(f"  note    legacy {e['id']}: review due {when}")
    return r


def watch_list(entries: list[dict]) -> list[str]:
    """Section 13: every legacy entry still in use, why it stays and when we look at it again."""
    lines = ["Watch list: why each legacy entry stays, and when we look at it again"]
    for e in sorted(entries, key=lambda e: (str(e.get("review", "")), e["id"])):
        lines.append(f"  {e['id']:<22} {e.get('owner', ''):<13} review {e.get('review', '(none)')}   expires {e['expires']}")
        lines.append(f"    why: {e.get('why', '')}")
        if e.get("waits_for"):
            lines.append(f"    waits for: {e['waits_for']}")
    return lines


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", type=Path, default=REPO)
    ap.add_argument("--policy", type=Path)
    ap.add_argument("--rules", type=Path)
    ap.add_argument("--today", type=dt.date.fromisoformat, default=dt.date.today())
    args = ap.parse_args(argv)
    policy = args.policy or args.root / "config/crypto-policy.toml"
    rules = args.rules or args.root / "config/crypto-rules.toml"
    print(f"crypto check: {policy.relative_to(args.root) if policy.is_relative_to(args.root) else policy} and the code, "
          f"against {rules.relative_to(args.root) if rules.is_relative_to(args.root) else rules} (today {args.today})")
    r = run(args.root, policy, rules, args.today)
    print("\n".join(r.lines))
    entries = [e for e in tomllib.loads(rules.read_text()).get("legacy", []) if e.get("id") in r.legacy_used]
    if entries:
        print("\n".join(watch_list(entries)))
    nxt = min(entries, key=lambda e: e["expires"], default=None)
    upcoming = f"; next expiry: {nxt['id']} on {nxt['expires']} ({(nxt['expires'] - args.today).days} days)" if nxt and nxt["expires"] >= args.today else ""
    if r.failures:
        print(f"== FAIL: {r.failures} problem{'s' if r.failures != 1 else ''}")
        return 1
    print(f"== PASS: {len(r.legacy_used)} legacy entries in use{upcoming}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
