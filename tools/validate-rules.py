#!/usr/bin/env python3
"""Validate public proxy rules and guard against accidental secret/private asset leaks."""

from __future__ import annotations

import ipaddress
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = REPO_ROOT / "rules"
DENYLIST_PATH = Path.home() / ".config" / "proxy-dr" / "local-denylist.txt"

DOMAIN_FILE = "quic-block-domains.txt"
ALLOWED_CLASSICAL_TYPES = {
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-REGEX",
    "IP-CIDR",
    "IP-CIDR6",
    "IP-ASN",
}
ALLOWED_PUBLIC_NETWORKS = [
    ipaddress.ip_network("160.79.104.0/21"),  # Anthropic published egress CIDR
]

SECRET_PATTERNS = [
    ("UUID", re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")),
    ("PROXY_URI", re.compile(r"\b(?:vless|vmess|trojan|hysteria2|hy2|tuic|anytls|ss)://[A-Za-z0-9%_@.:-]+", re.I)),
    ("API_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("MAC_ADDRESS", re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")),
    ("SUB_URL", re.compile(r"https?://[^\s'\"]+/s/clashMeta/", re.I)),
]
IPV4_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})(?:/\d{1,2})?\b")


def load_denylist() -> list[str]:
    if not DENYLIST_PATH.exists():
        return []
    out: list[str] = []
    for raw in DENYLIST_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
        item = raw.strip()
        if item and not item.startswith("#") and len(item) >= 6:
            out.append(item.lower())
    return out


def is_allowed_ip(cidr_or_ip: str) -> bool:
    try:
        net = ipaddress.ip_network(cidr_or_ip, strict=False)
    except ValueError:
        return False
    for allowed in ALLOWED_PUBLIC_NETWORKS:
        if net.subnet_of(allowed):
            return True
    return False


def validate_file(path: Path, denylist: list[str]) -> list[str]:
    errors: list[str] = []
    rel = path.relative_to(REPO_ROOT).as_posix()
    text = path.read_text(encoding="utf-8")
    seen: set[str] = set()

    for idx, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue

        # Secret/denylist guard (never echoes matched text)
        for name, rx in SECRET_PATTERNS:
            if rx.search(line):
                errors.append(f"{rel}:{idx} [SECRET:{name}]")
        lower = line.lower()
        for d_idx, item in enumerate(denylist, 1):
            if item in lower:
                errors.append(f"{rel}:{idx} [LOCAL_DENYLIST_{d_idx}]")
                break

        # Duplicate check (only inside rule files)
        if path.parent == RULES_DIR:
            if line in seen:
                errors.append(f"{rel}:{idx} [DUPLICATE]")
            seen.add(line)

        if path.parent == RULES_DIR:
            if path.name == DOMAIN_FILE:
                if not re.match(r"^\+\.[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", line):
                    errors.append(f"{rel}:{idx} [BAD_DOMAIN_FORMAT]")
            else:
                parts = line.split(",")
                rtype = parts[0]
                if rtype not in ALLOWED_CLASSICAL_TYPES or len(parts) < 2:
                    errors.append(f"{rel}:{idx} [BAD_CLASSICAL_RULE]")
                if rtype == "IP-CIDR":
                    if not is_allowed_ip(parts[1]):
                        errors.append(f"{rel}:{idx} [NON_ALLOWLISTED_IP_CIDR]")
                elif rtype == "IP-ASN":
                    if not parts[1].isdigit():
                        errors.append(f"{rel}:{idx} [BAD_ASN]")
                elif rtype in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX"):
                    if not parts[1]:
                        errors.append(f"{rel}:{idx} [EMPTY_VALUE]")
                    if len(parts) > 2:
                        errors.append(f"{rel}:{idx} [UNEXPECTED_POLICY_TARGET]")
        else:
            for ip in IPV4_RE.findall(line):
                if not is_allowed_ip(ip):
                    errors.append(f"{rel}:{idx} [NON_ALLOWLISTED_IP]")
    return errors


def main() -> int:
    denylist = load_denylist()
    rule_files = sorted(RULES_DIR.glob("*"))
    if not rule_files:
        print("ERROR: no rule files found under rules/", file=sys.stderr)
        return 1

    all_errors: list[str] = []
    scan_paths = list(rule_files) + [REPO_ROOT / "README.md"]
    for p in scan_paths:
        if p.is_file():
            all_errors.extend(validate_file(p, denylist))

    if all_errors:
        print(f"RULE VALIDATION FAILED: {len(all_errors)} issue(s):", file=sys.stderr)
        for err in all_errors:
            print(f"  {err}", file=sys.stderr)
        return 1

    total_rules = 0
    for p in rule_files:
        if p.is_file():
            cnt = sum(1 for l in p.read_text(encoding="utf-8").splitlines() if l.strip() and not l.strip().startswith("#"))
            total_rules += cnt
            print(f"  OK {p.name}: {cnt} entries")
    print(f"VALIDATION OK: {len(rule_files)} rule files, {total_rules} entries (denylist entries: {len(denylist)}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
