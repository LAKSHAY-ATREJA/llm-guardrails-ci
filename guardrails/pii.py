"""Detect and redact personal information before text reaches an LLM or a log.

Australian identifiers are validated with their official check-digit
algorithms, so a random 9-digit number is not flagged as a Tax File Number:

* TFN      - 9 digits, weights 1,4,3,7,5,8,6,9,10, sum divisible by 11
* ABN      - 11 digits, subtract 1 from the first digit, weights
             10,1,3,5,7,9,11,13,15,17,19, sum divisible by 89
* Medicare - 10 digits (optional 11th IRN), first digit 2-6, 9th digit is
             (d1*1 + d2*3 + d3*7 + d4*9 + d5*1 + d6*3 + d7*7 + d8*9) mod 10
* Cards    - 13-19 digits passing the Luhn check

Email addresses and Australian phone numbers are matched by pattern.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    kind: str
    start: int
    end: int
    text: str


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


def is_tfn(s: str) -> bool:
    d = _digits(s)
    if len(d) != 9:
        return False
    weights = (1, 4, 3, 7, 5, 8, 6, 9, 10)
    return sum(int(x) * w for x, w in zip(d, weights)) % 11 == 0


def is_abn(s: str) -> bool:
    d = _digits(s)
    if len(d) != 11 or d[0] == "0":
        return False
    nums = [int(x) for x in d]
    nums[0] -= 1
    weights = (10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19)
    return sum(n * w for n, w in zip(nums, weights)) % 89 == 0


def is_medicare(s: str) -> bool:
    d = _digits(s)
    if len(d) not in (10, 11) or d[0] not in "23456":
        return False
    weights = (1, 3, 7, 9, 1, 3, 7, 9)
    return sum(int(x) * w for x, w in zip(d[:8], weights)) % 10 == int(d[8])


def luhn(s: str) -> bool:
    d = _digits(s)
    if not 13 <= len(d) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(d)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


# (kind, pattern, validator). Order matters: longer / more specific first.
_DETECTORS = (
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), None),
    ("CARD", re.compile(r"\b(?:\d[ -]?){12,18}\d\b"), luhn),
    ("ABN", re.compile(r"\b\d{2}[ ]?\d{3}[ ]?\d{3}[ ]?\d{3}\b"), is_abn),
    ("MEDICARE", re.compile(r"\b[2-6]\d{3}[ ]?\d{5}[ ]?\d(?:[ -]?\d)?\b"), is_medicare),
    ("TFN", re.compile(r"\b\d{3}[ ]?\d{3}[ ]?\d{3}\b"), is_tfn),
    ("PHONE_AU", re.compile(r"(?<!\d)(?:\+?61[ ]?|0)[2-478](?:[ -]?\d){8}(?!\d)"), None),
)


def find_pii(text: str) -> list[Finding]:
    findings: list[Finding] = []
    taken: list[tuple[int, int]] = []
    for kind, pattern, validator in _DETECTORS:
        for m in pattern.finditer(text):
            if any(m.start() < e and s < m.end() for s, e in taken):
                continue  # already claimed by a more specific detector
            if validator and not validator(m.group()):
                continue
            findings.append(Finding(kind, m.start(), m.end(), m.group()))
            taken.append((m.start(), m.end()))
    return sorted(findings, key=lambda f: f.start)


def redact(text: str, findings: list[Finding] | None = None) -> str:
    """Replace each finding with a typed placeholder, e.g. ``[TFN]``."""
    findings = find_pii(text) if findings is None else findings
    out, last = [], 0
    for f in sorted(findings, key=lambda f: f.start):
        out.append(text[last:f.start])
        out.append(f"[{f.kind}]")
        last = f.end
    out.append(text[last:])
    return "".join(out)
