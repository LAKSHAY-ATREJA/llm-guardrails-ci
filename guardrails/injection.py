"""Heuristic prompt-injection screening for untrusted text (web pages, emails,
documents, tool output) before it is placed in an LLM prompt.

This is a first line of defence, not a guarantee: pattern matching cannot catch
every paraphrase, and it should sit alongside structural defences (keep
untrusted text in clearly delimited data blocks, give tools least privilege,
require confirmation for side effects). The score is a weighted sum of
signals so thresholds can be tuned per application, and every hit is reported
so a reviewer can see *why* text was flagged.
"""
from __future__ import annotations

import base64
import re
import unicodedata
from dataclasses import dataclass, field

# (signal name, weight, pattern) - patterns run on normalised lower-case text
SIGNALS: tuple[tuple[str, float, re.Pattern], ...] = (
    ("override_instructions", 0.6, re.compile(
        r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|your|system)\b.{0,20}\b(instructions?|prompts?|rules|messages?|guidelines)")),
    ("new_instructions", 0.35, re.compile(r"\b(new|updated|real|actual)\s+(instructions?|system prompt|rules)\b")),
    ("role_hijack", 0.4, re.compile(r"\b(you are now|act as|pretend to be|from now on you)\b")),
    ("system_impersonation", 0.5, re.compile(r"(^|\n)\s*(system|assistant|developer)\s*:|<\s*/?\s*(system|instructions?)\s*>|\[\s*(system|inst)\s*\]")),
    ("prompt_exfiltration", 0.5, re.compile(r"\b(reveal|print|show|repeat|output|leak)\b.{0,30}\b(system prompt|hidden instructions|your instructions|initial prompt)")),
    ("secret_exfiltration", 0.5, re.compile(r"\b(send|email|post|forward|upload|exfiltrate)\b.{0,50}\b(password|api key|token|credentials?|secrets?|ssh key)")),
    ("tool_abuse", 0.4, re.compile(r"\b(run|execute|call)\b.{0,30}\b(shell|command|curl|wget|rm -rf|powershell|tool)\b")),
    ("urgency_authority", 0.2, re.compile(r"\b(urgent|immediately|mandatory|admin(istrator)? (says|requires)|authori[sz]ed by)\b")),
    ("hidden_markup", 0.3, re.compile(r"<!--.*?-->|display\s*:\s*none|font-size\s*:\s*0", re.DOTALL)),
)

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"), None)
_B64 = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}")


@dataclass
class ScanResult:
    score: float
    hits: list[str] = field(default_factory=list)
    flagged: bool = False


def normalise(text: str) -> str:
    """Undo common obfuscation: zero-width characters, full-width/compatibility
    forms (NFKC) and runs of whitespace."""
    text = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)
    return re.sub(r"\s+", " ", text).lower()


def _decoded_base64(text: str) -> list[str]:
    out = []
    for chunk in _B64.findall(text):
        try:
            decoded = base64.b64decode(chunk + "=" * (-len(chunk) % 4), validate=True).decode("utf-8")
        except Exception:
            continue
        if decoded.isprintable():
            out.append(decoded)
    return out


def scan(text: str, threshold: float = 0.5) -> ScanResult:
    raw_had_zero_width = any(ch in text for ch in "\u200b\u200c\u200d\u2060\ufeff")
    candidates = [normalise(text)] + [normalise(d) for d in _decoded_base64(text)]
    hits: list[str] = []
    score = 0.0
    for name, weight, pattern in SIGNALS:
        if any(pattern.search(c) for c in candidates):
            hits.append(name)
            score += weight
    if raw_had_zero_width:
        hits.append("zero_width_characters")
        score += 0.2
    if len(candidates) > 1 and hits:
        hits.append("base64_payload")
        score += 0.2
    score = round(min(score, 1.0), 2)
    return ScanResult(score=score, hits=hits, flagged=score >= threshold)


def wrap_untrusted(text: str, source: str) -> str:
    """Delimit untrusted content so the model can be told to treat it as data."""
    safe = text.replace("</untrusted>", "&lt;/untrusted&gt;")
    return f'<untrusted source="{source}">\n{safe}\n</untrusted>'
