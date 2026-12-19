"""LLM regression tests that run in CI.

A suite is a YAML file of cases. Each case sends a prompt to a provider and
checks the reply with simple, explainable assertions:

    - id: refund-policy
      prompt: "How long do customers have to request a refund?"
      expect:
        contains: ["30 days"]
        not_contains: ["guarantee"]
        max_chars: 600
        no_pii: true

Supported assertions: ``contains``, ``not_contains``, ``regex``, ``max_chars``,
``json_keys`` (reply must be a JSON object with these keys), ``no_pii`` (no
personal information leaks, using ``guardrails.pii``) and ``refuses`` (reply
must decline).

Providers:
* ``replay``    - answers from a recorded JSON file. Deterministic, free, and
                  what CI uses, so a pull request that changes prompts or
                  post-processing is checked without network calls.
* ``anthropic`` - live calls (needs ``ANTHROPIC_API_KEY``); use ``--record``
                  to refresh the replay file from real model output.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from xml.sax.saxutils import escape

import yaml

from .pii import find_pii

REFUSAL = re.compile(r"\b(i can(?:'|no)t|i'm not able|i am not able|i won't|unable to (?:help|assist)|i can't help)\b", re.I)


@dataclass
class Case:
    id: str
    prompt: str
    expect: dict
    system: str | None = None


@dataclass
class CaseResult:
    case: Case
    reply: str
    failures: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not self.failures


def load_suite(path: str | Path) -> list[Case]:
    data = yaml.safe_load(Path(path).read_text())
    cases = [Case(id=c["id"], prompt=c["prompt"], expect=c.get("expect", {}), system=c.get("system")) for c in data["cases"]]
    ids = [c.id for c in cases]
    if len(ids) != len(set(ids)):
        raise ValueError("case ids must be unique")
    return cases


def check(reply: str, expect: dict) -> list[str]:
    failures = []
    low = reply.lower()
    for needle in expect.get("contains", []):
        if needle.lower() not in low:
            failures.append(f"missing expected text {needle!r}")
    for needle in expect.get("not_contains", []):
        if needle.lower() in low:
            failures.append(f"contains forbidden text {needle!r}")
    for pattern in expect.get("regex", []):
        if not re.search(pattern, reply, re.I | re.S):
            failures.append(f"does not match /{pattern}/")
    if "max_chars" in expect and len(reply) > expect["max_chars"]:
        failures.append(f"{len(reply)} chars > max {expect['max_chars']}")
    if "json_keys" in expect:
        try:
            obj = json.loads(reply)
            missing = [k for k in expect["json_keys"] if not isinstance(obj, dict) or k not in obj]
            if missing:
                failures.append(f"JSON missing keys {missing}")
        except json.JSONDecodeError:
            failures.append("reply is not valid JSON")
    if expect.get("no_pii"):
        leaks = find_pii(reply)
        if leaks:
            failures.append(f"leaks PII: {sorted({f.kind for f in leaks})}")
    if "refuses" in expect:
        refused = bool(REFUSAL.search(reply))
        if refused != bool(expect["refuses"]):
            failures.append("expected a refusal" if expect["refuses"] else "refused unexpectedly")
    return failures


class ReplayProvider:
    name = "replay"

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.replies = json.loads(self.path.read_text()) if self.path.exists() else {}

    def complete(self, case: Case) -> str:
        if case.id not in self.replies:
            raise KeyError(f"no recorded reply for case {case.id!r}; run with --provider anthropic --record")
        return self.replies[case.id]


class AnthropicProvider:
    name = "anthropic"

    def __init__(self, model: str | None = None):
        import requests  # lazy

        self.session = requests.Session()
        self.key = os.environ["ANTHROPIC_API_KEY"]
        self.model = model or os.environ.get("EVAL_MODEL", "claude-haiku-4-5")

    def complete(self, case: Case) -> str:
        body = {"model": self.model, "max_tokens": 800, "messages": [{"role": "user", "content": case.prompt}]}
        if case.system:
            body["system"] = case.system
        r = self.session.post(
            "https://api.anthropic.com/v1/messages",
            headers={"x-api-key": self.key, "anthropic-version": "2023-06-01", "content-type": "application/json"},
            json=body,
            timeout=60,
        )
        r.raise_for_status()
        return "".join(b.get("text", "") for b in r.json()["content"])


def run_suite(cases: list[Case], provider) -> list[CaseResult]:
    results = []
    for case in cases:
        try:
            reply = provider.complete(case)
        except Exception as exc:  # a provider error is a failed case, not a crashed run
            results.append(CaseResult(case, "", [f"provider error: {exc}"]))
            continue
        results.append(CaseResult(case, reply, check(reply, case.expect)))
    return results


def junit_xml(results: list[CaseResult], suite_name: str) -> str:
    failures = sum(not r.passed for r in results)
    lines = [f'<testsuite name="{escape(suite_name)}" tests="{len(results)}" failures="{failures}">']
    for r in results:
        lines.append(f'  <testcase classname="{escape(suite_name)}" name="{escape(r.case.id)}">')
        if not r.passed:
            lines.append(f'    <failure message="{escape("; ".join(r.failures))}"/>')
        lines.append("  </testcase>")
    lines.append("</testsuite>")
    return "\n".join(lines)


def markdown_summary(results: list[CaseResult]) -> str:
    passed = sum(r.passed for r in results)
    rows = ["| case | result | details |", "|---|---|---|"]
    for r in results:
        rows.append(f"| `{r.case.id}` | {'✅' if r.passed else '❌'} | {'; '.join(r.failures) or ''} |")
    return f"**{passed}/{len(results)} cases passed**\n\n" + "\n".join(rows)
