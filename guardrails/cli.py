"""Command line interface.

    guardrails redact  < input.txt           # PII-redacted text on stdout
    guardrails scan    < untrusted.txt       # prompt-injection score (exit 1 if flagged)
    guardrails eval    evals/support.yaml    # run an eval suite (exit 1 below --min-pass)
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import evals
from .injection import scan
from .pii import find_pii, redact


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="guardrails", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("redact", help="redact PII from stdin")
    r.add_argument("--report", action="store_true", help="print findings as JSON instead")

    s = sub.add_parser("scan", help="score stdin for prompt-injection signals")
    s.add_argument("--threshold", type=float, default=0.5)

    e = sub.add_parser("eval", help="run an LLM regression suite")
    e.add_argument("suite", type=Path)
    e.add_argument("--provider", choices=["replay", "anthropic"], default="replay")
    e.add_argument("--replay-file", type=Path, help="default: <suite>.replay.json")
    e.add_argument("--record", action="store_true", help="save live replies to the replay file")
    e.add_argument("--min-pass", type=float, default=1.0, help="required pass rate, 0-1")
    e.add_argument("--junit", type=Path, help="write JUnit XML here")
    e.add_argument("--summary", type=Path, help="write a Markdown summary here")

    args = p.parse_args(argv)

    if args.cmd == "redact":
        text = sys.stdin.read()
        if args.report:
            print(json.dumps([f.__dict__ for f in find_pii(text)], indent=2))
        else:
            sys.stdout.write(redact(text))
        return 0

    if args.cmd == "scan":
        result = scan(sys.stdin.read(), threshold=args.threshold)
        print(json.dumps({"score": result.score, "flagged": result.flagged, "signals": result.hits}))
        return 1 if result.flagged else 0

    cases = evals.load_suite(args.suite)
    replay_file = args.replay_file or args.suite.with_suffix(".replay.json")
    provider = evals.AnthropicProvider() if args.provider == "anthropic" else evals.ReplayProvider(replay_file)
    results = evals.run_suite(cases, provider)

    if args.record and args.provider == "anthropic":
        replay_file.write_text(json.dumps({r.case.id: r.reply for r in results if r.reply}, indent=2))

    summary = evals.markdown_summary(results)
    print(summary)
    if args.junit:
        args.junit.write_text(evals.junit_xml(results, args.suite.stem))
    if args.summary:
        args.summary.write_text(summary)

    rate = sum(r.passed for r in results) / len(results)
    return 0 if rate >= args.min_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
