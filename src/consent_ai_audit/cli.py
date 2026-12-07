"""Command-line interface for consent-ai-audit."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import __version__
from .browser_audit import run_browser_audit
from .http_checks import (
    check_gclid_redirect_chain,
    check_robots_and_ai_files,
    fetch_url,
    inspect_raw_html,
)
from .reporters import format_json, format_markdown, format_terminal
from .scoring import FAIL_ON_RULES, build_audit_summary, parse_fail_on_rules


def normalize_url(raw_url: str) -> str:
    u = raw_url.strip()
    if not u.startswith(("http://", "https://")):
        u = "https://" + u
    parsed = urlparse(u)
    if not parsed.hostname:
        raise ValueError(f"Invalid URL: {raw_url!r}")
    return u


def audit_url(
    url: str,
    use_browser: bool = True,
    interactive: bool = False,
    timeout: float = 20.0,
    browser_channel: str | None = None,
    fail_on: list[str] | None = None,
) -> dict[str, Any]:
    """Run full single-URL audit and return structured report dictionary."""
    target = normalize_url(url)

    raw_res = fetch_url(target, timeout=timeout, follow_redirects=True)
    final_url = raw_res["final_url"] or target
    raw_html = inspect_raw_html(raw_res["body"]) if raw_res["body"] else {
        "h1_present": False,
        "h1_count": 0,
        "h1_first": None,
        "schema_jsonld_present": False,
        "schema_jsonld_types": [],
        "word_count": 0,
        "tdm_reservation_meta": None,
        "cmp_html_hints": [],
    }

    gclid_http = check_gclid_redirect_chain(target, timeout=timeout)
    ai_and_robots = check_robots_and_ai_files(final_url, raw_res["headers"], timeout=timeout)

    if use_browser:
        browser = run_browser_audit(
            final_url,
            timeout_sec=timeout,
            interactive=interactive,
            browser_channel=browser_channel,
        )
    else:
        browser = {"available": False, "error": "disabled via --no-browser"}

    report: dict[str, Any] = {
        "meta": {
            "tool": "consent-ai-audit",
            "tool_version": __version__,
            "methodology_ref": "FW-TR-2026-01 (DOI: 10.5281/zenodo.24899638)",
            "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "target_url": target,
            "final_url": browser.get("landing_url") or final_url,
            "http_status": raw_res["status"],
            "mode": "full-browser" if browser.get("available") else "http-only",
        },
        "raw_html": raw_html,
        "gclid_http": gclid_http,
        "ai_and_robots": ai_and_robots,
        "browser": browser,
    }
    report["summary"] = build_audit_summary(report, fail_on_rules=fail_on)
    return report


def build_parser() -> argparse.ArgumentParser:
    rule_list = ", ".join(["all", *FAIL_ON_RULES.keys()])
    parser = argparse.ArgumentParser(
        prog="consent-ai-audit",
        description=(
            "Single-URL web measurement auditor for pre-consent tracking, Google Consent Mode v2, "
            "sGTM IP-prefix exposure, GCLID redirect survival, mobile banner UX, and AI crawler directives."
        ),
    )
    parser.add_argument("url", help="Target URL to audit (e.g. https://example.com)")
    parser.add_argument("--json", action="store_true", help="Output structured JSON report")
    parser.add_argument("--markdown", action="store_true", help="Output Markdown summary table")
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Skip Chromium/Playwright and run fast HTTP, DNS, GCLID, robots.txt, /llms.txt, and raw-HTML checks only",
    )
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="Also click a detected layer-1 reject button and check for post-reject Tier 1 signals",
    )
    parser.add_argument(
        "--fail-on",
        default=None,
        help=f"CI regression gate: exit with code 1 if any listed rule triggers ({rule_list})",
    )
    parser.add_argument(
        "--browser-channel",
        default=None,
        help="Optional Playwright browser channel (e.g. 'chrome' or 'msedge' to reuse a local browser install)",
    )
    parser.add_argument("--timeout", type=float, default=20.0, help="Per-check timeout in seconds (default: 20)")
    parser.add_argument("-o", "--output", help="Write report output to file instead of stdout")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        fail_on_rules = parse_fail_on_rules(args.fail_on)
        report = audit_url(
            args.url,
            use_browser=not args.no_browser,
            interactive=args.interactive,
            timeout=args.timeout,
            browser_channel=args.browser_channel,
            fail_on=fail_on_rules,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130

    if args.json:
        rendered = format_json(report)
    elif args.markdown:
        rendered = format_markdown(report)
    else:
        rendered = format_terminal(report)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    gate = report["summary"].get("gate", {})
    if gate.get("failed"):
        print(
            f"CI gate failed (--fail-on): {', '.join(gate['triggered'])}",
            file=sys.stderr,
        )
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
