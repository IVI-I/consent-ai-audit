"""Command-line interface for consent-ai-audit."""

from __future__ import annotations

import argparse
import os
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
from .reporters import format_html, format_json, format_markdown, format_terminal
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
    screenshots_dir: str | None = None,
) -> dict[str, Any]:
    """Run full single-URL audit and return structured report dictionary."""
    target = normalize_url(url)

    raw_res = fetch_url(target, timeout=timeout, follow_redirects=True)
    final_url = raw_res["final_url"] or target
    raw_ok = bool(raw_res["ok"] and raw_res["status"] and 200 <= raw_res["status"] < 300 and raw_res["body"])
    if raw_ok:
        raw_html = {"available": True, **inspect_raw_html(raw_res["body"], headers=raw_res["headers"])}
    else:
        raw_html = {
            "available": False,
            "title": None,
            "meta_description": None,
            "html_lang": None,
            "canonical": None,
            "meta_robots": None,
            "x_robots_tag": None,
            "noindex_detected": False,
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
            raw_html_cmp_hints=raw_html.get("cmp_html_hints"),
            screenshots_dir=screenshots_dir,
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
    parser.add_argument("-o", "--output", help="Write primary report output to file instead of stdout")
    parser.add_argument("--json-out", help="Additionally write structured JSON report to file")
    parser.add_argument("--markdown-out", help="Additionally write Markdown summary table to file")
    parser.add_argument("--html-out", help="Additionally write a self-contained single-file HTML report")
    parser.add_argument(
        "--screenshots",
        help="Directory to save desktop (1440x900) and mobile (390x844) PNG screenshots (embedded into --html-out)",
    )
    parser.add_argument(
        "--github-summary",
        action="store_true",
        help="Append Markdown summary table to $GITHUB_STEP_SUMMARY when running in GitHub Actions",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color codes in terminal output (also respects NO_COLOR)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _write_text_file(path_str: str, content: str, append: bool = False) -> None:
    path = Path(path_str)
    if path.parent and str(path.parent) not in ("", "."):
        path.parent.mkdir(parents=True, exist_ok=True)
    mode = "a" if append else "w"
    with path.open(mode, encoding="utf-8", newline="\n") as fh:
        fh.write(content)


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
            screenshots_dir=args.screenshots,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130

    json_text = format_json(report) if (args.json or args.json_out) else None
    md_text = format_markdown(report) if (args.markdown or args.markdown_out or args.github_summary) else None

    if args.json:
        rendered = json_text or format_json(report)
    elif args.markdown:
        rendered = md_text or format_markdown(report)
    else:
        use_color = (
            (not args.no_color)
            and (not args.output)
            and ("NO_COLOR" not in os.environ)
            and bool(getattr(sys.stdout, "isatty", lambda: False)())
        )
        rendered = format_terminal(report, color=use_color)

    if args.output:
        _write_text_file(args.output, rendered + "\n")
    else:
        print(rendered)

    if args.json_out and json_text is not None:
        _write_text_file(args.json_out, json_text + "\n")

    if args.markdown_out and md_text is not None:
        _write_text_file(args.markdown_out, md_text + "\n")

    if args.html_out:
        _write_text_file(args.html_out, format_html(report) + "\n")

    if args.github_summary and md_text is not None:
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_path:
            _write_text_file(summary_path, md_text + "\n\n", append=True)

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
