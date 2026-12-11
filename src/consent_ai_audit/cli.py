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
    detect_bot_challenge,
    fetch_url,
    inspect_raw_html,
    parse_proxy_for_playwright,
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
    proxy: str | None = None,
    allow_skipped: bool = False,
) -> dict[str, Any]:
    """Run full single-URL audit and return structured report dictionary."""
    target = normalize_url(url)
    proxy_clean = proxy.strip() if isinstance(proxy, str) and proxy.strip() else None
    if proxy_clean:
        parse_proxy_for_playwright(proxy_clean)

    raw_res = fetch_url(target, timeout=timeout, follow_redirects=True, proxy=proxy_clean)
    final_url = raw_res["final_url"] or target
    raw_challenge = detect_bot_challenge(raw_res["status"], raw_res["headers"], body=raw_res["body"])
    raw_ok = bool(
        raw_res["ok"]
        and raw_res["status"]
        and 200 <= raw_res["status"] < 300
        and raw_res["body"]
        and not raw_challenge["detected"]
    )
    if raw_ok:
        raw_html = {
            "available": True,
            "bot_challenge": raw_challenge,
            **inspect_raw_html(raw_res["body"], headers=raw_res["headers"]),
        }
    else:
        raw_html = {
            "available": False,
            "bot_challenge": raw_challenge,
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

    gclid_http = check_gclid_redirect_chain(target, timeout=timeout, proxy=proxy_clean)
    ai_and_robots = check_robots_and_ai_files(final_url, raw_res["headers"], timeout=timeout, proxy=proxy_clean)

    if use_browser:
        browser = run_browser_audit(
            final_url,
            timeout_sec=timeout,
            interactive=interactive,
            browser_channel=browser_channel,
            raw_html_cmp_hints=raw_html.get("cmp_html_hints"),
            screenshots_dir=screenshots_dir,
            proxy=proxy_clean,
        )
    else:
        browser = {"available": False, "error": "disabled via --no-browser"}

    requested_mode = "full-browser" if use_browser else "http-only"
    if browser.get("available"):
        effective_mode = "full-browser"
    elif use_browser:
        effective_mode = (
            "inconclusive (bot-challenge)"
            if (browser.get("bot_challenge") or {}).get("detected")
            else "inconclusive (browser-error)"
        )
    else:
        effective_mode = "http-only (bot-challenge)" if raw_challenge["detected"] else "http-only"

    report: dict[str, Any] = {
        "meta": {
            "tool": "consent-ai-audit",
            "tool_version": __version__,
            "methodology_ref": "FW-TR-2026-01 (DOI: 10.5281/zenodo.24899638)",
            "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "target_url": target,
            "final_url": browser.get("landing_url") or final_url,
            "http_status": raw_res["status"],
            "requested_mode": requested_mode,
            "mode": effective_mode,
            "proxy_used": bool(proxy_clean),
        },
        "raw_html": raw_html,
        "gclid_http": gclid_http,
        "ai_and_robots": ai_and_robots,
        "browser": browser,
    }
    report["summary"] = build_audit_summary(
        report,
        fail_on_rules=fail_on,
        allow_skipped=allow_skipped,
    )
    return report


def build_parser() -> argparse.ArgumentParser:
    rule_list = ", ".join(["core", "all", *FAIL_ON_RULES.keys()])
    parser = argparse.ArgumentParser(
        prog="consent-ai-audit",
        description=(
            "Fail-closed single-URL web measurement auditor for pre-consent tracking, Google Consent Mode v2, "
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
        help=(
            f"Fail-closed CI regression gate ({rule_list}). "
            "Exits 1 if any rule triggers, 3 if a rule is skipped/inconclusive (unless --allow-skipped), "
            "2 on invalid config, 0 when passing or omitted."
        ),
    )
    parser.add_argument(
        "--allow-skipped",
        action="store_true",
        help="Allow skipped/inconclusive --fail-on rules to exit 0 instead of failing closed with exit code 3",
    )
    parser.add_argument(
        "--proxy",
        default=None,
        help="Optional HTTP/HTTPS proxy URL for both Playwright and urllib (e.g. http://user:pass@eu-proxy.example:8080)",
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
        if args.no_browser and args.interactive:
            raise ValueError("--interactive requires browser mode and cannot be used with --no-browser.")
        fail_on_rules = parse_fail_on_rules(
            args.fail_on,
            use_browser=not args.no_browser,
            interactive=args.interactive,
        )
        if args.proxy:
            parse_proxy_for_playwright(args.proxy)
        report = audit_url(
            args.url,
            use_browser=not args.no_browser,
            interactive=args.interactive,
            timeout=args.timeout,
            browser_channel=args.browser_channel,
            fail_on=fail_on_rules,
            screenshots_dir=args.screenshots,
            proxy=args.proxy,
            allow_skipped=args.allow_skipped,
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

    if gate.get("inconclusive"):
        print(
            f"CI gate inconclusive (--fail-on): skipped {', '.join(gate['skipped'])} "
            "(re-run with --allow-skipped to permit skipped rules)",
            file=sys.stderr,
        )
        return 3

    return 0


if __name__ == "__main__":
    sys.exit(main())
