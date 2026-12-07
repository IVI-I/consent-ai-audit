"""Terminal, JSON, and Markdown formatters for audit reports."""

from __future__ import annotations

import json
from typing import Any


def format_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False)


def _yn(val: bool | None, yes: str = "YES", no: str = "NO", na: str = "n/a") -> str:
    if val is None:
        return na
    return yes if val else no


def format_terminal(report: dict[str, Any]) -> str:
    lines: list[str] = []
    meta = report["meta"]
    summary = report["summary"]
    browser = report["browser"]
    gclid = report["gclid_http"]
    ai = report["ai_and_robots"]
    robots = ai["robots_txt"]
    llms = ai["llms_txt"]
    raw_html = report["raw_html"]

    lines.append("=" * 78)
    lines.append(f"consent-ai-audit v{meta['tool_version']}  |  {meta['target_url']}")
    lines.append(f"Mode: {meta['mode']}  |  Final URL: {meta['final_url']}  |  HTTP {meta['http_status']}")
    lines.append("=" * 78)

    lines.append("\n[1] COLD-LOAD CONSENT & TRACKING")
    if browser.get("available"):
        cold = browser["cold_load"]
        cmp_info = browser["cmp"]
        sgtm = browser["sgtm"]
        lines.append(f"  Exclusive Cold-Load Tier : {cold['cold_tier_exclusive']}")
        lines.append(f"  Tier 1 Pre-Consent       : {_yn(cold['tier1_cold_load'])}")
        lines.append(f"  Tracking Cookies         : {', '.join(cold['tracking_cookies']) or 'none'}")
        lines.append(f"  Tier 1 Beacons           : {len(cold['tier1_beacons'])} ({', '.join(sorted({b['vendor'] for b in cold['tier1_beacons']})) or 'none'})")
        lines.append(f"  Tier 2 Denied Pings      : {len(cold['tier2_denied_pings'])}")
        lines.append(f"  Tier 3 Tag Loaders       : {', '.join(cold['tier3_loaders']) or 'none'}")
        cm = cold.get("consent_mode_v2")
        if cm:
            gcs_s = cm["gcs"]["raw"] if cm.get("gcs") else "-"
            gcd_s = f"{cm['gcd']['raw']} ({cm['gcd']['summary']})" if cm.get("gcd") else "-"
            lines.append(f"  Consent Mode v2          : gcs={gcs_s} | gcd={gcd_s}")
        else:
            lines.append("  Consent Mode v2          : not observed on cold load")
        lines.append(f"  CMP Detected             : {_yn(cmp_info['detected'])} ({', '.join(cmp_info['vendors']) or 'generic/none'})")
        lines.append(f"  Layer-1 Reject Missing   : {_yn(cmp_info['first_layer_reject_missing'])}")
        lines.append(f"  Server-Side Tagging      : {sgtm['classification']}")
        for ep in sgtm.get("endpoints", []):
            lines.append(f"    -> {ep['tracking_host']} vs {ep['main_host']}: {ep['classification']}")
        if browser.get("post_reject"):
            pr = browser["post_reject"]
            lines.append(
                f"  Post-Reject ('{pr['clicked_button']}') : "
                f"{'TIER-1 FIRED' if pr['post_reject_tier1_fired'] else 'clean'} "
                f"(new cookies: {', '.join(pr['new_tracking_cookies']) or 'none'})"
            )
    else:
        lines.append(f"  Browser audit skipped    : {browser.get('error', '--no-browser mode')}")
        if raw_html.get("cmp_html_hints"):
            lines.append(f"  CMP Hints (raw HTML)     : {', '.join(raw_html['cmp_html_hints'])}")

    lines.append("\n[2] GCLID CLICK-ID SURVIVAL")
    lines.append(f"  HTTP Redirect Survival   : {_yn(gclid.get('survived_http'), 'PRESERVED', 'STRIPPED')}")
    if gclid.get("stripped_by"):
        lines.append(f"  Stripped By              : {gclid['stripped_by']}")
    if browser.get("available"):
        lines.append(f"  Client-Side JS Survival  : {_yn(browser.get('gclid_present_after_js'), 'PRESERVED', 'STRIPPED')}")

    if browser.get("available"):
        mob = browser["mobile_390px"]
        lines.append("\n[3] MOBILE VIEWPORT (390x844 px)")
        lines.append(f"  Mobile Banner Visible    : {_yn(mob['banner_visible'])}")
        lines.append(f"  Raw Banner Coverage      : {mob['banner_coverage_pct']}%")
        lines.append(f"  Fullscreen Backdrop      : {_yn(mob['fullscreen_backdrop'])}")
        lines.append(f"  H1 Occluded              : {_yn(mob['h1_occluded'])}")
        lines.append(f"  Combined Mobile Flag     : {_yn(mob['combined_mobile_flag'])}")

    lines.append("\n[4] AI CRAWLERS, ROBOTS.TXT & RAW HTML")
    lines.append(f"  robots.txt Readable      : {_yn(robots.get('readable'))} (HTTP {robots.get('status')})")
    bots = robots.get("bots", {})
    lines.append(
        f"  Core AI Bots             : GPTBot={bots.get('GPTBot')} | "
        f"ClaudeBot={bots.get('ClaudeBot')} | OAI-SearchBot={bots.get('OAI-SearchBot')}"
    )
    lines.append(
        f"  Cloudflare Content-Signal: {_yn(robots.get('content_signal_present'))} "
        f"(duplicate UA:* groups: {_yn(robots.get('content_signal_multi_group_split'))}, count={robots.get('wildcard_group_count', 0)})"
    )
    lines.append(
        f"  IETF Content-Usage       : robots.txt={_yn(robots.get('content_usage_present'))} | "
        f"HTTP header={ai.get('http_content_usage_header') or 'none'}"
    )
    lines.append(
        f"  /llms.txt                : {_yn(llms.get('present'))} "
        f"(origin={llms.get('origin')}, bytes={llms.get('bytes')}, soft404={_yn(llms.get('html_soft_404'))})"
    )
    lines.append(
        f"  Raw HTML <h1>            : {_yn(raw_html.get('h1_present'))} "
        f"({raw_html.get('h1_first') or 'missing'})"
    )
    lines.append(
        f"  Raw HTML Schema JSON-LD  : {_yn(raw_html.get('schema_jsonld_present'))} "
        f"({', '.join(raw_html.get('schema_jsonld_types', [])[:6]) or 'none'})"
    )
    if summary.get("js_main_content_gap_pct") is not None:
        lines.append(
            f"  Raw vs. DOM Content Gap  : {summary['js_main_content_gap_pct']}% "
            f"(raw={raw_html.get('word_count')} words vs. DOM={browser['desktop_dom']['word_count']} words)"
        )

    scores = summary["scores"]
    lines.append("\n[5] SUMMARY SCORES (FW-TR-2026-01, 0-100)")
    lines.append(
        f"  Tracking: {scores['pillar_1_tracking'] if scores['pillar_1_tracking'] is not None else 'n/a'} | "
        f"Consent: {scores['pillar_2_consent'] if scores['pillar_2_consent'] is not None else 'n/a'} | "
        f"Mobile: {scores['pillar_3_mobile'] if scores['pillar_3_mobile'] is not None else 'n/a'} | "
        f"AI/HTML: {scores['pillar_4_ai_raw_html']}"
    )
    if summary["core_5_risk_count"] is not None:
        lines.append(f"  Core 5 Risk Flags        : {summary['core_5_risk_count']} / 5 triggered")
    gate = summary.get("gate", {})
    if gate.get("requested"):
        status_s = "FAILED" if gate["failed"] else "PASSED"
        lines.append(f"  CI Gate (--fail-on)      : {status_s}")
        if gate["triggered"]:
            lines.append(f"    Triggered              : {', '.join(gate['triggered'])}")
        if gate["skipped"]:
            lines.append(f"    Skipped (n/a in mode)  : {', '.join(gate['skipped'])}")
    lines.append("\nNote: " + summary["disclaimer"])
    lines.append("=" * 78)
    return "\n".join(lines)


def format_markdown(report: dict[str, Any]) -> str:
    meta = report["meta"]
    summary = report["summary"]
    browser = report["browser"]
    gclid = report["gclid_http"]
    ai = report["ai_and_robots"]
    robots = ai["robots_txt"]
    llms = ai["llms_txt"]
    raw_html = report["raw_html"]
    bots = robots.get("bots", {})

    rows = [
        ("Target URL", f"`{meta['final_url']}` (HTTP `{meta['http_status']}`)"),
        ("GCLID HTTP Redirect Survival", _yn(gclid.get("survived_http"), "Preserved", "Stripped")),
        ("robots.txt AI Policies", f"GPTBot: `{bots.get('GPTBot')}` · ClaudeBot: `{bots.get('ClaudeBot')}` · OAI-SearchBot: `{bots.get('OAI-SearchBot')}`"),
        ("Cloudflare `Content-Signal`", f"{_yn(robots.get('content_signal_present'))} (split `UA:*` groups: `{robots.get('wildcard_group_count', 0)}`)"),
        ("IETF `Content-Usage`", f"robots.txt: {_yn(robots.get('content_usage_present'))} · header: `{ai.get('http_content_usage_header') or 'none'}`"),
        ("`/llms.txt`", f"{_yn(llms.get('present'))} (`{llms.get('origin')}`, {llms.get('bytes')} bytes)"),
        ("Raw HTML `<h1>`", _yn(raw_html.get("h1_present"))),
        ("Raw HTML Schema.org JSON-LD", f"{_yn(raw_html.get('schema_jsonld_present'))} ({', '.join(raw_html.get('schema_jsonld_types', [])[:5]) or 'none'})"),
    ]

    if browser.get("available"):
        cold = browser["cold_load"]
        cmp_info = browser["cmp"]
        sgtm = browser["sgtm"]
        mob = browser["mobile_390px"]
        rows = [
            ("Target URL", f"`{meta['final_url']}` (HTTP `{meta['http_status']}`)"),
            ("Exclusive Cold-Load Tier", f"`{cold['cold_tier_exclusive']}`"),
            ("Pre-Consent Tracking Cookies", ", ".join(f"`{c}`" for c in cold["tracking_cookies"]) or "none"),
            ("CMP & Layer-1 Reject", f"CMP: {_yn(cmp_info['detected'])} · Reject missing: {_yn(cmp_info['first_layer_reject_missing'])}"),
            ("Server-Side Tracking (sGTM)", f"`{sgtm['classification']}`"),
            ("Mobile `390 px` Banner Flag", f"{_yn(mob['combined_mobile_flag'])} (raw coverage `{mob['banner_coverage_pct']}%`, backdrop: {_yn(mob['fullscreen_backdrop'])})"),
            ("Raw vs. DOM JS Content Gap", f"`{summary.get('js_main_content_gap_pct')}%`"),
            *rows[1:],
        ]

    gate = summary.get("gate", {})
    if gate.get("requested"):
        gate_val = (
            f"FAILED (`{', '.join(gate['triggered'])}`)"
            if gate["failed"]
            else "PASSED"
        )
        if gate["skipped"]:
            gate_val += f" · skipped: `{', '.join(gate['skipped'])}`"
        rows.append(("CI Gate (`--fail-on`)", gate_val))

    lines = [
        f"## Consent & AI Audit: `{meta['target_url']}`",
        "",
        "| Check | Result |",
        "|---|---|",
    ]
    for k, v in rows:
        lines.append(f"| {k} | {v} |")
    lines.append("")
    lines.append(f"> {summary['disclaimer']}")
    return "\n".join(lines)
