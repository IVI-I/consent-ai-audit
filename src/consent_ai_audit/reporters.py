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


def _format_consent_mode(cm: dict[str, Any] | None) -> str:
    if not cm:
        return "not observed on cold load"
    gcs = cm.get("gcs")
    gcd = cm.get("gcd")
    impl_mode = cm.get("implementation_mode")
    dom_summary = cm.get("dom_summary")
    dom_sources = cm.get("dom_sources") or []

    if gcs or gcd:
        gcs_s = gcs["raw"] if gcs else "-"
        gcd_s = f"{gcd['raw']} ({gcd['summary']})" if gcd else "-"
        extra = ""
        if impl_mode == "advanced" and dom_sources:
            extra = " [advanced + DOM]"
        elif impl_mode == "advanced":
            extra = " [advanced]"
        elif impl_mode:
            extra = f" [{impl_mode}]"
        return f"gcs={gcs_s} | gcd={gcd_s}{extra}"

    if impl_mode == "basic" or dom_sources:
        src_s = ", ".join(dom_sources) if dom_sources else "DOM"
        return f"basic ({dom_summary or 'set'} via {src_s}, no cold-load ping)"

    return "not observed on cold load"


_ANSI_COLORS: dict[str, str] = {
    "OK": "\x1b[32m",
    "INFO": "\x1b[36m",
    "RISK": "\x1b[31m",
}
_ANSI_RESET = "\x1b[0m"


def _badge(level: str, detail: str | None = None, color: bool = False) -> str:
    label = f"[{level}: {detail}]" if detail else f"[{level}]"
    if color and level in _ANSI_COLORS:
        return f"{_ANSI_COLORS[level]}{label}{_ANSI_RESET}"
    return label


def format_terminal(report: dict[str, Any], color: bool = False) -> str:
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
        t1_badge = _badge("RISK", color=color) if cold["tier1_cold_load"] else _badge("OK", color=color)
        lines.append(f"  Tier 1 Pre-Consent       : {_yn(cold['tier1_cold_load'])} {t1_badge}")
        lines.append(f"  Tracking Cookies         : {', '.join(cold['tracking_cookies']) or 'none'}")
        lines.append(f"  Tier 1 Beacons           : {len(cold['tier1_beacons'])} ({', '.join(sorted({b['vendor'] for b in cold['tier1_beacons']})) or 'none'})")
        lines.append(f"  Tier 2 Denied Pings      : {len(cold['tier2_denied_pings'])}")
        lines.append(f"  Tier 3 Tag Loaders       : {', '.join(cold['tier3_loaders']) or 'none'}")
        cm = cold.get("consent_mode_v2")
        lines.append(f"  Consent Mode v2          : {_format_consent_mode(cm)}")
        apis = cold.get("privacy_apis") or {}
        if apis.get("tcfapi") or apis.get("gpp"):
            lines.append(f"  Privacy APIs             : __tcfapi={_yn(apis.get('tcfapi'))} | __gpp={_yn(apis.get('gpp'))}")
        lines.append(f"  CMP Detected             : {_yn(cmp_info['detected'])} ({', '.join(cmp_info['vendors']) or 'generic/none'})")
        rej_badge = _badge("RISK", color=color) if cmp_info["first_layer_reject_missing"] else _badge("OK", color=color)
        lines.append(f"  Layer-1 Reject Missing   : {_yn(cmp_info['first_layer_reject_missing'])} {rej_badge}")
        sgtm_cls = sgtm["classification"]
        if sgtm_cls in ("same_origin_proxy_or_gtg", "subdomain_ip_match"):
            sgtm_badge = _badge("OK", color=color)
        elif sgtm_cls == "subdomain_ip_mismatch_7d_cap":
            sgtm_badge = _badge("RISK", "7d WebKit cap", color=color)
        else:
            sgtm_badge = _badge("INFO", "optional, +35 pts with sGTM", color=color)
        lines.append(f"  Server-Side Tagging      : {sgtm_cls} {sgtm_badge}")
        for ep in sgtm.get("endpoints", []):
            lines.append(f"    -> {ep['tracking_host']} vs {ep['main_host']}: {ep['classification']}")
        if browser.get("post_reject"):
            pr = browser["post_reject"]
            pr_badge = _badge("RISK", color=color) if pr["post_reject_tier1_fired"] else _badge("OK", color=color)
            lines.append(
                f"  Post-Reject ('{pr['clicked_button']}') : "
                f"{'TIER-1 FIRED' if pr['post_reject_tier1_fired'] else 'clean'} {pr_badge} "
                f"(new cookies: {', '.join(pr['new_tracking_cookies']) or 'none'})"
            )
    else:
        lines.append(f"  Browser audit skipped    : {browser.get('error', '--no-browser mode')}")
        if raw_html.get("cmp_html_hints"):
            lines.append(f"  CMP Hints (raw HTML)     : {', '.join(raw_html['cmp_html_hints'])}")

    lines.append("\n[2] GCLID CLICK-ID SURVIVAL")
    gclid_http_val = gclid.get("survived_http")
    gclid_http_badge = (
        _badge("OK", color=color)
        if gclid_http_val is True
        else (_badge("RISK", color=color) if gclid_http_val is False else _badge("INFO", color=color))
    )
    lines.append(f"  HTTP Redirect Survival   : {_yn(gclid_http_val, 'PRESERVED', 'STRIPPED')} {gclid_http_badge}")
    if gclid.get("stripped_by"):
        lines.append(f"  Stripped By              : {gclid['stripped_by']}")
    if browser.get("available"):
        gclid_js_val = browser.get("gclid_present_after_js")
        gclid_js_badge = (
            _badge("OK", color=color)
            if gclid_js_val is True
            else (_badge("RISK", color=color) if gclid_js_val is False else _badge("INFO", color=color))
        )
        lines.append(f"  Client-Side JS Survival  : {_yn(gclid_js_val, 'PRESERVED', 'STRIPPED')} {gclid_js_badge}")

    if browser.get("available"):
        mob = browser["mobile_390px"]
        lines.append("\n[3] MOBILE VIEWPORT (390x844 px)")
        if mob.get("error"):
            lines.append(f"  Mobile Check Skipped     : {mob['error']}")
        else:
            cov_s = f"{mob['banner_coverage_pct']}%" if mob.get("banner_coverage_pct") is not None else "n/a"
            mob_badge = _badge("RISK", color=color) if mob.get("combined_mobile_flag") else _badge("OK", color=color)
            lines.append(f"  Mobile Banner Visible    : {_yn(mob.get('banner_visible'))}")
            lines.append(f"  Raw Banner Coverage      : {cov_s}")
            lines.append(f"  Fullscreen Backdrop      : {_yn(mob.get('fullscreen_backdrop'))}")
            lines.append(f"  H1 Occluded              : {_yn(mob.get('h1_occluded'))}")
            lines.append(f"  Combined Mobile Flag     : {_yn(mob.get('combined_mobile_flag'))} {mob_badge}")

    lines.append("\n[4] AI CRAWLERS, ROBOTS.TXT & RAW HTML")
    rob_badge = _badge("OK", color=color) if robots.get("readable") else _badge("RISK", color=color)
    lines.append(f"  robots.txt Readable      : {_yn(robots.get('readable'))} (HTTP {robots.get('status')}) {rob_badge}")
    bots = robots.get("bots", {})
    lines.append(
        f"  Core AI Bots             : GPTBot={bots.get('GPTBot')} | "
        f"ClaudeBot={bots.get('ClaudeBot')} | OAI-SearchBot={bots.get('OAI-SearchBot')}"
    )
    cs_split = bool(robots.get("content_signal_multi_group_split") or robots.get("rfc9309_duplicate_wildcard_groups"))
    cs_badge = (
        _badge("RISK", "split UA:* groups", color=color)
        if cs_split
        else (_badge("INFO", color=color) if robots.get("content_signal_present") else _badge("OK", color=color))
    )
    lines.append(
        f"  Cloudflare Content-Signal: {_yn(robots.get('content_signal_present'))} "
        f"(duplicate UA:* groups: {_yn(robots.get('content_signal_multi_group_split'))}, count={robots.get('wildcard_group_count', 0)}) {cs_badge}"
    )
    lines.append(
        f"  IETF Content-Usage       : robots.txt={_yn(robots.get('content_usage_present'))} | "
        f"HTTP header={ai.get('http_content_usage_header') or 'none'}"
    )
    llms_ct = llms.get("content_type") or "none"
    llms_extra = f", spec_valid={_yn(llms.get('spec_valid'))}, links={llms.get('markdown_link_count', 0)}" if llms.get("present") else ""
    llms_non_text = ", non_text=YES" if llms.get("non_text_response") else ""
    if llms.get("present") and llms.get("spec_valid"):
        llms_badge = _badge("OK", color=color)
    elif llms.get("present"):
        llms_badge = _badge("INFO", "non-standard", color=color)
    elif llms.get("html_soft_404") or llms.get("non_text_response"):
        llms_badge = _badge("INFO", "soft-404/non-text", color=color)
    else:
        llms_badge = _badge("INFO", "optional", color=color)
    lines.append(
        f"  /llms.txt                : {_yn(llms.get('present'))} "
        f"(origin={llms.get('origin')}, ct={llms_ct}, bytes={llms.get('bytes')}{llms_extra}, soft404={_yn(llms.get('html_soft_404'))}{llms_non_text}) {llms_badge}"
    )
    h1_badge = (
        _badge("OK", color=color)
        if raw_html.get("h1_present")
        else (_badge("RISK", color=color) if raw_html.get("available", True) else _badge("INFO", color=color))
    )
    lines.append(
        f"  Raw HTML <h1>            : {_yn(raw_html.get('h1_present'))} "
        f"({raw_html.get('h1_first') or 'missing'}) {h1_badge}"
    )
    schema_badge = _badge("OK", color=color) if raw_html.get("schema_jsonld_present") else _badge("INFO", "optional", color=color)
    lines.append(
        f"  Raw HTML Schema JSON-LD  : {_yn(raw_html.get('schema_jsonld_present'))} "
        f"({', '.join(raw_html.get('schema_jsonld_types', [])[:6]) or 'none'}) {schema_badge}"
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
        gate_badge = _badge("RISK", color=color) if gate["failed"] else _badge("OK", color=color)
        lines.append(f"  CI Gate (--fail-on)      : {status_s} {gate_badge}")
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

    llms_md = (
        f"{_yn(llms.get('present'))} (`{llms.get('origin')}`, `{llms.get('content_type') or 'none'}`, "
        f"spec_valid: {_yn(llms.get('spec_valid'))}, {llms.get('bytes')} bytes)"
        if llms.get("present")
        else f"{_yn(llms.get('present'))} (`{llms.get('origin')}`, soft404: {_yn(llms.get('html_soft_404'))})"
    )
    rows = [
        ("Target URL", f"`{meta['final_url']}` (HTTP `{meta['http_status']}`)"),
        ("GCLID HTTP Redirect Survival", _yn(gclid.get("survived_http"), "Preserved", "Stripped")),
        ("robots.txt AI Policies", f"GPTBot: `{bots.get('GPTBot')}` · ClaudeBot: `{bots.get('ClaudeBot')}` · OAI-SearchBot: `{bots.get('OAI-SearchBot')}`"),
        ("Cloudflare `Content-Signal`", f"{_yn(robots.get('content_signal_present'))} (split `UA:*` groups: `{robots.get('wildcard_group_count', 0)}`)"),
        ("IETF `Content-Usage`", f"robots.txt: {_yn(robots.get('content_usage_present'))} · header: `{ai.get('http_content_usage_header') or 'none'}`"),
        ("`/llms.txt`", llms_md),
        ("Raw HTML `<h1>`", _yn(raw_html.get("h1_present")) if raw_html.get("available", True) else "n/a"),
        ("Raw HTML Schema.org JSON-LD", f"{_yn(raw_html.get('schema_jsonld_present'))} ({', '.join(raw_html.get('schema_jsonld_types', [])[:5]) or 'none'})"),
    ]

    if browser.get("available"):
        cold = browser["cold_load"]
        cmp_info = browser["cmp"]
        sgtm = browser["sgtm"]
        mob = browser["mobile_390px"]
        cmp_vendors = ", ".join(f"`{v}`" for v in cmp_info.get("vendors", [])) or "none"
        mob_md = (
            f"n/a ({mob['error']})"
            if mob.get("error")
            else f"{_yn(mob.get('combined_mobile_flag'))} (raw coverage `{mob.get('banner_coverage_pct')}%`, backdrop: {_yn(mob.get('fullscreen_backdrop'))})"
        )
        rows = [
            ("Target URL", f"`{meta['final_url']}` (HTTP `{meta['http_status']}`)"),
            ("Exclusive Cold-Load Tier", f"`{cold['cold_tier_exclusive']}`"),
            ("Consent Mode v2", f"`{_format_consent_mode(cold.get('consent_mode_v2'))}`"),
            ("Pre-Consent Tracking Cookies", ", ".join(f"`{c}`" for c in cold["tracking_cookies"]) or "none"),
            ("CMP & Layer-1 Reject", f"CMP: {_yn(cmp_info['detected'])} ({cmp_vendors}) · Reject missing: {_yn(cmp_info['first_layer_reject_missing'])}"),
            ("Server-Side Tracking (sGTM)", f"`{sgtm['classification']}`"),
            ("Mobile `390 px` Banner Flag", mob_md),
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
