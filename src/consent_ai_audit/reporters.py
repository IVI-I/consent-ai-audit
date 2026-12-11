"""Terminal, JSON, and Markdown formatters for audit reports."""

from __future__ import annotations

import base64
import html as html_lib
import json
from pathlib import Path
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


def _consent_mode_badge(cm: dict[str, Any] | None, cold: dict[str, Any], color: bool = False) -> str:
    if cm:
        gcd_sum = (cm.get("gcd") or {}).get("summary")
        dom_sum = cm.get("dom_summary")
        if gcd_sum == "default_granted" or dom_sum == "default_granted":
            return _badge("RISK", color=color)
        if gcd_sum == "default_denied" or dom_sum == "default_denied":
            return _badge("OK", color=color)
        return _badge("INFO", color=color)
    has_google = "Google" in (cold.get("vendors_detected") or []) or "Google Tag Manager / gtag" in (cold.get("tier3_loaders") or [])
    if has_google:
        return _badge("INFO", "Google tags without CM", color=color)
    return _badge("INFO", color=color)


def _active_bot_challenge(report: dict[str, Any]) -> dict[str, Any] | None:
    browser = report.get("browser", {})
    raw_html = report.get("raw_html", {})
    for candidate in (
        browser.get("bot_challenge"),
        raw_html.get("bot_challenge"),
        (browser.get("mobile_390px") or {}).get("bot_challenge"),
    ):
        if isinstance(candidate, dict) and candidate.get("detected"):
            return candidate
    return None


def _gate_status(gate: dict[str, Any]) -> str:
    if gate.get("status"):
        return str(gate["status"])
    if gate.get("failed"):
        return "FAILED"
    if gate.get("inconclusive"):
        return "INCONCLUSIVE"
    return "PASSED"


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

    proxy_suffix = "  |  Proxy: active" if meta.get("proxy_used") else ""
    lines.append("=" * 78)
    lines.append(f"consent-ai-audit v{meta['tool_version']}  |  {meta['target_url']}")
    lines.append(f"Mode: {meta['mode']}  |  Final URL: {meta['final_url']}  |  HTTP {meta['http_status']}{proxy_suffix}")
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
        cm_badge = _consent_mode_badge(cm, cold, color=color)
        lines.append(f"  Consent Mode v2          : {_format_consent_mode(cm)} {cm_badge}")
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
        browser_ch = browser.get("bot_challenge") or {}
        if browser_ch.get("detected"):
            lines.append(
                f"  Bot Challenge / WAF      : {browser_ch.get('vendor')} ({browser_ch.get('reason')}) "
                f"{_badge('RISK', 'inconclusive', color=color)}"
            )
        elif meta.get("requested_mode") == "full-browser":
            lines.append(
                f"  Browser audit failed     : {browser.get('error', 'unknown error')} "
                f"{_badge('RISK', 'inconclusive', color=color)}"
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
    raw_ch = raw_html.get("bot_challenge") or {}
    if raw_ch.get("detected"):
        lines.append(
            f"  Raw HTML Bot Challenge   : {raw_ch.get('vendor')} ({raw_ch.get('reason')}) "
            f"{_badge('RISK', 'inconclusive', color=color)}"
        )
    h1_badge = (
        _badge("OK", color=color)
        if raw_html.get("h1_present")
        else (_badge("RISK", color=color) if raw_html.get("available", True) else _badge("INFO", color=color))
    )
    lines.append(
        f"  Raw HTML <h1>            : {_yn(raw_html.get('h1_present')) if raw_html.get('available', True) else 'n/a'} "
        f"({raw_html.get('h1_first') or ('unavailable' if not raw_html.get('available', True) else 'missing')}) {h1_badge}"
    )
    schema_badge = _badge("OK", color=color) if raw_html.get("schema_jsonld_present") else _badge("INFO", "optional", color=color)
    lines.append(
        f"  Raw HTML Schema JSON-LD  : {_yn(raw_html.get('schema_jsonld_present'))} "
        f"({', '.join(raw_html.get('schema_jsonld_types', [])[:6]) or 'none'}) {schema_badge}"
    )
    if raw_html.get("available", True):
        idx_val = "NOINDEX" if raw_html.get("noindex_detected") else "INDEXABLE"
        idx_badge = _badge("RISK", color=color) if raw_html.get("noindex_detected") else _badge("OK", color=color)
        lines.append(f"  Indexing (Meta/X-Robots) : {idx_val} {idx_badge}")
        if raw_html.get("canonical"):
            lines.append(f"  Canonical                : {raw_html['canonical']}")
    if robots.get("readable"):
        sm_badge = _badge("OK", color=color) if robots.get("sitemap_present") else _badge("INFO", "optional", color=color)
        lines.append(f"  robots.txt Sitemap       : {_yn(robots.get('sitemap_present'))} ({len(robots.get('sitemaps', []))}) {sm_badge}")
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
        f"AI/HTML: {scores['pillar_4_ai_raw_html'] if scores['pillar_4_ai_raw_html'] is not None else 'n/a'}"
    )
    if summary["core_5_risk_count"] is not None:
        lines.append(f"  Core 5 Risk Flags        : {summary['core_5_risk_count']} / 5 triggered")
    gate = summary.get("gate", {})
    if gate.get("requested"):
        status_s = _gate_status(gate)
        gate_badge = _badge("RISK", color=color) if status_s in ("FAILED", "INCONCLUSIVE") else _badge("OK", color=color)
        lines.append(f"  CI Gate (--fail-on)      : {status_s} {gate_badge}")
        if gate["triggered"]:
            lines.append(f"    Triggered              : {', '.join(gate['triggered'])}")
        if gate["skipped"]:
            skip_label = "Skipped (allowed)" if gate.get("allow_skipped") else "Skipped (inconclusive)"
            lines.append(f"    {skip_label:22s} : {', '.join(gate['skipped'])}")
    findings = summary.get("findings") or []
    if findings:
        lines.append("\n[6] TOP FINDINGS")
        for item in findings:
            sev = item.get("severity", "INFO")
            area = item.get("area", "Audit")
            msg = item.get("message", "")
            lines.append(f"  {_badge(sev, color=color)} {area}: {msg}")
    shots = (browser.get("screenshots") or {}) if browser.get("available") else {}
    saved_shots = [f"{k}={v}" for k, v in shots.items() if v]
    if saved_shots:
        lines.append(f"\n  Screenshots saved        : {', '.join(saved_shots)}")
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

    active_ch = _active_bot_challenge(report)
    if active_ch:
        rows.insert(1, ("Bot Challenge / WAF", f"**DETECTED** (`{active_ch.get('vendor')}`: {active_ch.get('reason')})"))
    elif meta.get("requested_mode") == "full-browser" and not browser.get("available"):
        rows.insert(1, ("Browser Audit", f"**INCONCLUSIVE** ({browser.get('error', 'browser failed')})"))

    gate = summary.get("gate", {})
    if gate.get("requested"):
        status_s = _gate_status(gate)
        if status_s == "FAILED":
            gate_val = f"FAILED (`{', '.join(gate['triggered'])}`)"
            if gate["skipped"]:
                gate_val += f" · skipped: `{', '.join(gate['skipped'])}`"
        elif status_s == "INCONCLUSIVE":
            gate_val = f"INCONCLUSIVE (skipped: `{', '.join(gate['skipped'])}`)"
        else:
            gate_val = "PASSED"
            if gate["skipped"]:
                gate_val += f" · skipped (allowed): `{', '.join(gate['skipped'])}`"
        rows.append(("CI Gate (`--fail-on`)", gate_val))

    lines = [
        f"## Consent & AI Audit: `{meta['target_url']}`",
        "",
        "| Check | Result |",
        "|---|---|",
    ]
    for k, v in rows:
        lines.append(f"| {k} | {v} |")
    findings = summary.get("findings") or []
    if findings:
        lines.append("")
        lines.append("### Top Findings")
        lines.append("")
        for item in findings:
            lines.append(f"- **[{item.get('severity', 'INFO')}] {item.get('area', 'Audit')}:** {item.get('message', '')}")
    lines.append("")
    lines.append(f"> {summary['disclaimer']}")
    return "\n".join(lines)


def _img_data_uri(path_str: str | None) -> str | None:
    if not path_str:
        return None
    p = Path(path_str)
    if not p.is_file():
        return None
    try:
        b64 = base64.b64encode(p.read_bytes()).decode("ascii")
        return f"data:image/png;base64,{b64}"
    except Exception:
        return None


def format_html(report: dict[str, Any]) -> str:
    """Render a self-contained single-file HTML5 audit report (embeds screenshots if present)."""
    meta = report["meta"]
    summary = report["summary"]
    scores = summary["scores"]
    browser = report["browser"]
    gclid = report["gclid_http"]
    ai = report["ai_and_robots"]
    robots = ai["robots_txt"]
    llms = ai["llms_txt"]
    raw_html = report["raw_html"]
    esc = html_lib.escape

    def _pill(level: str, text: str | None = None) -> str:
        cls = {"OK": "ok", "INFO": "info", "RISK": "risk"}.get(level, "info")
        label = f"{level}: {text}" if text else level
        return f'<span class="pill {cls}">{esc(label)}</span>'

    def _score_val(v: float | None) -> str:
        return f"{v:.1f}" if isinstance(v, (int, float)) else "n/a"

    findings_html = "".join(
        f'<li>{_pill(f.get("severity", "INFO"))} <strong>{esc(f.get("area", "Audit"))}:</strong> {esc(f.get("message", ""))}</li>'
        for f in (summary.get("findings") or [])
    )

    rows: list[tuple[str, str]] = [
        ("Target URL", f"<code>{esc(str(meta['final_url']))}</code> (HTTP {esc(str(meta['http_status']))})"),
        (
            "GCLID HTTP Redirect Survival",
            f"{esc(_yn(gclid.get('survived_http'), 'PRESERVED', 'STRIPPED'))} "
            f"{_pill('OK') if gclid.get('survived_http') is True else (_pill('RISK') if gclid.get('survived_http') is False else _pill('INFO'))}",
        ),
        (
            "robots.txt",
            f"{esc(_yn(robots.get('readable')))} (HTTP {esc(str(robots.get('status')))}, "
            f"UA:* groups: {esc(str(robots.get('wildcard_group_count', 0)))}, sitemaps: {len(robots.get('sitemaps', []))})",
        ),
        (
            "/llms.txt",
            f"{esc(_yn(llms.get('present')))} ({esc(str(llms.get('origin')))}, ct={esc(str(llms.get('content_type') or 'none'))}, "
            f"spec_valid={esc(_yn(llms.get('spec_valid')))})",
        ),
        (
            "Raw HTML Indexing & H1",
            (
                f"{'NOINDEX ' + _pill('RISK') if raw_html.get('noindex_detected') else 'INDEXABLE ' + _pill('OK')} · "
                f"H1: {esc(_yn(raw_html.get('h1_present')))} · Schema JSON-LD: {esc(_yn(raw_html.get('schema_jsonld_present')))}"
            )
            if raw_html.get("available", True)
            else f"n/a (raw HTML unavailable) {_pill('INFO')}",
        ),
    ]

    if browser.get("available"):
        cold = browser["cold_load"]
        cmp_info = browser["cmp"]
        sgtm = browser["sgtm"]
        mob = browser["mobile_390px"]
        rows = [
            rows[0],
            (
                "Cold-Load Tier & Pre-Consent",
                f"<code>{esc(str(cold['cold_tier_exclusive']))}</code> "
                f"{_pill('RISK') if cold['tier1_cold_load'] else _pill('OK')}",
            ),
            (
                "Consent Mode v2",
                f"<code>{esc(_format_consent_mode(cold.get('consent_mode_v2')))}</code>",
            ),
            (
                "CMP & Layer-1 Reject",
                f"CMP: {esc(_yn(cmp_info['detected']))} ({esc(', '.join(cmp_info.get('vendors') or []) or 'none')}) · "
                f"Reject missing: {esc(_yn(cmp_info['first_layer_reject_missing']))} "
                f"{_pill('RISK') if cmp_info['first_layer_reject_missing'] else _pill('OK')}",
            ),
            (
                "Server-Side Tagging (sGTM)",
                f"<code>{esc(str(sgtm['classification']))}</code>",
            ),
            (
                "Mobile Viewport (390x844)",
                (
                    f"n/a ({esc(str(mob.get('error')))}) {_pill('RISK', 'inconclusive')}"
                    if mob.get("error")
                    else (
                        f"Coverage: {esc(str(mob.get('banner_coverage_pct')))}% · "
                        f"Backdrop: {esc(_yn(mob.get('fullscreen_backdrop')))} · "
                        f"H1 occluded: {esc(_yn(mob.get('h1_occluded')))} "
                        f"{_pill('RISK') if mob.get('combined_mobile_flag') else _pill('OK')}"
                    )
                ),
            ),
            *rows[1:],
        ]

    active_ch = _active_bot_challenge(report)
    if active_ch:
        rows.insert(
            1,
            (
                "Bot Challenge / WAF",
                f"<code>{esc(str(active_ch.get('vendor')))}</code> ({esc(str(active_ch.get('reason')))}) {_pill('RISK', 'inconclusive')}",
            ),
        )
    elif meta.get("requested_mode") == "full-browser" and not browser.get("available"):
        rows.insert(
            1,
            (
                "Browser Audit",
                f"{esc(str(browser.get('error', 'browser failed')))} {_pill('RISK', 'inconclusive')}",
            ),
        )

    gate = summary.get("gate", {})
    if gate.get("requested"):
        status_s = _gate_status(gate)
        gate_pill = _pill("RISK", status_s) if status_s in ("FAILED", "INCONCLUSIVE") else _pill("OK", status_s)
        parts = []
        if gate.get("triggered"):
            parts.append(f"triggered: <code>{esc(', '.join(gate['triggered']))}</code>")
        if gate.get("skipped"):
            lbl = "skipped (allowed)" if gate.get("allow_skipped") else "skipped"
            parts.append(f"{lbl}: <code>{esc(', '.join(gate['skipped']))}</code>")
        detail = f" · {' · '.join(parts)}" if parts else ""
        rows.append(("CI Gate (--fail-on)", f"{gate_pill}{detail}"))

    table_rows_html = "".join(f"<tr><th>{esc(k)}</th><td>{v}</td></tr>" for k, v in rows)

    shots_html = ""
    if browser.get("available"):
        shots = browser.get("screenshots") or {}
        cards = []
        for label, key in (("Desktop Cold Load (1440x900)", "desktop"), ("Mobile Viewport (390x844)", "mobile"), ("After Layer-1 Reject", "after_reject")):
            uri = _img_data_uri(shots.get(key))
            if uri:
                cards.append(f'<figure><figcaption>{esc(label)}</figcaption><img src="{uri}" alt="{esc(label)}"></figure>')
        if cards:
            shots_html = f'<section><h2>Captured Screenshots</h2><div class="shots">{"".join(cards)}</div></section>'

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>consent-ai-audit: {esc(str(meta['target_url']))}</title>
<style>
  :root {{ --bg:#f8fafc; --card:#ffffff; --ink:#0f172a; --muted:#475569; --line:#e2e8f0; --ok:#15803d; --ok-bg:#dcfce7; --info:#0369a1; --info-bg:#e0f2fe; --risk:#b91c1c; --risk-bg:#fee2e2; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:32px 20px; font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--ink); }}
  main {{ max-width:980px; margin:0 auto; }}
  header {{ margin-bottom:24px; }}
  h1 {{ font-size:22px; margin:0 0 6px; }}
  h2 {{ font-size:16px; margin:28px 0 12px; }}
  .meta {{ color:var(--muted); font-size:13px; }}
  .scores {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin:20px 0; }}
  .score {{ background:var(--card); border:1px solid var(--line); border-radius:8px; padding:14px 16px; }}
  .score .k {{ font-size:12px; text-transform:uppercase; letter-spacing:.04em; color:var(--muted); }}
  .score .v {{ font-size:26px; font-weight:700; margin-top:4px; }}
  .card {{ background:var(--card); border:1px solid var(--line); border-radius:8px; padding:16px 20px; }}
  ul.findings {{ margin:0; padding-left:18px; }}
  ul.findings li {{ margin:8px 0; }}
  table {{ width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--line); border-radius:8px; overflow:hidden; }}
  th, td {{ text-align:left; padding:10px 14px; border-bottom:1px solid var(--line); vertical-align:top; }}
  th {{ width:260px; color:var(--muted); font-weight:600; background:#f8fafc; }}
  tr:last-child th, tr:last-child td {{ border-bottom:none; }}
  code {{ font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:13px; background:#f1f5f9; padding:1px 5px; border-radius:4px; }}
  .pill {{ display:inline-block; font-size:11px; font-weight:700; padding:2px 7px; border-radius:999px; letter-spacing:.03em; vertical-align:middle; }}
  .pill.ok {{ color:var(--ok); background:var(--ok-bg); }}
  .pill.info {{ color:var(--info); background:var(--info-bg); }}
  .pill.risk {{ color:var(--risk); background:var(--risk-bg); }}
  .shots {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(280px,1fr)); gap:16px; }}
  figure {{ margin:0; background:var(--card); border:1px solid var(--line); border-radius:8px; padding:12px; }}
  figcaption {{ font-size:13px; font-weight:600; color:var(--muted); margin-bottom:8px; }}
  figure img {{ width:100%; height:auto; border:1px solid var(--line); border-radius:4px; display:block; }}
  footer {{ margin-top:24px; font-size:12px; color:var(--muted); }}
</style>
</head>
<body>
<main>
  <header>
    <h1>Consent &amp; AI Crawler Audit</h1>
    <div class="meta">Target: <code>{esc(str(meta['target_url']))}</code> · Mode: <code>{esc(str(meta['mode']))}</code> · Generated: {esc(str(meta['timestamp_utc']))} · consent-ai-audit v{esc(str(meta['tool_version']))}</div>
  </header>
  <section class="scores">
    <div class="score"><div class="k">Tracking</div><div class="v">{_score_val(scores.get('pillar_1_tracking'))}</div></div>
    <div class="score"><div class="k">Consent</div><div class="v">{_score_val(scores.get('pillar_2_consent'))}</div></div>
    <div class="score"><div class="k">Mobile UX</div><div class="v">{_score_val(scores.get('pillar_3_mobile'))}</div></div>
    <div class="score"><div class="k">AI &amp; HTML</div><div class="v">{_score_val(scores.get('pillar_4_ai_raw_html'))}</div></div>
  </section>
  <section>
    <h2>Top Findings</h2>
    <div class="card"><ul class="findings">{findings_html}</ul></div>
  </section>
  <section>
    <h2>Technical Checks</h2>
    <table>{table_rows_html}</table>
  </section>
  {shots_html}
  <footer>{esc(str(summary['disclaimer']))} · Methodology: {esc(str(meta['methodology_ref']))}</footer>
</main>
</body>
</html>"""
