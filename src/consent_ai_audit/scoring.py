"""Summary risk flags, CI gate evaluation, and four-pillar scoring aligned with FW-TR-2026-01 (v1.0)."""

from __future__ import annotations

from typing import Any

# Maps CLI --fail-on rule names -> flag key in summary["flags"]
FAIL_ON_RULES: dict[str, str] = {
    "tier1": "tier1_cold_load",
    "no-reject": "first_layer_reject_missing",
    "sgtm-mismatch": "sgtm_subdomain_ip_mismatch",
    "gclid-loss": "gclid_redirect_or_js_loss",
    "mobile-block": "mobile_banner_backdrop_or_h1_occluded",
    "missing-h1": "raw_html_h1_missing",
    "noindex": "noindex_detected",
    "split-wildcard": "robots_content_signal_multi_group_split",
    "dup-wildcard": "robots_duplicate_wildcard_groups",
    "post-reject": "post_reject_tier1_fired",
}

CORE_FIVE_RULES: tuple[str, ...] = (
    "tier1",
    "no-reject",
    "sgtm-mismatch",
    "gclid-loss",
    "mobile-block",
)

BROWSER_ONLY_RULES: frozenset[str] = frozenset({
    "tier1",
    "no-reject",
    "sgtm-mismatch",
    "mobile-block",
    "post-reject",
})

HTTP_ONLY_COMPATIBLE_RULES: tuple[str, ...] = (
    "gclid-loss",
    "missing-h1",
    "noindex",
    "split-wildcard",
    "dup-wildcard",
)

ALL_FULL_BROWSER_RULES: tuple[str, ...] = (
    "tier1",
    "no-reject",
    "sgtm-mismatch",
    "gclid-loss",
    "mobile-block",
    "missing-h1",
    "noindex",
    "split-wildcard",
    "dup-wildcard",
)


def parse_fail_on_rules(
    raw: str | None,
    *,
    use_browser: bool = True,
    interactive: bool = False,
) -> list[str]:
    """Parse and validate comma-separated --fail-on rule names for the active mode."""
    if not raw or not raw.strip():
        return []
    tokens = [t.strip().lower() for t in raw.split(",") if t.strip()]
    resolved: list[str] = []
    for tok in tokens:
        if tok == "core":
            if not use_browser:
                raise ValueError(
                    "--fail-on 'core' includes browser-only rules (tier1, no-reject, sgtm-mismatch, mobile-block) "
                    "and cannot be used with --no-browser / mode: http-only. "
                    "Use 'all' or HTTP-compatible rules (gclid-loss, missing-h1, noindex, split-wildcard, dup-wildcard)."
                )
            for rule in CORE_FIVE_RULES:
                if rule not in resolved:
                    resolved.append(rule)
        elif tok == "all":
            applicable = (
                (*ALL_FULL_BROWSER_RULES, *(() if not interactive else ("post-reject",)))
                if use_browser
                else HTTP_ONLY_COMPATIBLE_RULES
            )
            for rule in applicable:
                if rule not in resolved:
                    resolved.append(rule)
        elif tok in FAIL_ON_RULES:
            if not use_browser and tok in BROWSER_ONLY_RULES:
                raise ValueError(
                    f"--fail-on rule {tok!r} requires browser mode and cannot be used with --no-browser / mode: http-only."
                )
            if tok == "post-reject" and not interactive:
                raise ValueError(
                    "--fail-on rule 'post-reject' requires --interactive (or interactive: 'true')."
                )
            if tok not in resolved:
                resolved.append(tok)
        else:
            valid = ", ".join(["core", "all", *FAIL_ON_RULES.keys()])
            raise ValueError(f"Unknown --fail-on rule {tok!r}. Valid rules: {valid}")
    return resolved


def evaluate_fail_on_gate(
    flags: dict[str, bool | None],
    rules: list[str],
    *,
    allow_skipped: bool = False,
) -> dict[str, Any]:
    """Evaluate requested --fail-on rules against computed summary flags (fail-closed by default)."""
    triggered: list[str] = []
    passed: list[str] = []
    skipped: list[str] = []

    for rule in rules:
        flag_key = FAIL_ON_RULES[rule]
        val = flags.get(flag_key)
        if val is True:
            triggered.append(rule)
        elif val is False:
            passed.append(rule)
        else:
            skipped.append(rule)

    failed = bool(triggered)
    inconclusive = bool(rules) and bool(skipped) and not failed and not allow_skipped
    if not rules:
        status = "NONE"
    elif failed:
        status = "FAILED"
    elif inconclusive:
        status = "INCONCLUSIVE"
    else:
        status = "PASSED"

    return {
        "requested": rules,
        "triggered": triggered,
        "passed": passed,
        "skipped": skipped,
        "allow_skipped": bool(allow_skipped),
        "failed": failed,
        "inconclusive": inconclusive,
        "status": status,
    }


def compute_js_content_gap_pct(raw_words: int, dom_words: int | None) -> float | None:
    """Compute share of visible main content missing in raw server HTML."""
    if dom_words is None or dom_words <= 0:
        return None
    if raw_words >= dom_words:
        return 0.0
    return round(((dom_words - raw_words) / dom_words) * 100.0, 1)


def build_audit_summary(
    report: dict[str, Any],
    fail_on_rules: list[str] | None = None,
    *,
    allow_skipped: bool = False,
) -> dict[str, Any]:
    """Assemble technical risk flags, optional CI gate evaluation, and four-pillar scores (0-100)."""
    browser = report.get("browser", {})
    has_browser = bool(browser.get("available"))
    http_gclid = report.get("gclid_http", {})
    ai_files = report.get("ai_and_robots", {})
    raw_html = report.get("raw_html", {})
    robots = ai_files.get("robots_txt", {})
    bots = robots.get("bots", {})
    post_reject = browser.get("post_reject") if has_browser else None

    gclid_http_ok = http_gclid.get("survived_http")
    gclid_js_ok = browser.get("gclid_present_after_js") if has_browser else None
    gclid_lost = (gclid_http_ok is False) or (gclid_http_ok is True and gclid_js_ok is False)

    raw_html_available = bool(raw_html.get("available", True))
    robots_evaluable = bool(robots.get("readable")) or robots.get("status") == 404

    dom_words = browser.get("desktop_dom", {}).get("word_count") if has_browser else None
    js_gap_pct = (
        compute_js_content_gap_pct(raw_html.get("word_count", 0), dom_words)
        if raw_html_available
        else None
    )

    flags: dict[str, bool | None] = {
        "tier1_cold_load": browser.get("cold_load", {}).get("tier1_cold_load") if has_browser else None,
        "first_layer_reject_missing": browser.get("cmp", {}).get("first_layer_reject_missing") if has_browser else None,
        "sgtm_subdomain_ip_mismatch": (
            browser.get("sgtm", {}).get("classification") == "subdomain_ip_mismatch_7d_cap"
            if has_browser
            else None
        ),
        "gclid_redirect_or_js_loss": gclid_lost if gclid_http_ok is not None else None,
        "mobile_banner_backdrop_or_h1_occluded": (
            browser.get("mobile_390px", {}).get("combined_mobile_flag") if has_browser else None
        ),
        "raw_html_h1_missing": (
            (not bool(raw_html.get("h1_present")))
            if raw_html_available
            else None
        ),
        "noindex_detected": (
            bool(raw_html.get("noindex_detected"))
            if raw_html_available
            else None
        ),
        "robots_content_signal_multi_group_split": (
            bool(robots.get("content_signal_multi_group_split"))
            if robots_evaluable
            else None
        ),
        "robots_duplicate_wildcard_groups": (
            bool(robots.get("rfc9309_duplicate_wildcard_groups"))
            if robots_evaluable
            else None
        ),
        "post_reject_tier1_fired": (
            bool(post_reject.get("post_reject_tier1_fired")) if isinstance(post_reject, dict) else None
        ),
    }

    p4: float | None
    if raw_html_available:
        p4_val = 100.0
        if bots.get("OAI-SearchBot") == "disallowed":
            p4_val -= 35.0
        if bots.get("ClaudeBot") == "disallowed":
            p4_val -= 20.0
        if js_gap_pct is not None and js_gap_pct >= 50.0:
            p4_val -= 30.0
        if not raw_html.get("schema_jsonld_present"):
            p4_val -= 15.0
        p4 = max(0.0, min(100.0, p4_val))
    else:
        p4 = None

    scores: dict[str, float | None] = {
        "pillar_1_tracking": None,
        "pillar_2_consent": None,
        "pillar_3_mobile": None,
        "pillar_4_ai_raw_html": p4,
    }

    if has_browser:
        p1 = 50.0
        sgtm_cls = browser.get("sgtm", {}).get("classification")
        if sgtm_cls in ("same_origin_proxy_or_gtg", "subdomain_ip_match"):
            p1 += 35.0
        elif sgtm_cls == "subdomain_ip_mismatch_7d_cap":
            p1 -= 25.0
        if gclid_lost:
            p1 -= 25.0
        elif gclid_http_ok is True:
            p1 += 15.0
        scores["pillar_1_tracking"] = max(0.0, min(100.0, p1))

        cold = browser.get("cold_load", {})
        t1_beacons = cold.get("tier1_beacons", [])
        has_google_t1 = any(b.get("vendor") == "Google" for b in t1_beacons)
        has_non_google_t1 = any(b.get("vendor") != "Google" for b in t1_beacons)
        p2 = 100.0
        if has_google_t1:
            p2 -= 35.0
        elif cold.get("tier1_cold_load"):
            p2 -= 30.0
        if cold.get("tracking_cookies"):
            p2 -= 20.0
        if has_non_google_t1:
            p2 -= 15.0
        if browser.get("cmp", {}).get("first_layer_reject_missing"):
            p2 -= 10.0
        scores["pillar_2_consent"] = max(0.0, min(100.0, p2))

        mob = browser.get("mobile_390px", {})
        if mob.get("effective_block_pct") is not None:
            p3 = 100.0 - float(mob["effective_block_pct"])
            if mob.get("combined_mobile_flag"):
                p3 -= 15.0
            scores["pillar_3_mobile"] = max(0.0, min(100.0, round(p3, 1)))

    core_5 = [
        flags["tier1_cold_load"],
        flags["first_layer_reject_missing"],
        flags["sgtm_subdomain_ip_mismatch"],
        flags["gclid_redirect_or_js_loss"],
        flags["mobile_banner_backdrop_or_h1_occluded"],
    ]
    core_5_triggered = sum(1 for v in core_5 if v is True)

    gate = evaluate_fail_on_gate(flags, fail_on_rules or [], allow_skipped=allow_skipped)
    findings = build_actionable_findings(report, flags)

    bot_challenge_detected = bool(
        (browser.get("bot_challenge") or {}).get("detected")
        or (raw_html.get("bot_challenge") or {}).get("detected")
        or ((browser.get("mobile_390px") or {}).get("bot_challenge") or {}).get("detected")
    )

    return {
        "js_main_content_gap_pct": js_gap_pct,
        "core_5_risk_count": core_5_triggered if has_browser else None,
        "bot_challenge_detected": bot_challenge_detected,
        "flags": flags,
        "scores": scores,
        "findings": findings,
        "gate": gate,
        "disclaimer": (
            "Technical observation only, not legal advice. Pre-consent cookies/beacons, DNS IP-prefix "
            "mismatches, and robots.txt rules describe observable technical signals."
        ),
    }


def build_actionable_findings(report: dict[str, Any], flags: dict[str, bool | None]) -> list[dict[str, str]]:
    """Produce concise, plain-language technical findings from observed audit signals."""
    findings: list[dict[str, str]] = []
    meta = report.get("meta", {})
    browser = report.get("browser", {})
    has_browser = bool(browser.get("available"))
    raw_html = report.get("raw_html", {})
    robots = report.get("ai_and_robots", {}).get("robots_txt", {})

    browser_ch = browser.get("bot_challenge") or {}
    raw_ch = raw_html.get("bot_challenge") or {}
    mob_ch = (browser.get("mobile_390px") or {}).get("bot_challenge") or {}
    active_ch = browser_ch if browser_ch.get("detected") else (raw_ch if raw_ch.get("detected") else (mob_ch if mob_ch.get("detected") else None))
    if active_ch:
        findings.append({
            "severity": "RISK",
            "area": "WAF / Bot Challenge",
            "message": (
                f"Target returned a {active_ch.get('vendor') or 'WAF'} bot challenge "
                f"({active_ch.get('reason') or 'interstitial'}); affected checks are marked inconclusive. "
                "Use --proxy with an EU egress proxy or run on a trusted self-hosted runner."
            ),
        })
    elif meta.get("requested_mode") == "full-browser" and not has_browser:
        findings.append({
            "severity": "RISK",
            "area": "Browser Audit",
            "message": (
                f"Browser audit did not complete ({browser.get('error') or 'unknown error'}); "
                "browser-based consent and mobile checks are marked inconclusive."
            ),
        })

    if not raw_html.get("available", True) and not raw_ch.get("detected"):
        findings.append({
            "severity": "RISK",
            "area": "HTTP",
            "message": (
                f"Initial raw HTML fetch did not return a readable 2xx page (HTTP {meta.get('http_status')}); "
                "raw HTML checks were skipped."
            ),
        })

    if has_browser:
        cold = browser.get("cold_load", {})
        cmp_info = browser.get("cmp", {})
        mob = browser.get("mobile_390px", {})

        if flags.get("tier1_cold_load") is True:
            cookies = cold.get("tracking_cookies") or []
            beacons = sorted({b.get("vendor", "unknown") for b in cold.get("tier1_beacons", [])})
            parts = []
            if cookies:
                parts.append(f"cookies: {', '.join(cookies[:5])}")
            if beacons:
                parts.append(f"beacons: {', '.join(beacons[:5])}")
            detail = f" ({'; '.join(parts)})" if parts else ""
            findings.append({
                "severity": "RISK",
                "area": "Consent",
                "message": f"Pre-consent Tier 1 tracking fired on cold load{detail}. Gate tags behind consent or set Consent Mode v2 default denied.",
            })

        if flags.get("first_layer_reject_missing") is True:
            vendors = ", ".join(cmp_info.get("vendors") or []) or "detected CMP"
            findings.append({
                "severity": "RISK",
                "area": "Consent",
                "message": f"No explicit layer-1 reject or essential-only button found for {vendors}.",
            })

        if flags.get("post_reject_tier1_fired") is True:
            pr = browser.get("post_reject") or {}
            btn = pr.get("clicked_button") or "reject button"
            findings.append({
                "severity": "RISK",
                "area": "Consent",
                "message": f"Tier 1 tracking signals fired even after clicking '{btn}'.",
            })

        cm = cold.get("consent_mode_v2")
        if cm:
            gcd_sum = (cm.get("gcd") or {}).get("summary")
            dom_sum = cm.get("dom_summary")
            if gcd_sum == "default_granted" or dom_sum == "default_granted":
                findings.append({
                    "severity": "RISK",
                    "area": "Consent",
                    "message": "Google Consent Mode v2 defaults to granted on cold load instead of denied.",
                })
        elif "Google" in (cold.get("vendors_detected") or []) or "Google Tag Manager / gtag" in (cold.get("tier3_loaders") or []):
            findings.append({
                "severity": "INFO",
                "area": "Consent",
                "message": "Google tags loaded without observable Consent Mode v2 signals (neither gcs/gcd nor DOM ics/dataLayer).",
            })

        if flags.get("sgtm_subdomain_ip_mismatch") is True:
            findings.append({
                "severity": "RISK",
                "area": "Tracking",
                "message": "Server-side GTM subdomain fails WebKit IPv4 /16 & IPv6 /64 prefix match (7-day Safari cookie cap exposure).",
            })

        if flags.get("mobile_banner_backdrop_or_h1_occluded") is True:
            cov = mob.get("banner_coverage_pct")
            cov_s = f"{cov}% viewport coverage" if cov is not None else "fullscreen overlay"
            h1_s = " and occludes <h1>" if mob.get("h1_occluded") else ""
            findings.append({
                "severity": "RISK",
                "area": "Mobile",
                "message": f"Mobile (390x844) consent banner blocks the screen ({cov_s}{h1_s}). Consider a compact bottom banner without fullscreen backdrop.",
            })

    if flags.get("gclid_redirect_or_js_loss") is True:
        stripped_by = report.get("gclid_http", {}).get("stripped_by") or "client-side JS"
        findings.append({
            "severity": "RISK",
            "area": "Tracking",
            "message": f"Synthetic ?gclid= parameter was stripped ({stripped_by}), risking Google Ads conversion attribution loss.",
        })

    if flags.get("noindex_detected") is True:
        findings.append({
            "severity": "RISK",
            "area": "AI/SEO",
            "message": "Page sends a noindex directive (meta robots or X-Robots-Tag), blocking search indexing.",
        })

    if flags.get("raw_html_h1_missing") is True:
        findings.append({
            "severity": "RISK",
            "area": "AI/SEO",
            "message": "No <h1> element found in raw server HTML (only JS-rendered or missing).",
        })

    if flags.get("robots_content_signal_multi_group_split") is True or flags.get("robots_duplicate_wildcard_groups") is True:
        cnt = robots.get("wildcard_group_count", 2)
        findings.append({
            "severity": "RISK",
            "area": "AI/SEO",
            "message": f"robots.txt has {cnt} User-agent: * groups, which breaks non-RFC-9309 first-group-wins parsers.",
        })

    if not any(f["severity"] == "RISK" for f in findings):
        findings.append({
            "severity": "OK",
            "area": "Summary",
            "message": "No critical pre-consent tracking, GCLID, mobile banner, or indexing risks triggered.",
        })

    return findings
