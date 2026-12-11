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


def parse_fail_on_rules(raw: str | None) -> list[str]:
    """Parse and validate comma-separated --fail-on rule names."""
    if not raw or not raw.strip():
        return []
    tokens = [t.strip().lower() for t in raw.split(",") if t.strip()]
    resolved: list[str] = []
    for tok in tokens:
        if tok == "all":
            for core in CORE_FIVE_RULES:
                if core not in resolved:
                    resolved.append(core)
        elif tok in FAIL_ON_RULES:
            if tok not in resolved:
                resolved.append(tok)
        else:
            valid = ", ".join(["all", *FAIL_ON_RULES.keys()])
            raise ValueError(f"Unknown --fail-on rule {tok!r}. Valid rules: {valid}")
    return resolved


def evaluate_fail_on_gate(flags: dict[str, bool | None], rules: list[str]) -> dict[str, Any]:
    """Evaluate requested --fail-on rules against computed summary flags."""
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

    return {
        "requested": rules,
        "triggered": triggered,
        "passed": passed,
        "skipped": skipped,
        "failed": bool(triggered),
    }


def compute_js_content_gap_pct(raw_words: int, dom_words: int | None) -> float | None:
    """Compute share of visible main content missing in raw server HTML."""
    if dom_words is None or dom_words <= 0:
        return None
    if raw_words >= dom_words:
        return 0.0
    return round(((dom_words - raw_words) / dom_words) * 100.0, 1)


def build_audit_summary(report: dict[str, Any], fail_on_rules: list[str] | None = None) -> dict[str, Any]:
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

    dom_words = browser.get("desktop_dom", {}).get("word_count") if has_browser else None
    js_gap_pct = compute_js_content_gap_pct(raw_html.get("word_count", 0), dom_words)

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
            if raw_html.get("available", True)
            else None
        ),
        "robots_content_signal_multi_group_split": bool(robots.get("content_signal_multi_group_split")),
        "robots_duplicate_wildcard_groups": bool(robots.get("rfc9309_duplicate_wildcard_groups")),
        "post_reject_tier1_fired": (
            bool(post_reject.get("post_reject_tier1_fired")) if isinstance(post_reject, dict) else None
        ),
    }

    p4 = 100.0
    if bots.get("OAI-SearchBot") == "disallowed":
        p4 -= 35.0
    if bots.get("ClaudeBot") == "disallowed":
        p4 -= 20.0
    if js_gap_pct is not None and js_gap_pct >= 50.0:
        p4 -= 30.0
    if not raw_html.get("schema_jsonld_present"):
        p4 -= 15.0
    p4 = max(0.0, min(100.0, p4))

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

    gate = evaluate_fail_on_gate(flags, fail_on_rules or [])

    return {
        "js_main_content_gap_pct": js_gap_pct,
        "core_5_risk_count": core_5_triggered if has_browser else None,
        "flags": flags,
        "scores": scores,
        "gate": gate,
        "disclaimer": (
            "Technical observation only, not legal advice. Pre-consent cookies/beacons, DNS IP-prefix "
            "mismatches, and robots.txt rules describe observable technical signals."
        ),
    }
