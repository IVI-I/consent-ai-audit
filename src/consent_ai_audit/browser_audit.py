"""Headless Chromium audit engine (Desktop 1440x900 cold load + Mobile 390x844 UX)."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .http_checks import compare_webkit_ip_prefixes
from .signatures import (
    CMP_SIGNATURES,
    DIRECT_BEACON_PATTERNS,
    GOOGLE_BEACON_PATTERN,
    LAYER1_REJECT_PATTERN,
    TAG_LOADER_PATTERNS,
    UET_BEACON_PATTERN,
    classify_cold_load_tier,
    is_google_hit_denied,
    is_tracking_cookie,
    is_uet_hit_denied,
    registrable_domain,
)

# JavaScript probe that inspects open shadow roots (needed for Usercentrics v2/v3, etc.)
_DOM_INSPECT_JS = r"""
() => {
  const vw = window.innerWidth || 1;
  const vh = window.innerHeight || 1;
  const vpArea = vw * vh;

  function collectAllElements(root, out = []) {
    if (!root) return out;
    const nodes = root.querySelectorAll ? root.querySelectorAll('*') : [];
    for (const el of nodes) {
      out.push(el);
      if (el.shadowRoot) collectAllElements(el.shadowRoot, out);
    }
    return out;
  }

  const allEls = collectAllElements(document);
  const cmpKeywords = /cookie|consent|cmp|gdpr|privacy|usercentrics|onetrust|cookiebot|borlabs|ccm19|didomi|klaro|pandectes|complianz/i;
  const buttonTexts = [];
  let maxBannerArea = 0;
  let fullscreenBackdrop = false;
  let cmpDomFound = false;

  for (const el of allEls) {
    const id = typeof el.id === 'string' ? el.id : '';
    const cls = typeof el.className === 'string' ? el.className : '';
    const role = (el.getAttribute && el.getAttribute('role')) || '';
    const aria = (el.getAttribute && el.getAttribute('aria-label')) || '';
    const tag = (el.tagName || '').toLowerCase();

    const style = window.getComputedStyle(el);
    if (!style || style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity || '1') < 0.05) {
      continue;
    }

    const rect = el.getBoundingClientRect();
    const area = Math.max(0, Math.min(rect.right, vw) - Math.max(rect.left, 0)) *
                 Math.max(0, Math.min(rect.bottom, vh) - Math.max(rect.top, 0));

    const looksLikeCmp = cmpKeywords.test(id + ' ' + cls + ' ' + aria) ||
      (role === 'dialog' && cmpKeywords.test((el.innerText || '').slice(0, 400)));

    if (looksLikeCmp && area > 2500) {
      cmpDomFound = true;
      const pos = style.position;
      const zIndex = parseInt(style.zIndex || '0', 10) || 0;
      const coversFull = rect.width >= vw * 0.85 && rect.height >= vh * 0.85 && (pos === 'fixed' || pos === 'sticky' || zIndex >= 100);
      if (coversFull && style.pointerEvents !== 'none') {
        fullscreenBackdrop = true;
      }
      if (area < vpArea * 0.99 || !coversFull) {
        if (area > maxBannerArea) maxBannerArea = area;
      } else if (maxBannerArea === 0) {
        maxBannerArea = area;
      }
    }

    if (tag === 'button' || role === 'button' || (tag === 'a' && cmpKeywords.test(cls + ' ' + id))) {
      const txt = (el.innerText || el.textContent || aria || '').replace(/\s+/g, ' ').trim();
      if (txt && txt.length <= 80 && rect.width > 10 && rect.height > 10) {
        buttonTexts.push(txt);
      }
    }
  }

  const h1 = document.querySelector('h1');
  let h1Present = false;
  let h1Text = null;
  let h1Occluded = false;
  if (h1) {
    const r = h1.getBoundingClientRect();
    h1Text = (h1.innerText || h1.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 140);
    if (r.width > 0 && r.height > 0) {
      h1Present = true;
      if (r.top >= 0 && r.top < vh) {
        const cx = Math.min(vw - 2, Math.max(2, r.left + r.width / 2));
        const cy = Math.min(vh - 2, Math.max(2, r.top + Math.min(r.height / 2, 20)));
        const topEl = document.elementFromPoint(cx, cy);
        if (topEl && topEl !== h1 && !h1.contains(topEl) && !topEl.contains(h1)) {
          h1Occluded = true;
        }
      }
    }
  }

  const bodyText = (document.body ? document.body.innerText : '') || '';
  const words = bodyText.trim().split(/\s+/).filter(w => w.length >= 2).length;
  const jsonLdCount = document.querySelectorAll('script[type="application/ld+json"]').length;

  return {
    cmpDomFound,
    bannerCoveragePct: Math.round((Math.min(maxBannerArea, vpArea) / vpArea) * 1000) / 10,
    fullscreenBackdrop,
    h1Present,
    h1Text,
    h1Occluded,
    domWordCount: words,
    domJsonLdCount: jsonLdCount,
    buttonTexts: Array.from(new Set(buttonTexts)).slice(0, 120),
    finalUrl: window.location.href,
  };
}
"""


def _is_first_party_sgtm_request(req_url: str, landing_host: str) -> str | None:
    """Detect first-party same-origin or subdomain sGTM/tagging endpoints."""
    parsed = urlparse(req_url)
    host = (parsed.hostname or "").lower()
    if not host:
        return None
    if registrable_domain(host) != registrable_domain(landing_host):
        return None
    path = parsed.path.lower()
    if any(p in path for p in ("/g/collect", "/j/collect", "/gtm.js", "/gtag/js", "/metrics/g/collect")):
        return host
    if host != landing_host.lower():
        sub = host.removesuffix("." + registrable_domain(landing_host))
        if any(tok in sub.split(".") for tok in ("sgtm", "gtm", "sst", "tagging", "metrics", "data", "track", "analytics", "stape")):
            if "/collect" in path or "gtm" in path or "gtag" in path or "mp/" in path:
                return host
    return None


def _analyze_requests_and_cookies(
    requests_seen: list[str],
    cookies_seen: list[dict[str, Any]],
    landing_host: str,
) -> dict[str, Any]:
    """Classify captured requests and cookies into FW-TR-2026-01 cold-load tiers."""
    tracking_cookies: list[str] = []
    for c in cookies_seen:
        name = str(c.get("name", ""))
        if is_tracking_cookie(name) and name not in tracking_cookies:
            tracking_cookies.append(name)

    tier1_beacons: list[dict[str, Any]] = []
    tier2_denied_pings: list[dict[str, Any]] = []
    tier3_loaders: list[str] = []
    vendors_seen: set[str] = set()
    sgtm_hosts: set[str] = set()
    consent_mode_samples: list[dict[str, Any]] = []
    cmp_from_requests: set[str] = set()

    for url in requests_seen:
        low = url.lower()

        for cmp_name, markers in CMP_SIGNATURES.items():
            if any(m in low for m in markers):
                cmp_from_requests.add(cmp_name)

        sgtm_host = _is_first_party_sgtm_request(url, landing_host)
        if sgtm_host:
            sgtm_hosts.add(sgtm_host)

        if GOOGLE_BEACON_PATTERN.search(url) or (sgtm_host and "/g/collect" in low):
            vendors_seen.add("Google")
            denied, cm_info = is_google_hit_denied(url)
            if cm_info.get("gcs") or cm_info.get("gcd"):
                consent_mode_samples.append(cm_info)
            if denied:
                tier2_denied_pings.append({"vendor": "Google", "url": url[:220], **cm_info})
            else:
                tier1_beacons.append({"vendor": "Google", "url": url[:220], **cm_info})
            continue

        if UET_BEACON_PATTERN.search(url):
            vendors_seen.add("Microsoft UET")
            if is_uet_hit_denied(url):
                tier2_denied_pings.append({"vendor": "Microsoft UET", "url": url[:220]})
            else:
                tier1_beacons.append({"vendor": "Microsoft UET", "url": url[:220]})
            continue

        matched_beacon = False
        for vendor, pat in DIRECT_BEACON_PATTERNS:
            if pat.search(url):
                vendors_seen.add(vendor)
                tier1_beacons.append({"vendor": vendor, "url": url[:220]})
                matched_beacon = True
                break
        if matched_beacon:
            continue

        for vendor, pat in TAG_LOADER_PATTERNS:
            if pat.search(url):
                vendors_seen.add(vendor)
                if vendor not in tier3_loaders:
                    tier3_loaders.append(vendor)
                break

    exclusive_tier = classify_cold_load_tier(
        has_tracking_cookies=bool(tracking_cookies),
        has_tier1_beacons=bool(tier1_beacons),
        has_denied_pings=bool(tier2_denied_pings),
        has_tag_loaders=bool(tier3_loaders),
    )

    return {
        "cold_tier_exclusive": exclusive_tier,
        "tier1_cold_load": bool(tracking_cookies or tier1_beacons),
        "tracking_cookies": sorted(tracking_cookies),
        "tier1_beacons": tier1_beacons[:25],
        "tier2_denied_pings": tier2_denied_pings[:15],
        "tier3_loaders": sorted(tier3_loaders),
        "vendors_detected": sorted(vendors_seen),
        "tag_provider_count": len(vendors_seen),
        "consent_mode_v2": consent_mode_samples[0] if consent_mode_samples else None,
        "sgtm_hosts": sorted(sgtm_hosts),
        "cmp_from_requests": sorted(cmp_from_requests),
    }


def run_browser_audit(
    url: str,
    timeout_sec: float = 25.0,
    interactive: bool = False,
    browser_channel: str | None = None,
) -> dict[str, Any]:
    """Run headless Chromium Desktop (1440x900) and Mobile (390x844) audits."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return {
            "available": False,
            "error": (
                "Playwright is not installed. Run with --no-browser for HTTP/DNS/robots.txt checks, "
                "or install browser support via: pip install 'consent-ai-audit[browser]' && playwright install chromium"
            ),
        }

    timeout_ms = int(timeout_sec * 1000)

    parsed = urlparse(url)
    q = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k.lower() != "gclid"]
    q.append(("gclid", "consent_ai_audit_js_probe"))
    probe_url = urlunparse(parsed._replace(query=urlencode(q)))

    with sync_playwright() as p:
        launch_kwargs: dict[str, Any] = {"headless": True}
        if browser_channel:
            launch_kwargs["channel"] = browser_channel
        browser = p.chromium.launch(**launch_kwargs)
        try:
            desk_ctx = browser.new_context(
                viewport={"width": 1440, "height": 900},
                locale="de-DE",
                ignore_https_errors=False,
            )
            page = desk_ctx.new_page()
            requests_seen: list[str] = []
            page.on("request", lambda req: requests_seen.append(req.url))

            page.goto(probe_url, wait_until="domcontentloaded", timeout=timeout_ms)
            try:
                page.wait_for_load_state("networkidle", timeout=min(8000, timeout_ms))
            except Exception:
                pass
            page.wait_for_timeout(2000)

            desk_dom = page.evaluate(_DOM_INSPECT_JS)
            desk_cookies = desk_ctx.cookies()
            landing_url = desk_dom.get("finalUrl") or page.url
            landing_host = urlparse(landing_url).hostname or urlparse(url).hostname or ""

            final_qs = {k.lower() for k, _ in parse_qsl(urlparse(landing_url).query)}
            gclid_present_after_js = "gclid" in final_qs

            reject_buttons = [
                txt for txt in desk_dom.get("buttonTexts", []) if LAYER1_REJECT_PATTERN.search(txt)
            ]

            cold_analysis = _analyze_requests_and_cookies(requests_seen, desk_cookies, landing_host)

            post_reject: dict[str, Any] | None = None
            if interactive and reject_buttons:
                pre_req_count = len(requests_seen)
                pre_cookie_names = {c["name"] for c in desk_cookies}
                clicked_label = None
                for label in reject_buttons[:3]:
                    try:
                        loc = page.get_by_role("button", name=re.compile(re.escape(label), re.I)).first
                        if loc.is_visible(timeout=1500):
                            loc.click(timeout=3000)
                            clicked_label = label
                            break
                    except Exception:
                        continue
                if clicked_label:
                    page.wait_for_timeout(2000)
                    new_reqs = requests_seen[pre_req_count:]
                    after_cookies = desk_ctx.cookies()
                    new_tracking_cookies = sorted(
                        c["name"]
                        for c in after_cookies
                        if c["name"] not in pre_cookie_names and is_tracking_cookie(c["name"])
                    )
                    post_res = _analyze_requests_and_cookies(new_reqs, [], landing_host)
                    post_reject = {
                        "clicked_button": clicked_label,
                        "new_tracking_cookies": new_tracking_cookies,
                        "new_tier1_beacons": post_res["tier1_beacons"],
                        "post_reject_tier1_fired": bool(new_tracking_cookies or post_res["tier1_beacons"]),
                    }

            desk_ctx.close()

            mob_ctx = browser.new_context(
                viewport={"width": 390, "height": 844},
                is_mobile=True,
                has_touch=True,
                locale="de-DE",
            )
            mob_page = mob_ctx.new_page()
            mob_page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            try:
                mob_page.wait_for_load_state("networkidle", timeout=min(7000, timeout_ms))
            except Exception:
                pass
            mob_page.wait_for_timeout(1500)
            mob_dom = mob_page.evaluate(_DOM_INSPECT_JS)
            mob_ctx.close()
        finally:
            browser.close()

    sgtm_checks = [compare_webkit_ip_prefixes(landing_host, h) for h in cold_analysis["sgtm_hosts"]]
    if any(c["classification"] == "subdomain_ip_mismatch_7d_cap" for c in sgtm_checks):
        sgtm_summary = "subdomain_ip_mismatch_7d_cap"
    elif any(c["classification"] == "subdomain_ip_match" for c in sgtm_checks):
        sgtm_summary = "subdomain_ip_match"
    elif any(c["classification"] == "same_origin_proxy_or_gtg" for c in sgtm_checks):
        sgtm_summary = "same_origin_proxy_or_gtg"
    else:
        sgtm_summary = "no_sgtm_detected"

    cmp_detected = bool(cold_analysis["cmp_from_requests"] or desk_dom["cmpDomFound"] or mob_dom["cmpDomFound"])
    mob_banner_visible = bool(mob_dom["cmpDomFound"] and (mob_dom["bannerCoveragePct"] > 0 or mob_dom["fullscreenBackdrop"]))
    mob_effective_block = 100.0 if mob_dom["fullscreenBackdrop"] else float(mob_dom["bannerCoveragePct"])
    mob_combined_flag = bool(mob_dom["fullscreenBackdrop"] or mob_dom["h1Occluded"])

    return {
        "available": True,
        "error": None,
        "landing_url": landing_url,
        "cold_load": cold_analysis,
        "cmp": {
            "detected": cmp_detected,
            "vendors": cold_analysis["cmp_from_requests"],
            "layer1_reject_buttons": reject_buttons[:5],
            "first_layer_reject_missing": bool(cmp_detected and not reject_buttons),
        },
        "post_reject": post_reject,
        "sgtm": {
            "classification": sgtm_summary,
            "endpoints": sgtm_checks,
        },
        "gclid_present_after_js": gclid_present_after_js,
        "desktop_dom": {
            "h1_present": desk_dom["h1Present"],
            "h1_text": desk_dom["h1Text"],
            "word_count": desk_dom["domWordCount"],
            "jsonld_script_count": desk_dom["domJsonLdCount"],
        },
        "mobile_390px": {
            "banner_visible": mob_banner_visible,
            "banner_coverage_pct": mob_dom["bannerCoveragePct"],
            "fullscreen_backdrop": mob_dom["fullscreenBackdrop"],
            "effective_block_pct": mob_effective_block,
            "h1_occluded": mob_dom["h1Occluded"],
            "combined_mobile_flag": mob_combined_flag,
        },
    }
