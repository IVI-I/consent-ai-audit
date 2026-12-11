---
name: consent-ai-audit
description: Audit a single URL for pre-consent tracking (Tier 1/2/3), Google Consent Mode v2 (Advanced gcs/gcd and Basic DOM ics/dataLayer), CMP detection & layer-1 reject buttons, server-side GTM WebKit IP-prefix exposure, GCLID redirect/JS survival, 390x844 mobile banner UX, robots.txt AI crawler policies (RFC 9309 duplicate wildcard groups, Cloudflare Content-Signal, IETF Content-Usage), and /llms.txt validity. Use when debugging tracking/consent regressions, checking post-deploy ad-measurement health, or inspecting AI crawler readiness on a website.
---

# consent-ai-audit

Run single-URL technical audits of tracking, Consent Mode v2, server-side tagging, mobile consent UX, and AI crawler directives using the `consent-ai-audit` CLI (aligned with Technical Report `FW-TR-2026-01`, DOI `10.5281/zenodo.24899638`).

## Installation

Choose the install footprint matching the check you need:

```bash
# Full headless Chromium + HTTP/DNS/robots.txt/llms.txt audit
pip install "git+https://github.com/IVI-I/consent-ai-audit.git#egg=consent-ai-audit[browser]"
playwright install chromium

# Fast zero-dependency HTTP/DNS/GCLID/robots.txt/llms.txt/raw-HTML audit only
pip install "git+https://github.com/IVI-I/consent-ai-audit.git"
```

## Workflow

1. **Select the right audit mode for the task:**
   - **Quick HTTP/AI/SEO check (no browser required):** checks raw HTML `<h1>` + Schema.org JSON-LD, `?gclid=` HTTP redirect chain, `/robots.txt` AI crawler rules + Cloudflare `Content-Signal` + IETF `Content-Usage` + duplicate `User-agent: *` groups, EU TDM signals, and `/llms.txt` (`Content-Type`, soft-404 filter, `llmstxt.org` structure):
     ```bash
     consent-ai-audit https://example.com --no-browser --json
     ```
   - **Full cold-load & mobile UX audit (recommended for tracking/consent):** runs headless Chromium Desktop (`1440x900`) and Mobile (`390x844`) with zero user interaction, optionally saving screenshots and a portable single-file HTML report:
     ```bash
     consent-ai-audit https://example.com --screenshots ./shots --html-out audit.html --json-out audit.json --markdown-out audit.md
     ```
   - **Interactive reject test:** also clicks a detected layer-1 reject/essential-only button and checks whether Tier 1 cookies or beacons fire afterward:
     ```bash
     consent-ai-audit https://example.com --interactive --json-out audit.json
     ```
   - **Fail-closed CI regression gate:** add `--fail-on` with any comma-separated combination of `tier1`, `no-reject`, `sgtm-mismatch`, `gclid-loss`, `mobile-block`, `missing-h1`, `noindex`, `split-wildcard`, `dup-wildcard`, `post-reject`, `core` (5 core browser/tracking rules), or `all` (all rules applicable to the active mode). Exit codes: `0` pass (or report-only without `--fail-on`), `1` gate failed, `2` invalid or incompatible configuration (e.g., `--no-browser` with browser-only rules), `3` inconclusive (skipped rule due to browser error, HTTP failure, or detected WAF/bot challenge unless `--allow-skipped` is set). Pass `--proxy http://host:port` to route both Playwright and HTTP checks through an EU egress proxy when geo-targeted CMPs behave differently outside the EU.

2. **Parse and interpret the structured JSON report accurately:**
   - **Cold-load taxonomy (`browser.cold_load.cold_tier_exclusive`):**
     - `tier1_tracking`: tracking cookies (e.g. `_ga`, `_gcl_au`, `_fbp`, `_clck`, `__oppref`, `__obref`) or unguarded marketing/session beacons fired before consent.
     - `tier2_denied_ping_only`: cookieless Consent Mode denied pings (`gcs=G100`, `gcd` default-denied, UET `asc=D`) without Tier 1 hits.
     - `tier3_loader_only`: passive `.js` tag loaders without cookies or beacons.
     - `none`: no tracking cookies, beacons, or known tag loaders observed on cold load.
   - **Consent Mode v2 (`browser.cold_load.consent_mode_v2`):**
     - `implementation_mode: "advanced"`: denied pings (`gcs`/`gcd`) observed on cold load.
     - `implementation_mode: "basic"`: Consent Mode defaults found in DOM (`window.google_tag_data.ics.entries` or `dataLayer`) with no cold-load Google pings.
     - Also inspect `browser.cold_load.privacy_apis` (`tcfapi`, `gpp`) and `browser.cmp.sources` (`requests`, `js_globals`, `raw_html`) when diagnosing first-party CNAME CMP setups.
   - **sGTM WebKit exposure (`browser.sgtm.classification`):**
     - `subdomain_ip_mismatch_7d_cap` is a DNS IPv4 `/16` and IPv6 `/64` prefix indicator for WebKit's CNAME/IP-cloaking 7-day cookie cap, not a multi-day Safari persistence test.
   - **AI crawlers & `/llms.txt` (`ai_and_robots`):**
     - Flag `robots_txt.content_signal_multi_group_split` or `robots_txt.rfc9309_duplicate_wildcard_groups` when CDN-injected `User-agent: *` blocks precede origin rules (breaks non-RFC-9309 first-group-wins parsers).
     - Inspect `llms_txt.present`, `llms_txt.content_type`, `llms_txt.spec_valid`, `llms_txt.html_soft_404`, and `llms_txt.non_text_response`.

3. **Report findings with precision and appropriate scope:**
   - Present concrete observed signals (exact cookie names, beacon vendors, `gcs`/`gcd`/DOM defaults, stripped redirect hop, `robots.txt` group count, `/llms.txt` content type).
   - Treat all findings as **technical observations, not legal advice**; never claim GDPR compliance or non-compliance as a legal verdict.
   - Keep usage strictly **single-URL and read-only**; do not repurpose this CLI for bulk scraping across lists of third-party domains.
