# consent-ai-audit

[![CI](https://github.com/IVI-I/consent-ai-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/IVI-I/consent-ai-audit/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/consent-ai-audit.svg)](https://pypi.org/project/consent-ai-audit/)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-Consent%20%26%20AI%20Crawler%20Audit-blue?logo=github)](https://github.com/marketplace/actions/consent-ai-crawler-audit)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/IVI-I/consent-ai-audit/blob/main/LICENSE)
[![Methodology DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24899638.svg)](https://doi.org/10.5281/zenodo.24899638)

Fail-closed **pre-consent tracking & Google Consent Mode v2 CI gate** ([PyPI CLI](https://pypi.org/project/consent-ai-audit/) + [GitHub Marketplace Action](https://github.com/marketplace/actions/consent-ai-crawler-audit)) for post-deploy web measurement checks. Catches pre-consent cookies/beacons, missing layer-1 reject buttons, and broken Consent Mode v2 (`gcs`/`gcd` + Basic DOM state) before they linger in production, plus sGTM WebKit IP-prefix exposure, `?gclid=` redirect loss, mobile banner blocking (`390×844`), and AI crawler directives (`robots.txt`, `/llms.txt`).

Built as the open-source single-URL companion to Technical Report **FW-TR-2026-01** (*Tracking, Consent, Mobile UX, and AI Crawlers on 972 Google Ads Advertiser Websites in Germany*, [doi:10.5281/zenodo.24899638](https://doi.org/10.5281/zenodo.24899638), replication repo [`IVI-I/de-tracking-ai-2026`](https://github.com/IVI-I/de-tracking-ai-2026)).

---

## Sample Output

```text
==============================================================================
consent-ai-audit v0.5.1  |  https://example.com/
Mode: full-browser  |  Final URL: https://example.com/  |  HTTP 200
==============================================================================

[1] COLD-LOAD CONSENT & TRACKING
  Exclusive Cold-Load Tier : tier2_denied_ping_only
  Tier 1 Pre-Consent       : NO [OK]
  Tracking Cookies         : none
  Tier 1 Beacons           : 0 (none)
  Tier 2 Denied Pings      : 1
  Tier 3 Tag Loaders       : Google Tag Manager / gtag
  Consent Mode v2          : gcs=G100 | gcd=13p3p3p2p5 (default_denied) [advanced + DOM] [OK]
  CMP Detected             : YES (usercentrics)
  Layer-1 Reject Missing   : NO [OK]
  Server-Side Tagging      : same_origin_proxy_or_gtg [OK]

[2] GCLID CLICK-ID SURVIVAL
  HTTP Redirect Survival   : PRESERVED [OK]
  Client-Side JS Survival  : PRESERVED [OK]

[3] MOBILE VIEWPORT (390x844 px)
  Mobile Banner Visible    : YES
  Raw Banner Coverage      : 38.4%
  Fullscreen Backdrop      : NO
  H1 Occluded              : NO
  Combined Mobile Flag     : NO [OK]

[4] AI CRAWLERS, ROBOTS.TXT & RAW HTML
  robots.txt Readable      : YES (HTTP 200) [OK]
  Core AI Bots             : GPTBot=allowed | ClaudeBot=allowed | OAI-SearchBot=allowed
  Cloudflare Content-Signal: NO (duplicate UA:* groups: NO, count=1) [OK]
  IETF Content-Usage       : robots.txt=YES | HTTP header=search=y, train-ai=y
  /llms.txt                : YES (origin=custom_or_other, ct=text/markdown, bytes=1420, spec_valid=YES, links=6, soft404=NO) [OK]
  Raw HTML <h1>            : YES (Example Headline) [OK]
  Raw HTML Schema JSON-LD  : YES (Organization, WebPage, WebSite) [OK]
  Indexing (Meta/X-Robots) : INDEXABLE [OK]
  Canonical                : https://example.com/
  robots.txt Sitemap       : YES (1) [OK]

[5] SUMMARY SCORES (FW-TR-2026-01, 0-100)
  Tracking: 100.0 | Consent: 100.0 | Mobile: 61.6 | AI/HTML: 100.0
  Core 5 Risk Flags        : 0 / 5 triggered
  CI Gate (--fail-on)      : PASSED [OK]

[6] TOP FINDINGS
  [OK] Cold-Load: No Tier 1 pre-consent cookies or beacons detected; Consent Mode v2 defaults to denied.
==============================================================================
```

---

## What It Checks

1. **Cold-Load Consent (3-Tier Mutually Exclusive Taxonomy):**
   - **Tier 1 (`tier1_tracking`):** Tracking cookies (`_ga`, `_gcl_au`, `_fbp`, `_clck`, `_uetvid`, `_ttp`, `__oppref`, `__obref`, etc.) or unguarded marketing/session beacons firing before any consent choice.
   - **Tier 2 (`tier2_denied_ping_only`):** Cookieless Consent Mode denied pings (`gcs=G100`, `gcd` default-denied, Microsoft UET `asc=D`) without Tier 1 hits.
   - **Tier 3 (`tier3_loader_only`):** Passive third-party `.js` tag loaders (including GTM/gtag, Meta, Clarity, UET, TikTok, LinkedIn, HubSpot, Klaviyo, Pinterest, Hotjar, and OpenAI Ads Pixel) without a beacon or cookie.
   - Detects both **Advanced Consent Mode v2** (`gcs` / `gcd` parameters on cold-load pings) and **Basic Consent Mode v2** (DOM `window.google_tag_data.ics.entries` and `dataLayer` consent calls without cold-load pings), plus `__tcfapi` and `__gpp` runtime APIs.
2. **CMP Detection & Layer-1 Reject Button:** Detects 19 CMPs across network requests, raw HTML, open Shadow DOM roots, and JS globals (including first-party CNAME setups such as `window.cmpmngr`, `UC_UI`, `OneTrust`, `Cookiebot`, `BorlabsCookie`, and `c15t`) and checks whether an explicit layer-1 reject/essential-only button is visible. Optional `--interactive` clicks the reject button or link and monitors for post-reject Tier 1 signals.
3. **Server-Side Tracking (sGTM) & WebKit IP-Prefix Proxy:** Detects first-party same-origin or subdomain tagging endpoints and compares DNS IPv4 `/16` and IPv6 `/64` prefixes between landing host and tracking subdomain.
4. **`?gclid=` Survival:** Walks HTTP redirects with a synthetic `?gclid=` probe and checks whether client-side JavaScript strips the parameter on load.
5. **Mobile Viewport Geometry (`390×844`):** Measures raw banner viewport coverage %, interaction-blocking fullscreen backdrops, and above-the-fold `<h1>` occlusion.
6. **AI Crawlers, `robots.txt`, `/llms.txt` & Raw-HTML Parity:**
   - RFC 9309 `robots.txt` check for 14 AI crawlers and agents (`GPTBot`, `ClaudeBot`, `OAI-SearchBot`, `PerplexityBot`, `Google-Extended`, `Applebot-Extended`, `CCBot`, `Bytespider`, `ChatGPT-User`, `Claude-SearchBot`, `Claude-User`, `Perplexity-User`, `Meta-ExternalAgent`, `Amazonbot`).
   - Detects **Cloudflare `Content-Signal`** and flags duplicate `User-agent: *` group splits (where prepending `Allow: /` overrides an origin-wide `Disallow: /` even in RFC 9309-compliant crawlers under Section 2.2.2, and exposes deeper origin paths in first-group-wins parsers such as CPython's `urllib.robotparser` prior to `gh-138907` / `3.13.14`, `3.14.5`, `3.15.0`).
   - Detects **IETF `aipref` `Content-Usage`** in `robots.txt` and HTTP headers, plus EU TDM signals (`TDM-Reservation`, `/.well-known/tdmrep.json`).
   - Checks `/llms.txt` `Content-Type` (`text/markdown` vs. `text/plain`), filters HTML soft-404s and non-text JSON/XML responses, validates minimal `llmstxt.org` structure (`# H1` + Markdown links), and identifies Shopify Agent Instructions / SEO plugin outputs.
   - Compares raw server HTML (`<h1>`, Schema.org JSON-LD, `noindex` / `canonical`, visible word count) against the rendered DOM.

---

## Installation

### Full browser audit (recommended, Python 3.10+)

```bash
pip install "consent-ai-audit[browser]"
playwright install chromium
```

### Zero-dependency HTTP/DNS/AI-only install

The `--no-browser` mode runs on the Python 3 standard library alone with zero third-party packages:

```bash
pip install consent-ai-audit

# Or run once without installing via uvx:
uvx consent-ai-audit https://example.com --no-browser
```

---

## Usage

```bash
# Full headless Chromium + HTTP/DNS/robots.txt audit
consent-ai-audit https://example.com

# Also click a detected layer-1 reject button and check post-reject signals
consent-ai-audit https://example.com --interactive

# Fail CI (exit 1 if triggered, exit 3 if inconclusive/skipped)
consent-ai-audit https://example.com --fail-on tier1,gclid-loss,sgtm-mismatch,dup-wildcard

# Route both Chromium and HTTP checks through an EU egress proxy
consent-ai-audit https://example.com --proxy http://user:pass@eu-proxy.example:8080 --fail-on core

# Fast zero-dependency HTTP/DNS/GCLID/robots.txt/llms.txt/raw-HTML audit
consent-ai-audit https://example.com --no-browser

# Machine-readable JSON, Markdown, or a portable single-file HTML report with embedded screenshots
consent-ai-audit https://example.com --json -o audit.json
consent-ai-audit https://example.com --markdown
consent-ai-audit https://example.com --screenshots ./shots --html-out audit.html --json-out audit.json --markdown-out audit.md

# Reuse an existing local Chrome or Edge installation instead of bundled Chromium
consent-ai-audit https://example.com --browser-channel chrome
```

---

## GitHub Action (`IVI-I/consent-ai-audit`)

Available on the [GitHub Marketplace (`Consent & AI Crawler Audit`)](https://github.com/marketplace/actions/consent-ai-crawler-audit). Drop the bundled composite GitHub Action directly into a post-deploy or scheduled workflow. Use `@v0` to track non-breaking `0.x` updates automatically (or pin `@v0.5.1` / a full commit SHA for strict immutability).

> **Report-only by default:** Without `fail-on`, the CLI and GitHub Action write the audit report and always exit `0`. Set `fail-on` to enable fail-closed CI gating.

```yaml
name: Post-Deploy Consent & Tracking Gate

on:
  workflow_dispatch:
  schedule:
    - cron: "0 7 * * 1" # Weekly Monday check

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - name: Run consent & AI crawler gate
        id: audit
        uses: IVI-I/consent-ai-audit@v0
        with:
          url: https://your-site.example
          mode: full # or 'http-only' for zero-dependency HTTP/DNS/robots/llms checks
          interactive: "false"
          fail-on: tier1,gclid-loss,sgtm-mismatch,dup-wildcard,noindex
          # Optional: route through an EU egress proxy if your CMP geo-targets by IP
          # proxy: ${{ secrets.EU_AUDIT_PROXY }}
          write-summary: "true"
```

### Action Inputs & Outputs

- **Inputs:** `url` (required), `mode` (`full` | `http-only`, default `full`), `interactive` (`true` | `false`), `fail-on` (report-only if omitted), `allow-skipped` (`true` | `false`, default `false`), `proxy` (optional HTTP/HTTPS proxy URL for Playwright and `urllib`), `install-deps` (`true` | `false`, default `false`: runs `playwright install --with-deps chromium` for bare self-hosted Linux runners), `timeout` (default `20`), `write-summary` (default `true`), `python-version` (default `3.12`), `json-path`, `markdown-path`, `html-path`.
- **Outputs:** `json-report`, `markdown-report`, `html-report`, `gate-passed` (`true` | `false`), `exit-code` (`0` | `1` | `2` | `3`).

### EU Geo-Targeting, Proxies & Bot Challenges in CI

- **Runner region & geo-targeted CMPs:** Standard GitHub-hosted runners typically egress from US data centers. Although `consent-ai-audit` sets `locale="de-DE"` and `Accept-Language`, IP-based CMP rules (Usercentrics, Cookiebot, OneTrust, consentmanager) may suppress banners or fire marketing tags immediately for non-EU IPs. To audit EU behavior accurately in CI, either pass an EU egress proxy via `proxy: ${{ secrets.EU_AUDIT_PROXY }}` (or `--proxy`; credentials are never printed to reports) or run the workflow on an EU self-hosted runner with `install-deps: "true"`.
- **WAF / bot-challenge interstitials:** Datacenter IPs can trigger Cloudflare (`cf-mitigated: challenge`, `Just a moment...`), Akamai (`Access Denied`), AWS WAF (`x-amzn-waf-action`), DataDome, PerimeterX/HUMAN, or Imperva challenge pages. `consent-ai-audit` detects these interstitials automatically across HTTP and Chromium, avoids false `no CMP` / `missing-h1` alerts, and marks the run `INCONCLUSIVE` (**exit code `3`** and `gate-passed=false` when `fail-on` is set).

---

## Agent Skill (`skills/consent-ai-audit/SKILL.md`)

This repository ships an open-standard Agent Skill at [`skills/consent-ai-audit/SKILL.md`](https://github.com/IVI-I/consent-ai-audit/blob/main/skills/consent-ai-audit/SKILL.md) compatible with Claude Code, OpenAI Codex, Antigravity, and other `SKILL.md`-aware coding agents. Copy or symlink `skills/consent-ai-audit/` into your agent's skills directory to let agents run structured single-URL tracking, Consent Mode v2, and AI-crawler audits on demand.

---

## CI/CD Regression Gate (`--fail-on`)

### Supported `--fail-on` Rules

| Rule | Fails When | Works with `--no-browser` |
|---|---|---|
| `tier1` | Pre-consent tracking cookies or unguarded beacons fire on cold load | No (Exit `2`) |
| `no-reject` | Detected CMP lacks an explicit layer-1 reject / essential-only button | No (Exit `2`) |
| `sgtm-mismatch` | Server-side GTM subdomain fails WebKit IPv4 `/16` & IPv6 `/64` prefix check | No (Exit `2`) |
| `gclid-loss` | Synthetic `?gclid=` parameter is stripped by HTTP redirect or client JS | Yes (HTTP hops) |
| `mobile-block` | `390×844` mobile banner triggers fullscreen backdrop or `<h1>` occlusion | No (Exit `2`) |
| `missing-h1` | Initial raw server HTML contains no `<h1>` element | Yes |
| `noindex` | Page sends a `noindex` directive via `<meta name="robots">` or `X-Robots-Tag` | Yes |
| `split-wildcard` | `robots.txt` has Cloudflare `Content-Signal` plus duplicate `User-agent: *` groups | Yes |
| `dup-wildcard` | `robots.txt` contains more than one `User-agent: *` group | Yes |
| `post-reject` | `--interactive` clicked reject and Tier 1 signals fired afterwards | No (requires `--interactive`, else Exit `2`) |
| `core` | Shorthand for the 5 core study flags (`tier1,no-reject,sgtm-mismatch,gclid-loss,mobile-block`) | No (Exit `2`) |
| `all` | All rules applicable to the active mode (all 9 full-browser rules + `post-reject` if `--interactive`; all 5 HTTP rules with `--no-browser`) | Yes (5 HTTP rules) |

### Exit Codes

- `0`: Audit completed and all requested `--fail-on` gates passed (or `--fail-on` was omitted in report-only mode).
- `1`: One or more `--fail-on` gates triggered (takes precedence over `3` if other rules were skipped).
- `2`: Invalid configuration (unknown rule, incompatible `--no-browser` + browser-only rule/`core`/`--interactive`, `post-reject` without `--interactive`, invalid URL, or invalid `--proxy`).
- `3`: **Inconclusive** (fail-closed): one or more requested `--fail-on` rules could not be evaluated due to a browser error/timeout, HTTP error, or WAF/bot-challenge interstitial. Pass `--allow-skipped` (`allow-skipped: "true"`) only if you explicitly want skipped rules to exit `0`.

---

## Running Tests

```bash
# Unit & local HTTP integration tests (zero external dependencies)
python -m unittest discover -s tests -p "test_audit.py" -v

# End-to-end Playwright Chromium test against a local fixture server
python -m unittest discover -s tests -p "test_browser_e2e.py" -v
```

---

## Scope & Disclaimer

- **Technical observations, not legal advice:** Pre-consent cookies/beacons and banner UI checks record observable network and DOM behavior. Legal evaluation under GDPR or national ePrivacy statutes depends on individual circumstances.
- **Measurement proxies:** sGTM IP-prefix mismatch is a DNS exposure indicator for WebKit's CNAME/IP-cloaking defense and does not measure multi-day Safari cookie persistence directly. `robots.txt` rules document declared crawler policies rather than edge WAF responses.
- **Single-URL CLI by design:** Built for inspecting individual URLs cleanly from your own environment rather than bulk scraping.

---

## License & Citation

Source code is licensed under the [MIT License](https://github.com/IVI-I/consent-ai-audit/blob/main/LICENSE). If referencing the underlying empirical benchmark or taxonomy, please cite:

> Huber, M. (2026). *Tracking, consent, mobile UX, and AI crawlers on 972 Google Ads advertiser websites in Germany* (Technical Report No. FW-TR-2026-01, Version 1.0). flipworks. https://doi.org/10.5281/zenodo.24899638
