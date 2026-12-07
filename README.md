# consent-ai-audit

[![CI](https://github.com/IVI-I/consent-ai-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/IVI-I/consent-ai-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Methodology DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24899638.svg)](https://doi.org/10.5281/zenodo.24899638)

Single-URL CLI auditor for **pre-consent tracking**, **Google Consent Mode v2 (`gcs`/`gcd`)**, **server-side GTM WebKit IP-prefix exposure**, **`?gclid=` redirect survival**, **mobile banner UX (`390×844`)**, and **AI crawler directives (`robots.txt`, Cloudflare `Content-Signal`, IETF `Content-Usage`, `/llms.txt`)**.

Built as the open-source single-URL companion to Technical Report **FW-TR-2026-01** (*Tracking, Consent, Mobile UX, and AI Crawlers on 972 Google Ads Advertiser Websites in Germany*, [doi:10.5281/zenodo.24899638](https://doi.org/10.5281/zenodo.24899638), replication repo [`IVI-I/de-tracking-ai-2026`](https://github.com/IVI-I/de-tracking-ai-2026)).

---

## What It Checks

1. **Cold-Load Consent (3-Tier Mutually Exclusive Taxonomy):**
   - **Tier 1 (`tier1_tracking`):** Tracking cookies (`_ga`, `_gcl_au`, `_fbp`, `_clck`, `_uetvid`, `_ttp`, etc.) or unguarded marketing/session beacons firing before any consent choice.
   - **Tier 2 (`tier2_denied_ping_only`):** Cookieless Consent Mode denied pings (`gcs=G100`, `gcd` default-denied, Microsoft UET `asc=D`) without Tier 1 hits.
   - **Tier 3 (`tier3_loader_only`):** Passive third-party `.js` tag loaders without a beacon or cookie.
   - Decodes **Google Consent Mode v2 (`gcs` & `gcd`)** parameters observed during Cold Load.
2. **CMP Detection & Layer-1 Reject Button:** Detects major CMPs (including Shadow DOM roots such as Usercentrics) and checks whether an explicit layer-1 reject/essential-only button is visible. Optional `--interactive` flag clicks the reject button and monitors for post-reject Tier 1 signals.
3. **Server-Side Tracking (sGTM) & WebKit IP-Prefix Proxy:** Detects first-party same-origin or subdomain tagging endpoints and compares DNS IPv4 `/16` and IPv6 `/64` prefixes between landing host and tracking subdomain.
4. **`?gclid=` Survival:** Walks HTTP redirects with a synthetic `?gclid=` probe and checks whether client-side JavaScript strips the parameter on load.
5. **Mobile Viewport Geometry (`390×844`):** Measures raw banner viewport coverage %, interaction-blocking fullscreen backdrops, and above-the-fold `<h1>` occlusion.
6. **AI Crawlers, `robots.txt`, `/llms.txt` & Raw-HTML Parity:**
   - RFC 9309 `robots.txt` check for `GPTBot`, `ClaudeBot`, `OAI-SearchBot`, `PerplexityBot`, `Google-Extended`, `Applebot-Extended`, `CCBot`, and `Bytespider`.
   - Detects **Cloudflare `Content-Signal`** and flags duplicate `User-Agent: *` group splits under RFC 9309.
   - Detects **IETF `aipref` `Content-Usage`** in `robots.txt` and HTTP headers, plus EU TDM signals (`TDM-Reservation`, `/.well-known/tdmrep.json`).
   - Checks `/llms.txt` (filtering out HTML soft-404s and identifying Shopify Agent Instructions default templates).
   - Compares raw server HTML (`<h1>`, Schema.org JSON-LD, visible word count) against the rendered DOM.

---

## Installation

### Full browser audit (recommended, Python 3.10+)

```bash
pip install "git+https://github.com/IVI-I/consent-ai-audit.git#egg=consent-ai-audit[browser]"
playwright install chromium
```

### Zero-dependency HTTP/DNS/AI-only install

The `--no-browser` mode runs on the Python 3 standard library alone with zero third-party packages:

```bash
pip install "git+https://github.com/IVI-I/consent-ai-audit.git"
```

---

## Usage

```bash
# Full headless Chromium + HTTP/DNS/robots.txt audit
consent-ai-audit https://example.com

# Also click a detected layer-1 reject button and check post-reject signals
consent-ai-audit https://example.com --interactive

# Fast zero-dependency HTTP/DNS/GCLID/robots.txt/llms.txt/raw-HTML audit
consent-ai-audit https://example.com --no-browser

# Machine-readable JSON output (e.g. for CI pipelines)
consent-ai-audit https://example.com --json -o audit.json

# Markdown summary table (ready for GitHub issues or audit tickets)
consent-ai-audit https://example.com --markdown

# Reuse an existing local Chrome or Edge installation instead of bundled Chromium
consent-ai-audit https://example.com --browser-channel chrome
```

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

Source code is licensed under the [MIT License](./LICENSE). If referencing the underlying empirical benchmark or taxonomy, please cite:

> Huber, M. (2026). *Tracking, consent, mobile UX, and AI crawlers on 972 Google Ads advertiser websites in Germany* (Technical Report No. FW-TR-2026-01, Version 1.0). flipworks. https://doi.org/10.5281/zenodo.24899638
