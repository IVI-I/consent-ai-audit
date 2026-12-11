"""Detection signatures and protocol parsers aligned with FW-TR-2026-01 (v1.0)."""

from __future__ import annotations

import re
from urllib.parse import parse_qs, urlparse

# Known tracking cookies counted as Tier 1 if set before any user consent choice
TRACKING_COOKIE_PREFIXES: tuple[str, ...] = (
    "_ga",
    "_gid",
    "_gat",
    "_gcl_au",
    "_gcl_aw",
    "_gcl_dc",
    "_gcl_gb",
    "_fbp",
    "_fbc",
    "_clck",
    "_clsk",
    "_uetvid",
    "_uetsid",
    "_ttp",
    "_tt_enable_cookie",
    "hubspotutk",
    "li_fat_id",
    "_pin_unauth",
    "_scid",
    "_rdt_uuid",
    "_pk_id",
    "fpid",
    "fplc",
    "__oppref",
    "__obref",
)

# Third-party script loaders (Tier 3 when loaded without a beacon or tracking cookie)
TAG_LOADER_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Google Tag Manager / gtag", re.compile(r"googletagmanager\.com/(gtm|gtag)\.js", re.I)),
    ("Meta Pixel", re.compile(r"connect\.facebook\.net/.+/fbevents\.js", re.I)),
    ("Microsoft Clarity", re.compile(r"clarity\.ms/tag/", re.I)),
    ("Microsoft UET", re.compile(r"bat\.bing\.com/bat\.js", re.I)),
    ("TikTok Pixel", re.compile(r"analytics\.tiktok\.com/i18n/pixel/", re.I)),
    ("LinkedIn Insight", re.compile(r"snap\.licdn\.com/li\.lms-analytics/insight", re.I)),
    ("HubSpot", re.compile(r"js(-eu1)?\.hs-scripts\.com/|js(-eu1)?\.hs-analytics\.net/", re.I)),
    ("Klaviyo", re.compile(r"static\.klaviyo\.com/onsite/js/", re.I)),
    ("Pinterest Tag", re.compile(r"s\.pinimg\.com/ct/core\.js", re.I)),
    ("Hotjar", re.compile(r"static\.hotjar\.com/c/hotjar-", re.I)),
    ("OpenAI Ads Pixel", re.compile(r"bzrcdn\.openai\.com/static/oaiq/", re.I)),
]

# Direct non-Google tracking/session beacon endpoints (Tier 1 unless explicit denied flag)
DIRECT_BEACON_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Microsoft Clarity", re.compile(r"(^|\.)clarity\.ms/collect\b", re.I)),
    ("Meta Pixel", re.compile(r"facebook\.com/tr(\?|$|/)", re.I)),
    ("TikTok Pixel", re.compile(r"analytics\.tiktok\.com/api/v2/pixel", re.I)),
    ("LinkedIn Insight", re.compile(r"px\.ads\.linkedin\.com/collect", re.I)),
    ("HubSpot", re.compile(r"track(-eu1)?\.hubspot\.com/__ptq\.gif", re.I)),
    ("Klaviyo", re.compile(r"(a|fast\.a)\.klaviyo\.com/api/onsite", re.I)),
    ("Pinterest Tag", re.compile(r"ct\.pinterest\.com/v3/", re.I)),
    ("Hotjar", re.compile(r"(in|vc)\.hotjar\.(com|io)/", re.I)),
]

# Google collect / conversion endpoints (may be Tier 1 or Tier 2 depending on gcs/gcd)
GOOGLE_BEACON_PATTERN = re.compile(
    r"(google-analytics\.com/(g/|j/)?collect|analytics\.google\.com/g/collect|"
    r"googleadservices\.com/pagead/conversion|doubleclick\.net/pagead/(viewthrough)?conversion|"
    r"google\.[a-z.]+/pagead/(1p-)?conversion)",
    re.I,
)

# Microsoft UET beacon endpoint (supports asc=D denied flag)
UET_BEACON_PATTERN = re.compile(r"bat\.bing\.com/action/", re.I)

# CMP vendor signatures checked against script URLs, HTML, and DOM selectors
CMP_SIGNATURES: dict[str, list[str]] = {
    "usercentrics": ["app.usercentrics.eu", "web.cmp.usercentrics.eu", "usercentrics-root", "usercentrics-cmp-ui"],
    "cookiebot": ["consent.cookiebot.com", "consent.cookiebot.eu", "cybotcookiebotdialog"],
    "onetrust": ["cdn.cookielaw.org", "optanon.blob.core", "onetrust-banner-sdk", "ot-sdk-container"],
    "borlabs": ["borlabs-cookie", "borlabscookie"],
    "ccm19": ["ccm19", "cloud.ccm19.de"],
    "pandectes": ["pandectes", "cc-window"],
    "consentmanager": ["consentmanager.net", "delivery.consentmanager.net", "cmpbox", "cmpmngr"],
    "cookiefirst": ["consent.cookiefirst.com", "cookiefirst-root"],
    "shopware_cookie": ["cookie-permission-container", "js-cookie-configuration-button"],
    "shopify_privacy": ["shopify-pc__banner", "customer_privacy_api", "privacy-banner-wrapper"],
    "didomi": ["sdk.privacy-center.org", "didomi-popup", "didomi-notice"],
    "klaro": ["klaro.js", "klaro-cookie-notice", "class=\"klaro\""],
    "real_cookie_banner": ["real-cookie-banner", "rcb-banner"],
    "complianz": ["complianz-gdpr", "cmplz-cookiebanner"],
    "c15t": ["c15t-", "--c15t-", "/api/c15t"],
    "sourcepoint": ["cdn.privacy-mgmt.com", "sp_message_container"],
    "iubenda": ["cdn.iubenda.com/cs/", "iubenda-cs-banner"],
    "axeptio": ["static.axept.io", "axeptio_overlay"],
    "quantcast": ["quantcast.mgr.consensu.org", "cmp.inmobi.com", "qc-cmp2-container"],
}

# Explicit first-layer reject / essential-only labels (DE + EN; excludes vague "Save")
LAYER1_REJECT_PATTERN = re.compile(
    r"\b("
    r"alle\s+ablehnen|alles\s+ablehnen|ablehnen|"
    r"nur\s+(technisch\s+)?(notwendige|essenzielle|erforderliche)(\s+cookies)?|"
    r"ohne\s+(einwilligung|zustimmung)\s+fortfahren|"
    r"weiter\s+ohne\s+(einwilligung|zustimmung|akzeptieren)|"
    r"reject\s+all|decline\s+all|deny\s+all|refuse\s+all|"
    r"reject|decline|deny|"
    r"essential\s+only|only\s+essential|necessary\s+only|only\s+necessary|"
    r"strictly\s+necessary\s+only|continue\s+without\s+accepting"
    r")\b",
    re.I,
)

# AI crawler tokens tracked in robots.txt
AI_CRAWLER_TOKENS: tuple[str, ...] = (
    "GPTBot",
    "ClaudeBot",
    "OAI-SearchBot",
    "PerplexityBot",
    "Google-Extended",
    "Applebot-Extended",
    "CCBot",
    "Bytespider",
    "ChatGPT-User",
    "Claude-SearchBot",
    "Claude-User",
    "Perplexity-User",
    "Meta-ExternalAgent",
    "Amazonbot",
)

# Google Consent Mode v2 gcd letter map (Markus Baersch 2024 specification)
# Maps single-character state code -> (default_state, update_state)
GCD_LETTER_MAP: dict[str, tuple[str, str]] = {
    "l": ("not_set", "not_set"),
    "m": ("not_set", "denied"),
    "n": ("not_set", "granted"),
    "p": ("denied", "not_set"),
    "q": ("denied", "denied"),
    "r": ("denied", "granted"),
    "t": ("granted", "not_set"),
    "u": ("granted", "denied"),
    "v": ("granted", "granted"),
    "e": ("granted", "granted"),
    "g": ("not_set", "granted"),
    "f": ("not_set", "not_set"),
}


def is_tracking_cookie(name: str) -> bool:
    """Return True if cookie name matches a known marketing/analytics tracking cookie."""
    lower = name.strip().lower()
    for prefix in TRACKING_COOKIE_PREFIXES:
        if lower == prefix or lower.startswith(prefix + "_") or lower.startswith(prefix + "."):
            return True
    return False


def decode_gcs(gcs: str | None) -> dict[str, str] | None:
    """Decode Google Consent Mode gcs string (e.g. 'G100', 'G111')."""
    if not gcs:
        return None
    m = re.fullmatch(r"G1([01-])([01-])", gcs.strip())
    if not m:
        return None
    code_map = {"0": "denied", "1": "granted", "-": "unset"}
    return {
        "raw": gcs.strip(),
        "ad_storage": code_map[m.group(1)],
        "analytics_storage": code_map[m.group(2)],
    }


def decode_gcd(gcd: str | None) -> dict[str, object] | None:
    """Decode Google Consent Mode v2 gcd string (e.g. '13p3p3p2p5')."""
    if not gcd:
        return None
    raw = gcd.strip()
    m = re.fullmatch(r"(\d{2})([a-zA-Z])\d([a-zA-Z])\d([a-zA-Z])\d([a-zA-Z])\d.*", raw)
    if not m:
        return None

    keys = ("ad_storage", "analytics_storage", "ad_user_data", "ad_personalization")
    letters = [m.group(i).lower() for i in range(2, 6)]
    signals: dict[str, dict[str, str]] = {}
    defaults: list[str] = []
    for k, letter in zip(keys, letters):
        default_st, update_st = GCD_LETTER_MAP.get(letter, ("unknown", "unknown"))
        signals[k] = {"code": letter, "default": default_st, "update": update_st}
        defaults.append(default_st)

    if any(d == "granted" for d in defaults):
        summary = "default_granted"
    elif all(d == "denied" for d in defaults):
        summary = "default_denied"
    elif all(d == "not_set" for d in defaults):
        summary = "no_default_set"
    elif any(d == "denied" for d in defaults):
        summary = "partial_denied"
    else:
        summary = "unknown"

    return {
        "raw": raw,
        "summary": summary,
        "signals": signals,
    }


def is_google_hit_denied(url: str) -> tuple[bool, dict[str, object]]:
    """Inspect a Google collect/conversion URL for Consent Mode denied flags."""
    qs = parse_qs(urlparse(url).query)
    gcs_raw = qs.get("gcs", [None])[0]
    gcd_raw = qs.get("gcd", [None])[0]
    npa_raw = qs.get("npa", [None])[0]

    gcs = decode_gcs(gcs_raw)
    gcd = decode_gcd(gcd_raw)

    denied = False
    if gcs and gcs["ad_storage"] == "denied" and gcs["analytics_storage"] == "denied":
        denied = True
    elif gcd and gcd["summary"] == "default_denied":
        # Ensure no signal was already upgraded to granted
        sigs = gcd["signals"]
        if isinstance(sigs, dict) and not any(v.get("update") == "granted" for v in sigs.values()):
            denied = True
    elif gcs is None and gcd is None and npa_raw == "1":
        denied = False  # npa=1 alone without gcs/gcd denied is not a Consent Mode denied ping

    return denied, {"gcs": gcs, "gcd": gcd}


def is_uet_hit_denied(url: str) -> bool:
    """Return True if Microsoft UET beacon carries asc=D (Consent Mode denied)."""
    qs = parse_qs(urlparse(url).query)
    asc = qs.get("asc", [None])[0]
    return asc is not None and asc.upper() == "D"


def registrable_domain(host: str) -> str:
    """Lightweight eTLD+1 extractor handling common multi-part TLDs."""
    h = host.lower().strip().rstrip(".")
    parts = [p for p in h.split(".") if p]
    if len(parts) <= 2:
        return h
    two_part_tlds = {"co.uk", "org.uk", "ac.uk", "com.au", "com.br", "co.jp", "co.at", "or.at", "co.nz"}
    if ".".join(parts[-2:]) in two_part_tlds and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def classify_cold_load_tier(
    has_tracking_cookies: bool,
    has_tier1_beacons: bool,
    has_denied_pings: bool,
    has_tag_loaders: bool,
) -> str:
    """Assign mutually exclusive highest cold-load tier (FW-TR-2026-01)."""
    if has_tracking_cookies or has_tier1_beacons:
        return "tier1_tracking"
    if has_denied_pings:
        return "tier2_denied_ping_only"
    if has_tag_loaders:
        return "tier3_loader_only"
    return "none"
