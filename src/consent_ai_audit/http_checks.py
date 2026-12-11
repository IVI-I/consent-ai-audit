"""Pure-HTTP, DNS, robots.txt, /llms.txt, GCLID redirect, and raw-HTML checks."""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urljoin, urlparse, urlunparse

from .signatures import AI_CRAWLER_TOKENS, CMP_SIGNATURES, registrable_domain

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


def parse_proxy_for_playwright(proxy_url: str) -> dict[str, str]:
    """Validate an HTTP/HTTPS proxy URL and convert it to a Playwright proxy config dict."""
    raw = proxy_url.strip()
    parsed = urlparse(raw)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(
            "Invalid --proxy URL: expected http:// or https:// with hostname (e.g. http://proxy.example:8080)"
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid --proxy URL: invalid port number") from exc

    host = parsed.hostname
    host_fmt = f"[{host}]" if ":" in host else host
    server = f"{scheme}://{host_fmt}:{port}" if port is not None else f"{scheme}://{host_fmt}"
    cfg: dict[str, str] = {"server": server}
    if parsed.username is not None:
        cfg["username"] = unquote(parsed.username)
    if parsed.password is not None:
        cfg["password"] = unquote(parsed.password)
    return cfg


def sanitize_proxy_url(proxy_url: str | None) -> str | None:
    """Strip credentials from a proxy URL for safe logging/metadata."""
    if not proxy_url or not proxy_url.strip():
        return None
    return parse_proxy_for_playwright(proxy_url)["server"]


_TITLE_TAG_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def detect_bot_challenge(
    status: int | None,
    headers: dict[str, str] | None = None,
    title: str | None = None,
    body: str | None = None,
) -> dict[str, Any]:
    """Detect Cloudflare, Akamai, AWS WAF, DataDome, PerimeterX, or Imperva challenge pages."""
    hdrs = {k.lower(): str(v) for k, v in (headers or {}).items()}
    body_raw = body or ""
    body_sample = body_raw[:20000].lower()

    title_str = (title or "").strip()
    if not title_str and body_sample:
        m = _TITLE_TAG_RE.search(body_raw[:20000])
        if m:
            title_str = re.sub(r"\s+", " ", m.group(1)).strip()
    title_l = title_str.lower()

    cf_mitigated = hdrs.get("cf-mitigated", "").strip()
    if "challenge" in cf_mitigated.lower():
        return {
            "detected": True,
            "vendor": "Cloudflare",
            "reason": f"cf-mitigated: {cf_mitigated}",
            "status": status,
        }

    aws_waf = hdrs.get("x-amzn-waf-action", "").strip()
    if aws_waf.lower() in ("challenge", "captcha"):
        return {
            "detected": True,
            "vendor": "AWS WAF",
            "reason": f"x-amzn-waf-action: {aws_waf}",
            "status": status,
        }

    if "x-datadome" in hdrs and status in (403, 429):
        return {
            "detected": True,
            "vendor": "DataDome",
            "reason": f"x-datadome challenge header (HTTP {status})",
            "status": status,
        }

    cf_body_markers = (
        "_cf_chl_opt",
        "/cdn-cgi/challenge-platform/",
        "challenges.cloudflare.com",
        "cf-browser-verification",
        "cf_chl_prog",
    )
    cf_title_markers = (
        "just a moment",
        "attention required! | cloudflare",
        "nur einen moment",
        "un instant",
    )
    if any(t in title_l for t in cf_title_markers) and any(m in body_sample for m in cf_body_markers):
        return {
            "detected": True,
            "vendor": "Cloudflare",
            "reason": f"Cloudflare challenge interstitial (HTTP {status})",
            "status": status,
        }

    if status in (403, 429, 503):
        if any(m in body_sample for m in (*cf_body_markers, "cf-error-details", "attention required! | cloudflare")):
            return {
                "detected": True,
                "vendor": "Cloudflare",
                "reason": f"Cloudflare WAF/challenge page (HTTP {status})",
                "status": status,
            }

        server_l = hdrs.get("server", "").lower()
        if ("access denied" in title_l or "access denied" in body_sample[:1200]) and (
            "reference #" in body_sample
            or "errors.edgesuite.net" in body_sample
            or "akamaiedge" in body_sample
            or "akamai" in server_l
        ):
            return {
                "detected": True,
                "vendor": "Akamai",
                "reason": f"Akamai Access Denied / WAF block (HTTP {status})",
                "status": status,
            }

        if any(m in body_sample for m in ("captcha-delivery.com", "datadome.co/captcha")):
            return {
                "detected": True,
                "vendor": "DataDome",
                "reason": f"DataDome challenge page (HTTP {status})",
                "status": status,
            }

        if ("px-captcha" in body_sample) or (
            any(m in body_sample for m in ("perimeterx", "_pxappid"))
            and "access to this page has been denied" in body_sample
        ):
            return {
                "detected": True,
                "vendor": "PerimeterX/HUMAN",
                "reason": f"PerimeterX/HUMAN challenge page (HTTP {status})",
                "status": status,
            }

    if "_incapsula_resource" in body_sample and len(body_raw) < 12000:
        return {
            "detected": True,
            "vendor": "Imperva/Incapsula",
            "reason": f"Imperva challenge interstitial (HTTP {status})",
            "status": status,
        }

    return {
        "detected": False,
        "vendor": None,
        "reason": None,
        "status": status,
    }


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _build_opener(
    follow_redirects: bool = True,
    proxy: str | None = None,
) -> urllib.request.OpenerDirector:
    ctx = ssl.create_default_context()
    handlers: list[urllib.request.BaseHandler] = [urllib.request.HTTPSHandler(context=ctx)]
    if proxy:
        parse_proxy_for_playwright(proxy)
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    if not follow_redirects:
        handlers.append(_NoRedirectHandler())
    return urllib.request.build_opener(*handlers)


def fetch_url(
    url: str,
    timeout: float = 15.0,
    follow_redirects: bool = True,
    user_agent: str = DEFAULT_UA,
    proxy: str | None = None,
) -> dict[str, Any]:
    """Fetch a URL and return status, final_url, headers, body, and error."""
    opener = _build_opener(follow_redirects=follow_redirects, proxy=proxy)
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": user_agent,
            "Accept": "text/html,application/xhtml+xml,text/plain,application/json;q=0.9,*/*;q=0.8",
            "Accept-Language": "de-DE,de;q=0.9,en;q=0.8",
        },
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(2_500_000)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return {
                "ok": True,
                "status": getattr(resp, "status", 200),
                "final_url": resp.geturl(),
                "headers": headers,
                "body": raw.decode("utf-8", errors="replace"),
                "error": None,
            }
    except urllib.error.HTTPError as exc:
        headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        body = ""
        try:
            body = exc.read(500_000).decode("utf-8", errors="replace")
        except Exception:
            pass
        return {
            "ok": False,
            "status": exc.code,
            "final_url": exc.geturl() or url,
            "headers": headers,
            "body": body,
            "error": f"HTTP {exc.code}",
        }
    except Exception as exc:
        return {
            "ok": False,
            "status": None,
            "final_url": url,
            "headers": {},
            "body": "",
            "error": str(exc),
        }


def resolve_ip_prefixes(hostname: str) -> dict[str, list[str]]:
    """Resolve A/AAAA records and compute WebKit IPv4 /16 and IPv6 /64 prefixes."""
    ipv4: set[str] = set()
    ipv6: set[str] = set()
    v4_p16: set[str] = set()
    v6_p64: set[str] = set()

    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except OSError:
        return {"ipv4": [], "ipv6": [], "ipv4_slash16": [], "ipv6_slash64": []}

    for family, _, _, _, sockaddr in infos:
        ip_str = sockaddr[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if isinstance(ip_obj, ipaddress.IPv4Address):
            ipv4.add(str(ip_obj))
            v4_p16.add(str(ipaddress.IPv4Network(f"{ip_obj}/16", strict=False)))
        elif isinstance(ip_obj, ipaddress.IPv6Address):
            ipv6.add(str(ip_obj))
            v6_p64.add(str(ipaddress.IPv6Network(f"{ip_obj}/64", strict=False)))

    return {
        "ipv4": sorted(ipv4),
        "ipv6": sorted(ipv6),
        "ipv4_slash16": sorted(v4_p16),
        "ipv6_slash64": sorted(v6_p64),
    }


def compare_webkit_ip_prefixes(main_host: str, tracking_host: str) -> dict[str, Any]:
    """Compare IPv4 /16 and IPv6 /64 prefixes (WebKit CNAME/IP cloaking proxy)."""
    if main_host.lower() == tracking_host.lower():
        return {
            "main_host": main_host,
            "tracking_host": tracking_host,
            "classification": "same_origin_proxy_or_gtg",
            "ip_prefix_match": True,
        }

    main_dns = resolve_ip_prefixes(main_host)
    sub_dns = resolve_ip_prefixes(tracking_host)

    v4_overlap = sorted(set(main_dns["ipv4_slash16"]) & set(sub_dns["ipv4_slash16"]))
    v6_overlap = sorted(set(main_dns["ipv6_slash64"]) & set(sub_dns["ipv6_slash64"]))
    matched = bool(v4_overlap or v6_overlap)

    if not sub_dns["ipv4"] and not sub_dns["ipv6"]:
        classification = "dns_unresolved"
    elif matched:
        classification = "subdomain_ip_match"
    else:
        classification = "subdomain_ip_mismatch_7d_cap"

    return {
        "main_host": main_host,
        "tracking_host": tracking_host,
        "main_ipv4_slash16": main_dns["ipv4_slash16"],
        "tracking_ipv4_slash16": sub_dns["ipv4_slash16"],
        "main_ipv6_slash64": main_dns["ipv6_slash64"],
        "tracking_ipv6_slash64": sub_dns["ipv6_slash64"],
        "overlap_v4": v4_overlap,
        "overlap_v6": v6_overlap,
        "ip_prefix_match": matched,
        "classification": classification,
    }


def check_gclid_redirect_chain(
    url: str,
    timeout: float = 15.0,
    max_hops: int = 10,
    proxy: str | None = None,
) -> dict[str, Any]:
    """Walk HTTP redirects with a synthetic ?gclid= parameter to detect stripping."""
    probe_val = "consent_ai_audit_probe_2026"
    parsed = urlparse(url)
    q = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k.lower() != "gclid"]
    q.append(("gclid", probe_val))
    current = urlunparse(parsed._replace(query=urlencode(q)))

    hops: list[dict[str, Any]] = []
    stripped_hop: dict[str, Any] | None = None
    cross_domain_strip = False

    for _ in range(max_hops):
        res = fetch_url(current, timeout=timeout, follow_redirects=False, proxy=proxy)
        status = res["status"]
        has_gclid = any(k.lower() == "gclid" for k, _ in parse_qsl(urlparse(current).query))
        hops.append({"url": current, "status": status, "has_gclid": has_gclid})

        if status is None:
            return {
                "status": "error",
                "survived_http": None,
                "stripped_by": None,
                "hops": hops,
                "final_url": current,
                "error": res["error"],
            }

        if status in (301, 302, 303, 307, 308) and "location" in res["headers"]:
            next_url = urljoin(current, res["headers"]["location"].strip())
            next_has = any(k.lower() == "gclid" for k, _ in parse_qsl(urlparse(next_url).query))
            if has_gclid and not next_has and stripped_hop is None:
                same_reg = registrable_domain(urlparse(current).hostname or "") == registrable_domain(
                    urlparse(next_url).hostname or ""
                )
                cross_domain_strip = not same_reg
                stripped_hop = {"from": current, "to": next_url, "status": status}
            current = next_url
            continue

        challenge = detect_bot_challenge(status, res["headers"], body=res["body"])
        if challenge["detected"]:
            return {
                "status": "bot_challenge",
                "survived_http": None,
                "stripped_by": None,
                "hops": hops,
                "final_url": current,
                "bot_challenge": challenge,
                "error": f"Bot challenge / WAF interstitial detected ({challenge['vendor']}: {challenge['reason']})",
            }

        if status >= 400:
            return {
                "status": "http_error",
                "survived_http": None,
                "stripped_by": None,
                "hops": hops,
                "final_url": current,
                "error": f"HTTP {status}",
            }

        final_has = any(k.lower() == "gclid" for k, _ in parse_qsl(urlparse(current).query))
        return {
            "status": "ok",
            "survived_http": final_has,
            "stripped_by": (
                None
                if final_has
                else ("cross_domain_http_redirect" if cross_domain_strip else "same_domain_http_redirect")
            ),
            "stripped_hop": stripped_hop,
            "hops": hops,
            "final_url": current,
            "error": None,
        }

    return {
        "status": "too_many_redirects",
        "survived_http": None,
        "stripped_by": None,
        "hops": hops,
        "final_url": current,
        "error": f"Exceeded {max_hops} redirects",
    }


def parse_robots_txt(raw_text: str) -> dict[str, Any]:
    """Parse robots.txt per RFC 9309, detecting AI bot policies, Content-Signal splits, and Content-Usage."""
    groups: list[dict[str, Any]] = []
    current_agents: list[str] = []
    current_rules: list[tuple[str, str]] = []
    in_rules = False

    content_signal_lines: list[str] = []
    content_usage_lines: list[str] = []
    sitemaps: list[str] = []

    for raw_line in raw_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, val = line.split(":", 1)
        key_l = key.strip().lower()
        val_s = val.strip()

        if key_l == "sitemap":
            if val_s and val_s not in sitemaps:
                sitemaps.append(val_s)
            continue

        if key_l == "user-agent":
            if in_rules and current_agents:
                groups.append({"agents": current_agents, "rules": current_rules})
                current_agents = []
                current_rules = []
                in_rules = False
            current_agents.append(val_s.lower())
        else:
            in_rules = True
            current_rules.append((key_l, val_s))
            if key_l == "content-signal":
                content_signal_lines.append(val_s)
            elif key_l == "content-usage":
                content_usage_lines.append(val_s)

    if current_agents:
        groups.append({"agents": current_agents, "rules": current_rules})

    wildcard_group_count = sum(1 for g in groups if "*" in g["agents"])

    def _is_root_disallowed(bot_name: str) -> bool:
        bot_l = bot_name.lower()
        specific_rules: list[tuple[str, str]] = []
        wildcard_rules: list[tuple[str, str]] = []
        for g in groups:
            if bot_l in g["agents"]:
                specific_rules.extend(g["rules"])
            if "*" in g["agents"]:
                wildcard_rules.extend(g["rules"])
        active = specific_rules if specific_rules else wildcard_rules
        allow_root = False
        disallow_root = False
        for directive, path in active:
            if directive == "allow" and path in ("/", "/*"):
                allow_root = True
            elif directive == "disallow" and path in ("/", "/*"):
                disallow_root = True
        return disallow_root and not allow_root

    bot_policies = {bot: ("disallowed" if _is_root_disallowed(bot) else "allowed") for bot in AI_CRAWLER_TOKENS}

    return {
        "group_count": len(groups),
        "wildcard_group_count": wildcard_group_count,
        "rfc9309_duplicate_wildcard_groups": wildcard_group_count > 1,
        "content_signal_present": bool(content_signal_lines),
        "content_signal_values": content_signal_lines,
        "content_signal_multi_group_split": bool(content_signal_lines) and wildcard_group_count > 1,
        "content_usage_present": bool(content_usage_lines),
        "content_usage_values": content_usage_lines,
        "sitemap_present": bool(sitemaps),
        "sitemaps": sitemaps,
        "bots": bot_policies,
    }


def inspect_llms_txt(
    body: str,
    content_type: str | None = None,
    status: int | None = 200,
    ok: bool = True,
) -> dict[str, Any]:
    """Classify a /llms.txt response, filtering HTML soft-404s and non-text payloads."""
    ct_base = (content_type or "").split(";", 1)[0].strip().lower() or None
    stripped = body.lstrip()
    head = stripped[:200].lower()

    is_html = (
        ct_base in ("text/html", "application/xhtml+xml")
        or head.startswith(("<!doctype html", "<html", "<head", "<body"))
    )

    is_non_text = False
    if not is_html:
        if ct_base in (
            "application/json",
            "application/xml",
            "text/xml",
            "application/octet-stream",
            "image/svg+xml",
        ) or (ct_base is not None and ct_base.startswith(("image/", "audio/", "video/", "font/"))):
            is_non_text = True
        elif head.startswith("<?xml"):
            is_non_text = True
        elif stripped.startswith(("{", "[")):
            try:
                json.loads(stripped)
                is_non_text = True
            except Exception:
                is_non_text = False

    if ok and status == 200 and not is_html and not is_non_text and len(body.strip()) >= 20:
        llms_lower = body.lower()
        if "shopify" in llms_lower and ("agent" in llms_lower or "storefront" in llms_lower or "checkout" in llms_lower):
            llms_origin = "shopify_agent_instructions"
        elif any(m in llms_lower for m in ("generated by yoast", "rank math", "all in one seo", "seopress")):
            llms_origin = "seo_plugin_generated"
        else:
            llms_origin = "custom_or_other"

        lines = body.splitlines()
        has_h1 = any(re.match(r"^\s*#\s+\S", line) for line in lines)
        has_blockquote = any(re.match(r"^\s*>\s+\S", line) for line in lines)
        link_count = len(re.findall(r"\[[^\]]+\]\((?:https?://|/)[^)\s]+\)", body))

        return {
            "present": True,
            "status": 200,
            "content_type": ct_base,
            "is_markdown_content_type": ct_base in ("text/markdown", "text/x-markdown"),
            "bytes": len(body.encode("utf-8")),
            "origin": llms_origin,
            "html_soft_404": False,
            "non_text_response": False,
            "has_h1": has_h1,
            "has_blockquote": has_blockquote,
            "markdown_link_count": link_count,
            "spec_valid": bool(has_h1 and link_count > 0),
        }

    return {
        "present": False,
        "status": status,
        "content_type": ct_base,
        "is_markdown_content_type": False,
        "bytes": 0,
        "origin": "none",
        "html_soft_404": bool(status == 200 and is_html),
        "non_text_response": bool(status == 200 and not is_html and is_non_text),
        "has_h1": False,
        "has_blockquote": False,
        "markdown_link_count": 0,
        "spec_valid": False,
    }


def check_robots_and_ai_files(
    base_url: str,
    homepage_headers: dict[str, str],
    timeout: float = 15.0,
    proxy: str | None = None,
) -> dict[str, Any]:
    """Fetch and analyze /robots.txt, /llms.txt, and /.well-known/tdmrep.json."""
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    rob_res = fetch_url(f"{origin}/robots.txt", timeout=timeout, proxy=proxy)
    rob_ct = rob_res["headers"].get("content-type", "").lower()
    rob_is_html = "text/html" in rob_ct or rob_res["body"].lstrip()[:64].lower().startswith(("<!doctype html", "<html"))
    rob_challenge = detect_bot_challenge(rob_res["status"], rob_res["headers"], body=rob_res["body"])
    if rob_res["ok"] and rob_res["status"] == 200 and not rob_is_html and not rob_challenge["detected"]:
        robots_data = {"status": 200, "readable": True, **parse_robots_txt(rob_res["body"])}
    else:
        robots_data = {
            "status": rob_res["status"],
            "readable": False,
            "error": (
                f"Bot challenge ({rob_challenge['vendor']})"
                if rob_challenge["detected"]
                else ("HTML soft-404" if rob_is_html else rob_res["error"])
            ),
            "wildcard_group_count": 0,
            "rfc9309_duplicate_wildcard_groups": False,
            "content_signal_present": False,
            "content_signal_multi_group_split": False,
            "content_usage_present": False,
            "sitemap_present": False,
            "sitemaps": [],
            "bots": {bot: "unknown" for bot in AI_CRAWLER_TOKENS},
        }

    llms_res = fetch_url(f"{origin}/llms.txt", timeout=timeout, proxy=proxy)
    llms_data = inspect_llms_txt(
        body=llms_res["body"],
        content_type=llms_res["headers"].get("content-type"),
        status=llms_res["status"],
        ok=llms_res["ok"],
    )

    tdm_res = fetch_url(f"{origin}/.well-known/tdmrep.json", timeout=timeout, proxy=proxy)
    tdm_json_ok = False
    if tdm_res["ok"] and tdm_res["status"] == 200:
        try:
            json.loads(tdm_res["body"])
            tdm_json_ok = True
        except Exception:
            tdm_json_ok = False

    http_content_usage = homepage_headers.get("content-usage")
    http_tdm_reservation = homepage_headers.get("tdm-reservation")

    return {
        "robots_txt": robots_data,
        "llms_txt": llms_data,
        "http_content_usage_header": http_content_usage,
        "eu_tdm": {
            "http_tdm_reservation_header": http_tdm_reservation,
            "well_known_tdmrep_json": tdm_json_ok,
        },
    }


@dataclass
class _RawHTMLSummary:
    h1_texts: list[str] = field(default_factory=list)
    jsonld_types: list[str] = field(default_factory=list)
    tdm_meta: str | None = None
    word_count: int = 0
    detected_cmp_hints: list[str] = field(default_factory=list)


class _SimpleHTMLInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._in_h1 = False
        self._h1_buf: list[str] = []
        self._in_title = False
        self._title_buf: list[str] = []
        self._in_jsonld = False
        self._jsonld_buf: list[str] = []
        self._skip_depth = 0
        self._text_chunks: list[str] = []
        self.h1_texts: list[str] = []
        self.title: str | None = None
        self.meta_description: str | None = None
        self.meta_robots: str | None = None
        self.canonical: str | None = None
        self.html_lang: str | None = None
        self.jsonld_blocks: list[str] = []
        self.tdm_meta: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t == "html" and attr_map.get("lang") and self.html_lang is None:
            self.html_lang = attr_map["lang"].strip()
        elif t in ("script", "style", "noscript", "svg", "template"):
            self._skip_depth += 1
            if t == "script" and "application/ld+json" in attr_map.get("type", "").lower():
                self._in_jsonld = True
                self._jsonld_buf = []
        elif t == "title" and self.title is None:
            self._in_title = True
            self._title_buf = []
        elif t == "h1":
            self._in_h1 = True
            self._h1_buf = []
        elif t == "meta":
            name = attr_map.get("name", "").strip().lower()
            content = attr_map.get("content", "").strip()
            if name == "tdm-reservation":
                self.tdm_meta = content
            elif name == "description" and content and self.meta_description is None:
                self.meta_description = content[:220]
            elif name == "robots" and content and self.meta_robots is None:
                self.meta_robots = content.lower()
        elif t == "link":
            rel_tokens = attr_map.get("rel", "").lower().split()
            href = attr_map.get("href", "").strip()
            if "canonical" in rel_tokens and href and self.canonical is None:
                self.canonical = href

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in ("script", "style", "noscript", "svg", "template"):
            if t == "script" and self._in_jsonld:
                self.jsonld_blocks.append("".join(self._jsonld_buf).strip())
                self._in_jsonld = False
            self._skip_depth = max(0, self._skip_depth - 1)
        elif t == "title" and self._in_title:
            txt = re.sub(r"\s+", " ", "".join(self._title_buf)).strip()
            if txt:
                self.title = txt[:160]
            self._in_title = False
        elif t == "h1" and self._in_h1:
            txt = re.sub(r"\s+", " ", "".join(self._h1_buf)).strip()
            if txt:
                self.h1_texts.append(txt)
            self._in_h1 = False

    def handle_data(self, data: str) -> None:
        if self._in_jsonld:
            self._jsonld_buf.append(data)
        if self._in_title:
            self._title_buf.append(data)
        if self._in_h1:
            self._h1_buf.append(data)
        if self._skip_depth == 0:
            self._text_chunks.append(data)

    def visible_word_count(self) -> int:
        text = re.sub(r"\s+", " ", " ".join(self._text_chunks)).strip()
        return len(re.findall(r"\b\w{2,}\b", text))


def _extract_jsonld_types(node: Any, out: set[str]) -> None:
    if isinstance(node, dict):
        t = node.get("@type")
        if isinstance(t, str):
            out.add(t)
        elif isinstance(t, list):
            for x in t:
                if isinstance(x, str):
                    out.add(x)
        for v in node.values():
            _extract_jsonld_types(v, out)
    elif isinstance(node, list):
        for item in node:
            _extract_jsonld_types(item, out)


def inspect_raw_html(html_text: str, headers: dict[str, str] | None = None) -> dict[str, Any]:
    """Analyze raw server HTML before JavaScript execution."""
    parser = _SimpleHTMLInspector()
    try:
        parser.feed(html_text)
    except Exception:
        pass

    schema_types: set[str] = set()
    for block in parser.jsonld_blocks:
        if not block:
            continue
        try:
            _extract_jsonld_types(json.loads(block), schema_types)
        except Exception:
            continue

    lower_html = html_text.lower()
    cmp_hints = [
        vendor
        for vendor, markers in CMP_SIGNATURES.items()
        if any(marker in lower_html for marker in markers)
    ]

    x_robots = (headers or {}).get("x-robots-tag", "").strip().lower() or None
    noindex = bool(
        (parser.meta_robots and "noindex" in parser.meta_robots)
        or (x_robots and "noindex" in x_robots)
    )

    return {
        "title": parser.title,
        "meta_description": parser.meta_description,
        "html_lang": parser.html_lang,
        "canonical": parser.canonical,
        "meta_robots": parser.meta_robots,
        "x_robots_tag": x_robots,
        "noindex_detected": noindex,
        "h1_present": bool(parser.h1_texts),
        "h1_count": len(parser.h1_texts),
        "h1_first": parser.h1_texts[0][:140] if parser.h1_texts else None,
        "schema_jsonld_present": bool(schema_types),
        "schema_jsonld_types": sorted(schema_types),
        "word_count": parser.visible_word_count(),
        "tdm_reservation_meta": parser.tdm_meta,
        "cmp_html_hints": sorted(cmp_hints),
    }
