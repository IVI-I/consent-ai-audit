"""Unit and local HTTP integration tests for consent-ai-audit (zero external deps)."""

from __future__ import annotations

import http.server
import json
import os
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from consent_ai_audit.browser_audit import _analyze_requests_and_cookies, summarize_dom_consent_mode
from consent_ai_audit.cli import audit_url, main as cli_main
from consent_ai_audit.http_checks import (
    check_gclid_redirect_chain,
    compare_webkit_ip_prefixes,
    detect_bot_challenge,
    inspect_llms_txt,
    inspect_raw_html,
    parse_proxy_for_playwright,
    parse_robots_txt,
    sanitize_proxy_url,
)
from consent_ai_audit.reporters import format_html, format_json, format_markdown, format_terminal
from consent_ai_audit.scoring import (
    compute_js_content_gap_pct,
    evaluate_fail_on_gate,
    parse_fail_on_rules,
)
from consent_ai_audit.signatures import (
    classify_cold_load_tier,
    decode_gcd,
    decode_gcs,
    is_google_hit_denied,
    is_tracking_cookie,
    is_uet_hit_denied,
    registrable_domain,
)


class SignatureTests(unittest.TestCase):
    def test_tracking_cookies(self) -> None:
        self.assertTrue(is_tracking_cookie("_ga"))
        self.assertTrue(is_tracking_cookie("_ga_XYZ123"))
        self.assertTrue(is_tracking_cookie("_fbp"))
        self.assertTrue(is_tracking_cookie("_clck"))
        self.assertTrue(is_tracking_cookie("_pk_id.1.abcd"))
        self.assertTrue(is_tracking_cookie("__oppref"))
        self.assertTrue(is_tracking_cookie("__obref"))
        self.assertFalse(is_tracking_cookie("PHPSESSID"))
        self.assertFalse(is_tracking_cookie("cookie_consent_status"))

    def test_gcs_decoding(self) -> None:
        self.assertEqual(
            decode_gcs("G100"),
            {"raw": "G100", "ad_storage": "denied", "analytics_storage": "denied"},
        )
        self.assertEqual(
            decode_gcs("G111"),
            {"raw": "G111", "ad_storage": "granted", "analytics_storage": "granted"},
        )
        self.assertIsNone(decode_gcs("invalid"))

    def test_gcd_decoding(self) -> None:
        denied = decode_gcd("13p3p3p2p5")
        assert denied is not None
        self.assertEqual(denied["summary"], "default_denied")

        granted = decode_gcd("13t3t3t2t5")
        assert granted is not None
        self.assertEqual(granted["summary"], "default_granted")

        unset = decode_gcd("13l3l3l2l1")
        assert unset is not None
        self.assertEqual(unset["summary"], "no_default_set")

    def test_google_and_uet_denied_detection(self) -> None:
        denied, info = is_google_hit_denied("https://www.google-analytics.com/g/collect?v=2&gcs=G100&gcd=13p3p3p2p5")
        self.assertTrue(denied)
        self.assertEqual(info["gcs"]["raw"], "G100")

        denied2, _ = is_google_hit_denied("https://www.google-analytics.com/g/collect?v=2&gcs=G111")
        self.assertFalse(denied2)

        self.assertTrue(is_uet_hit_denied("https://bat.bing.com/action/0?ti=123&asc=D"))
        self.assertFalse(is_uet_hit_denied("https://bat.bing.com/action/0?ti=123&asc=G"))

    def test_cold_load_tier_exclusivity(self) -> None:
        self.assertEqual(classify_cold_load_tier(True, False, True, True), "tier1_tracking")
        self.assertEqual(classify_cold_load_tier(False, True, True, True), "tier1_tracking")
        self.assertEqual(classify_cold_load_tier(False, False, True, True), "tier2_denied_ping_only")
        self.assertEqual(classify_cold_load_tier(False, False, False, True), "tier3_loader_only")
        self.assertEqual(classify_cold_load_tier(False, False, False, False), "none")

    def test_registrable_domain(self) -> None:
        self.assertEqual(registrable_domain("sgtm.shop.example.de"), "example.de")
        self.assertEqual(registrable_domain("metrics.example.co.uk"), "example.co.uk")


class RobotsAndHtmlTests(unittest.TestCase):
    def test_robots_content_signal_multi_group_split(self) -> None:
        raw = """
# Managed Cloudflare block
User-agent: *
Content-Signal: search=yes, ai-input=no, ai-train=no
Allow: /

# Existing origin robots.txt
User-agent: *
Disallow: /checkout/

User-agent: GPTBot
Disallow: /

User-agent: OAI-SearchBot
Allow: /
"""
        parsed = parse_robots_txt(raw)
        self.assertEqual(parsed["wildcard_group_count"], 2)
        self.assertTrue(parsed["rfc9309_duplicate_wildcard_groups"])
        self.assertTrue(parsed["content_signal_present"])
        self.assertTrue(parsed["content_signal_multi_group_split"])
        self.assertFalse(parsed["content_usage_present"])
        self.assertEqual(parsed["bots"]["GPTBot"], "disallowed")
        self.assertEqual(parsed["bots"]["OAI-SearchBot"], "allowed")
        self.assertEqual(parsed["bots"]["ClaudeBot"], "allowed")
        self.assertEqual(parsed["bots"]["ChatGPT-User"], "allowed")
        self.assertEqual(parsed["bots"]["Claude-SearchBot"], "allowed")
        self.assertEqual(parsed["bots"]["Meta-ExternalAgent"], "allowed")
        self.assertEqual(parsed["bots"]["Amazonbot"], "allowed")

    def test_llms_txt_inspection(self) -> None:
        valid_md = "# Example Docs\n> Concise documentation index.\n\n- [Guide](https://example.com/guide)\n- [API](/api)\n"
        res_md = inspect_llms_txt(valid_md, content_type="text/markdown; charset=utf-8", status=200, ok=True)
        self.assertTrue(res_md["present"])
        self.assertEqual(res_md["content_type"], "text/markdown")
        self.assertTrue(res_md["is_markdown_content_type"])
        self.assertTrue(res_md["has_h1"])
        self.assertTrue(res_md["has_blockquote"])
        self.assertEqual(res_md["markdown_link_count"], 2)
        self.assertTrue(res_md["spec_valid"])

        res_html = inspect_llms_txt("<!doctype html><html><body>Not found</body></html>", content_type="text/html", status=200, ok=True)
        self.assertFalse(res_html["present"])
        self.assertTrue(res_html["html_soft_404"])
        self.assertFalse(res_html["non_text_response"])

        res_json = inspect_llms_txt('{"error": "not found", "status": 404}', content_type="application/json", status=200, ok=True)
        self.assertFalse(res_json["present"])
        self.assertFalse(res_json["html_soft_404"])
        self.assertTrue(res_json["non_text_response"])

        res_json_plain = inspect_llms_txt('{"error": "missing llms.txt route"}', content_type="text/plain", status=200, ok=True)
        self.assertFalse(res_json_plain["present"])
        self.assertTrue(res_json_plain["non_text_response"])

    def test_robots_ietf_content_usage(self) -> None:
        raw = """
User-agent: *
Content-Usage: train-ai=n
Allow: /
"""
        parsed = parse_robots_txt(raw)
        self.assertTrue(parsed["content_usage_present"])
        self.assertFalse(parsed["content_signal_present"])
        self.assertFalse(parsed["rfc9309_duplicate_wildcard_groups"])

    def test_raw_html_inspection(self) -> None:
        html = """<!doctype html>
<html>
<head>
  <meta name="tdm-reservation" content="1">
  <script type="application/ld+json">{"@context":"https://schema.org","@type":"Organization","name":"Acme"}</script>
</head>
<body>
  <h1>Holistic Web Measurement</h1>
  <p>Visible server rendered copy with multiple meaningful words for testing.</p>
</body>
</html>"""
        res = inspect_raw_html(html)
        self.assertTrue(res["h1_present"])
        self.assertEqual(res["h1_first"], "Holistic Web Measurement")
        self.assertTrue(res["schema_jsonld_present"])
        self.assertIn("Organization", res["schema_jsonld_types"])
        self.assertEqual(res["tdm_reservation_meta"], "1")
        self.assertGreaterEqual(res["word_count"], 10)

    def test_js_content_gap_calculation(self) -> None:
        self.assertEqual(compute_js_content_gap_pct(20, 100), 80.0)
        self.assertEqual(compute_js_content_gap_pct(120, 100), 0.0)
        self.assertIsNone(compute_js_content_gap_pct(20, None))


class NetworkAndDnsTests(unittest.TestCase):
    def test_webkit_ip_prefix_comparison(self) -> None:
        def fake_resolve(host: str):
            if host == "www.example.de":
                return {"ipv4": ["203.0.113.10"], "ipv6": [], "ipv4_slash16": ["203.0.0.0/16"], "ipv6_slash64": []}
            if host == "sgtm-match.example.de":
                return {"ipv4": ["203.0.42.99"], "ipv6": [], "ipv4_slash16": ["203.0.0.0/16"], "ipv6_slash64": []}
            return {"ipv4": ["34.107.221.82"], "ipv6": [], "ipv4_slash16": ["34.107.0.0/16"], "ipv6_slash64": []}

        with patch("consent_ai_audit.http_checks.resolve_ip_prefixes", side_effect=fake_resolve):
            same = compare_webkit_ip_prefixes("www.example.de", "www.example.de")
            self.assertEqual(same["classification"], "same_origin_proxy_or_gtg")

            matched = compare_webkit_ip_prefixes("www.example.de", "sgtm-match.example.de")
            self.assertEqual(matched["classification"], "subdomain_ip_match")

            mismatch = compare_webkit_ip_prefixes("www.example.de", "sgtm.example.de")
            self.assertEqual(mismatch["classification"], "subdomain_ip_mismatch_7d_cap")

    def test_request_and_cookie_tier_analysis(self) -> None:
        reqs = [
            "https://www.googletagmanager.com/gtm.js?id=GTM-TEST",
            "https://sgtm.example.de/g/collect?v=2&gcs=G100&gcd=13p3p3p2p5",
            "https://c.clarity.ms/collect",
            "https://app.usercentrics.eu/browser-ui/latest/loader.js",
        ]
        cookies = [{"name": "_ga"}, {"name": "session_id"}]
        res = _analyze_requests_and_cookies(reqs, cookies, "www.example.de")
        self.assertEqual(res["cold_tier_exclusive"], "tier1_tracking")
        self.assertEqual(res["tracking_cookies"], ["_ga"])
        self.assertEqual(len(res["tier2_denied_pings"]), 1)
        self.assertEqual(len(res["tier1_beacons"]), 1)
        self.assertEqual(res["sgtm_hosts"], ["sgtm.example.de"])
        self.assertEqual(res["cmp_from_requests"], ["usercentrics"])

    def test_openai_loader_and_cmp_signatures(self) -> None:
        reqs = [
            "https://bzrcdn.openai.com/static/oaiq/v1/oaiq.min.js",
            "https://cdn.privacy-mgmt.com/unified/wrapperMessagingWithoutDetection.js",
        ]
        res = _analyze_requests_and_cookies(reqs, [], "www.example.de")
        self.assertEqual(res["cold_tier_exclusive"], "tier3_loader_only")
        self.assertIn("OpenAI Ads Pixel", res["tier3_loaders"])
        self.assertIn("sourcepoint", res["cmp_from_requests"])

        html_res = inspect_raw_html(
            '<html><head><style id="c15t-theme">:root{--c15t-bg:#fff;}</style></head>'
            '<body><div class="c15t-banner-abc12"></div><script>window.cmpmngr={};</script></body></html>'
        )
        self.assertIn("c15t", html_res["cmp_html_hints"])
        self.assertIn("consentmanager", html_res["cmp_html_hints"])

    def test_dom_consent_mode_basic_and_advanced(self) -> None:
        basic_rt = {
            "icsEntries": {
                "ad_storage": {"default": "denied", "update": None},
                "analytics_storage": {"default": "denied", "update": None},
                "ad_user_data": {"default": "denied", "update": None},
                "ad_personalization": {"default": "denied", "update": None},
            },
            "dataLayerConsent": [],
            "tcfApiPresent": True,
            "gppApiPresent": False,
        }
        basic = summarize_dom_consent_mode(basic_rt, network_consent_mode=None, has_denied_pings=False)
        self.assertTrue(basic["detected"])
        self.assertEqual(basic["detected_via"], "dom_only")
        self.assertEqual(basic["implementation_mode"], "basic")
        self.assertEqual(basic["dom_summary"], "default_denied")
        self.assertEqual(basic["dom_sources"], ["google_tag_data.ics"])
        self.assertTrue(basic["tcf_api_present"])

        dl_rt = {
            "icsEntries": {},
            "dataLayerConsent": [
                {"command": "default", "signals": {"ad_storage": "denied", "analytics_storage": "denied"}},
            ],
            "tcfApiPresent": False,
            "gppApiPresent": True,
        }
        dl_basic = summarize_dom_consent_mode(dl_rt, network_consent_mode=None, has_denied_pings=False)
        self.assertTrue(dl_basic["detected"])
        self.assertEqual(dl_basic["implementation_mode"], "basic")
        self.assertEqual(dl_basic["dom_sources"], ["dataLayer"])
        self.assertTrue(dl_basic["gpp_api_present"])

        net_cm = {"gcs": decode_gcs("G100"), "gcd": decode_gcd("13p3p3p2p5")}
        adv = summarize_dom_consent_mode(basic_rt, network_consent_mode=net_cm, has_denied_pings=True)
        self.assertEqual(adv["detected_via"], "network_and_dom")
        self.assertEqual(adv["implementation_mode"], "advanced")

        sample_report = {
            "meta": {
                "tool": "consent-ai-audit",
                "tool_version": "0.3.0",
                "methodology_ref": "FW-TR-2026-01",
                "timestamp_utc": "2026-12-11T00:00:00Z",
                "target_url": "https://example.de/",
                "final_url": "https://example.de/",
                "http_status": 200,
                "mode": "full-browser",
            },
            "raw_html": {
                "available": True,
                "h1_present": True,
                "h1_count": 1,
                "h1_first": "Example",
                "schema_jsonld_present": True,
                "schema_jsonld_types": ["Organization"],
                "word_count": 100,
                "tdm_reservation_meta": None,
                "cmp_html_hints": [],
            },
            "gclid_http": {"status": "ok", "survived_http": True, "stripped_by": None},
            "ai_and_robots": {
                "robots_txt": {"readable": True, "status": 200, "bots": {"GPTBot": "allowed", "ClaudeBot": "allowed", "OAI-SearchBot": "allowed"}},
                "llms_txt": {"present": False, "status": 404, "content_type": None, "bytes": 0, "origin": "none", "html_soft_404": False, "non_text_response": False, "spec_valid": False, "markdown_link_count": 0},
                "http_content_usage_header": None,
                "eu_tdm": {"http_tdm_reservation_header": None, "well_known_tdmrep_json": False},
            },
            "browser": {
                "available": True,
                "error": None,
                "landing_url": "https://example.de/",
                "cold_load": {
                    "cold_tier_exclusive": "none",
                    "tier1_cold_load": False,
                    "tracking_cookies": [],
                    "tier1_beacons": [],
                    "tier2_denied_pings": [],
                    "tier3_loaders": [],
                    "vendors_detected": [],
                    "tag_provider_count": 0,
                    "consent_mode_v2": basic,
                    "privacy_apis": {"tcfapi": True, "gpp": False},
                    "sgtm_hosts": [],
                    "cmp_from_requests": [],
                },
                "cmp": {
                    "detected": True,
                    "vendors": ["consentmanager"],
                    "sources": {"requests": [], "js_globals": ["consentmanager"], "raw_html": []},
                    "layer1_reject_buttons": ["Alle ablehnen"],
                    "first_layer_reject_missing": False,
                },
                "post_reject": None,
                "sgtm": {"classification": "no_sgtm_detected", "endpoints": []},
                "gclid_present_after_js": True,
                "desktop_dom": {"h1_present": True, "h1_text": "Example", "word_count": 100, "jsonld_script_count": 1},
                "mobile_390px": {
                    "banner_visible": None,
                    "banner_coverage_pct": None,
                    "fullscreen_backdrop": None,
                    "effective_block_pct": None,
                    "h1_occluded": None,
                    "combined_mobile_flag": None,
                    "error": "Mobile navigation failed: timeout",
                },
            },
            "summary": {
                "js_main_content_gap_pct": 0.0,
                "core_5_risk_count": 0,
                "flags": {},
                "scores": {"pillar_1_tracking": 65.0, "pillar_2_consent": 100.0, "pillar_3_mobile": None, "pillar_4_ai_raw_html": 100.0},
                "gate": {"requested": [], "triggered": [], "passed": [], "skipped": [], "failed": False},
                "disclaimer": "Technical observation only.",
            },
        }
        term_out = format_terminal(sample_report)
        term_color = format_terminal(sample_report, color=True)
        md_out = format_markdown(sample_report)
        self.assertIn("basic (default_denied via google_tag_data.ics, no cold-load ping)", term_out)
        self.assertIn("__tcfapi=YES", term_out)
        self.assertIn("Mobile Check Skipped", term_out)
        self.assertIn("[OK]", term_out)
        self.assertIn("[INFO: optional, +35 pts with sGTM]", term_out)
        self.assertNotIn("\x1b[", term_out)
        self.assertIn("\x1b[32m[OK]\x1b[0m", term_color)
        self.assertIn("`basic (default_denied via google_tag_data.ics, no cold-load ping)`", md_out)
        self.assertIn("`consentmanager`", md_out)


class LocalHttpIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        class FixtureHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_GET(self):
                if self.path.startswith("/challenge"):
                    body = (
                        b"<!doctype html><html><head><title>Just a moment...</title></head>"
                        b"<body><script>window._cf_chl_opt={};</script>"
                        b"<script src='/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1'></script>"
                        b"</body></html>"
                    )
                    self.send_response(403)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("cf-mitigated", "challenge")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path.startswith("/server-error"):
                    self.send_response(500)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(b"Internal Server Error")
                    return
                if self.path.startswith("/strip"):
                    self.send_response(301)
                    self.send_header("Location", "/landing")
                    self.end_headers()
                    return
                if self.path.startswith("/robots.txt"):
                    body = (
                        "User-agent: *\nContent-Signal: search=yes, ai-train=no\nAllow: /\n\n"
                        "User-agent: *\nDisallow: /admin/\n\nUser-agent: ClaudeBot\nDisallow: /\n"
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path.startswith("/llms.txt"):
                    body = b"# Example Store\nShopify Storefront Agent Instructions for checkout.\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path.startswith("/.well-known/tdmrep.json"):
                    self.send_response(404)
                    self.end_headers()
                    return
                html = b"<!doctype html><html><body><h1>Fixture Landing</h1><p>Server text block.</p></body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(html)

        self.server = socketserver.TCPServer(("127.0.0.1", 0), FixtureHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_gclid_redirect_stripping_and_http_only_audit(self) -> None:
        gclid_res = check_gclid_redirect_chain(f"http://127.0.0.1:{self.port}/strip")
        self.assertEqual(gclid_res["status"], "ok")
        self.assertFalse(gclid_res["survived_http"])
        self.assertEqual(gclid_res["stripped_by"], "same_domain_http_redirect")

        report = audit_url(f"http://127.0.0.1:{self.port}/strip", use_browser=False)
        self.assertEqual(report["meta"]["mode"], "http-only")
        self.assertTrue(report["summary"]["flags"]["gclid_redirect_or_js_loss"])
        self.assertTrue(report["summary"]["flags"]["robots_content_signal_multi_group_split"])
        self.assertEqual(report["ai_and_robots"]["llms_txt"]["origin"], "shopify_agent_instructions")
        self.assertEqual(report["ai_and_robots"]["robots_txt"]["bots"]["ClaudeBot"], "disallowed")

        self.assertIn("consent-ai-audit", format_terminal(report))
        self.assertIn("| Check | Result |", format_markdown(report))
        parsed_json = json.loads(format_json(report))
        self.assertEqual(parsed_json["meta"]["tool"], "consent-ai-audit")

    def test_ci_fail_on_gate_exit_codes(self) -> None:
        self.assertEqual(
            parse_fail_on_rules("core,dup-wildcard"),
            ["tier1", "no-reject", "sgtm-mismatch", "gclid-loss", "mobile-block", "dup-wildcard"],
        )
        self.assertEqual(
            parse_fail_on_rules("all"),
            [
                "tier1",
                "no-reject",
                "sgtm-mismatch",
                "gclid-loss",
                "mobile-block",
                "missing-h1",
                "noindex",
                "split-wildcard",
                "dup-wildcard",
            ],
        )
        self.assertEqual(
            parse_fail_on_rules("all", interactive=True),
            [
                "tier1",
                "no-reject",
                "sgtm-mismatch",
                "gclid-loss",
                "mobile-block",
                "missing-h1",
                "noindex",
                "split-wildcard",
                "dup-wildcard",
                "post-reject",
            ],
        )
        self.assertEqual(
            parse_fail_on_rules("all", use_browser=False),
            ["gclid-loss", "missing-h1", "noindex", "split-wildcard", "dup-wildcard"],
        )
        with self.assertRaises(ValueError):
            parse_fail_on_rules("nonexistent-rule")
        with self.assertRaises(ValueError):
            parse_fail_on_rules("tier1", use_browser=False)
        with self.assertRaises(ValueError):
            parse_fail_on_rules("core", use_browser=False)
        with self.assertRaises(ValueError):
            parse_fail_on_rules("post-reject", use_browser=True, interactive=False)

        # Triggered rule takes precedence over skipped rule -> failed=True, inconclusive=False
        gate_eval = evaluate_fail_on_gate(
            {"tier1_cold_load": None, "gclid_redirect_or_js_loss": True, "raw_html_h1_missing": False},
            ["tier1", "gclid-loss", "missing-h1"],
        )
        self.assertTrue(gate_eval["failed"])
        self.assertFalse(gate_eval["inconclusive"])
        self.assertEqual(gate_eval["status"], "FAILED")
        self.assertEqual(gate_eval["triggered"], ["gclid-loss"])
        self.assertEqual(gate_eval["passed"], ["missing-h1"])
        self.assertEqual(gate_eval["skipped"], ["tier1"])

        # Skipped-only rule fails closed -> inconclusive=True (exit 3) unless allow_skipped=True
        gate_inc = evaluate_fail_on_gate(
            {"tier1_cold_load": None, "raw_html_h1_missing": False},
            ["tier1", "missing-h1"],
        )
        self.assertFalse(gate_inc["failed"])
        self.assertTrue(gate_inc["inconclusive"])
        self.assertEqual(gate_inc["status"], "INCONCLUSIVE")

        gate_allowed = evaluate_fail_on_gate(
            {"tier1_cold_load": None, "raw_html_h1_missing": False},
            ["tier1", "missing-h1"],
            allow_skipped=True,
        )
        self.assertFalse(gate_allowed["failed"])
        self.assertFalse(gate_allowed["inconclusive"])
        self.assertEqual(gate_allowed["status"], "PASSED")

        rc_fail = cli_main([f"http://127.0.0.1:{self.port}/strip", "--no-browser", "--fail-on", "gclid-loss,dup-wildcard", "--json"])
        self.assertEqual(rc_fail, 1)

        rc_ok = cli_main([f"http://127.0.0.1:{self.port}/landing", "--no-browser", "--fail-on", "missing-h1", "--markdown"])
        self.assertEqual(rc_ok, 0)

        rc_invalid = cli_main([f"http://127.0.0.1:{self.port}/landing", "--no-browser", "--fail-on", "bogus"])
        self.assertEqual(rc_invalid, 2)

        rc_incompat_browser = cli_main([f"http://127.0.0.1:{self.port}/landing", "--no-browser", "--fail-on", "tier1"])
        self.assertEqual(rc_incompat_browser, 2)

        rc_incompat_core = cli_main([f"http://127.0.0.1:{self.port}/landing", "--no-browser", "--fail-on", "core"])
        self.assertEqual(rc_incompat_core, 2)

        rc_incompat_interactive = cli_main([f"http://127.0.0.1:{self.port}/landing", "--no-browser", "--interactive"])
        self.assertEqual(rc_incompat_interactive, 2)

        rc_incompat_post_reject = cli_main([f"http://127.0.0.1:{self.port}/landing", "--fail-on", "post-reject"])
        self.assertEqual(rc_incompat_post_reject, 2)

        rc_bad_proxy = cli_main([f"http://127.0.0.1:{self.port}/landing", "--no-browser", "--proxy", "ftp://bad:123"])
        self.assertEqual(rc_bad_proxy, 2)

    def test_http_error_and_bot_challenge_fail_closed_exit_3(self) -> None:
        err_report = audit_url(
            f"http://127.0.0.1:{self.port}/server-error",
            use_browser=False,
            fail_on=["missing-h1"],
        )
        self.assertFalse(err_report["raw_html"]["available"])
        self.assertIsNone(err_report["summary"]["flags"]["raw_html_h1_missing"])
        self.assertFalse(err_report["summary"]["gate"]["failed"])
        self.assertTrue(err_report["summary"]["gate"]["inconclusive"])
        self.assertEqual(err_report["summary"]["gate"]["status"], "INCONCLUSIVE")
        self.assertEqual(err_report["summary"]["gate"]["skipped"], ["missing-h1"])
        self.assertIsNone(err_report["summary"]["scores"]["pillar_4_ai_raw_html"])

        rc_inc = cli_main([f"http://127.0.0.1:{self.port}/server-error", "--no-browser", "--fail-on", "missing-h1", "--json"])
        self.assertEqual(rc_inc, 3)

        rc_allow = cli_main([
            f"http://127.0.0.1:{self.port}/server-error",
            "--no-browser",
            "--fail-on",
            "missing-h1",
            "--allow-skipped",
            "--json",
        ])
        self.assertEqual(rc_allow, 0)

        ch_report = audit_url(
            f"http://127.0.0.1:{self.port}/challenge",
            use_browser=False,
            fail_on=["missing-h1", "gclid-loss"],
        )
        self.assertFalse(ch_report["raw_html"]["available"])
        self.assertTrue(ch_report["raw_html"]["bot_challenge"]["detected"])
        self.assertEqual(ch_report["raw_html"]["bot_challenge"]["vendor"], "Cloudflare")
        self.assertEqual(ch_report["gclid_http"]["status"], "bot_challenge")
        self.assertIsNone(ch_report["gclid_http"]["survived_http"])
        self.assertTrue(ch_report["summary"]["bot_challenge_detected"])
        self.assertTrue(ch_report["summary"]["gate"]["inconclusive"])
        self.assertIn("INCONCLUSIVE", format_terminal(ch_report))
        self.assertIn("Cloudflare", format_markdown(ch_report))
        self.assertIn("INCONCLUSIVE", format_html(ch_report))

        rc_ch = cli_main([f"http://127.0.0.1:{self.port}/challenge", "--no-browser", "--fail-on", "missing-h1", "--json"])
        self.assertEqual(rc_ch, 3)

        rc_ch_allow = cli_main([
            f"http://127.0.0.1:{self.port}/challenge",
            "--no-browser",
            "--fail-on",
            "missing-h1",
            "--allow-skipped",
            "--json",
        ])
        self.assertEqual(rc_ch_allow, 0)

        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "out" / "report.json"
            md_path = Path(tmp) / "out" / "report.md"
            html_path = Path(tmp) / "out" / "report.html"
            summary_path = Path(tmp) / "step_summary.md"
            with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary_path)}):
                rc = cli_main([
                    f"http://127.0.0.1:{self.port}/landing",
                    "--no-browser",
                    "--json-out",
                    str(json_path),
                    "--markdown-out",
                    str(md_path),
                    "--html-out",
                    str(html_path),
                    "--github-summary",
                    "--fail-on",
                    "missing-h1,noindex",
                ])
            self.assertEqual(rc, 0)
            self.assertTrue(json_path.is_file())
            self.assertTrue(md_path.is_file())
            self.assertTrue(html_path.is_file())
            self.assertTrue(summary_path.is_file())
            parsed = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["meta"]["tool"], "consent-ai-audit")
            self.assertTrue(parsed["summary"]["findings"])
            self.assertIn("| Check | Result |", md_path.read_text(encoding="utf-8"))
            self.assertIn("<!doctype html>", html_path.read_text(encoding="utf-8"))
            self.assertIn("## Consent & AI Audit:", summary_path.read_text(encoding="utf-8"))

        noindex_html = inspect_raw_html(
            '<html lang="de"><head><title>Test</title><meta name="robots" content="noindex,nofollow">'
            '<link rel="canonical" href="https://example.de/"></head><body><h1>Hi</h1></body></html>'
        )
        self.assertTrue(noindex_html["noindex_detected"])
        self.assertEqual(noindex_html["canonical"], "https://example.de/")
        self.assertEqual(noindex_html["html_lang"], "de")
        self.assertEqual(noindex_html["title"], "Test")


class BotChallengeAndProxyTests(unittest.TestCase):
    def test_bot_challenge_detection_vendors_and_negatives(self) -> None:
        cf_hdr = detect_bot_challenge(403, {"cf-mitigated": "challenge"})
        self.assertTrue(cf_hdr["detected"])
        self.assertEqual(cf_hdr["vendor"], "Cloudflare")

        cf_200 = detect_bot_challenge(
            200,
            {},
            title="Just a moment...",
            body="<html><script>window._cf_chl_opt={};</script></html>",
        )
        self.assertTrue(cf_200["detected"])
        self.assertEqual(cf_200["vendor"], "Cloudflare")

        aws = detect_bot_challenge(202, {"x-amzn-waf-action": "challenge"})
        self.assertTrue(aws["detected"])
        self.assertEqual(aws["vendor"], "AWS WAF")

        akamai = detect_bot_challenge(
            403,
            {"server": "AkamaiGHost"},
            title="Access Denied",
            body="<h1>Access Denied</h1><p>Reference #18.abcd.1234</p>",
        )
        self.assertTrue(akamai["detected"])
        self.assertEqual(akamai["vendor"], "Akamai")

        datadome = detect_bot_challenge(
            403,
            {"x-datadome": "protected"},
            body="<iframe src='https://geo.captcha-delivery.com/captcha/'></iframe>",
        )
        self.assertTrue(datadome["detected"])
        self.assertEqual(datadome["vendor"], "DataDome")

        normal_200 = detect_bot_challenge(
            200,
            {"server": "cloudflare"},
            title="Example Shop",
            body="<html><body><h1>Welcome</h1><p>Normal page mentioning Cloudflare.</p></body></html>",
        )
        self.assertFalse(normal_200["detected"])

        normal_404 = detect_bot_challenge(404, {}, title="Not Found", body="<h1>404 Not Found</h1>")
        self.assertFalse(normal_404["detected"])

    def test_proxy_parsing_and_credential_redaction(self) -> None:
        cfg = parse_proxy_for_playwright("http://alice:s3cr%40t@eu-proxy.example:8080")
        self.assertEqual(cfg, {"server": "http://eu-proxy.example:8080", "username": "alice", "password": "s3cr@t"})
        self.assertEqual(
            sanitize_proxy_url("http://alice:s3cr%40t@eu-proxy.example:8080"),
            "http://eu-proxy.example:8080",
        )
        self.assertIsNone(sanitize_proxy_url(None))
        with self.assertRaises(ValueError):
            parse_proxy_for_playwright("socks5://proxy.example:1080")
        with self.assertRaises(ValueError):
            parse_proxy_for_playwright("not-a-proxy")


if __name__ == "__main__":
    unittest.main()
