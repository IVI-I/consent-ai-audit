"""Unit and local HTTP integration tests for consent-ai-audit (zero external deps)."""

from __future__ import annotations

import http.server
import json
import socketserver
import threading
import unittest
from unittest.mock import patch

from consent_ai_audit.browser_audit import _analyze_requests_and_cookies
from consent_ai_audit.cli import audit_url, main as cli_main
from consent_ai_audit.http_checks import (
    check_gclid_redirect_chain,
    compare_webkit_ip_prefixes,
    inspect_raw_html,
    parse_robots_txt,
)
from consent_ai_audit.reporters import format_json, format_markdown, format_terminal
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


class LocalHttpIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        class FixtureHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_GET(self):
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
            parse_fail_on_rules("all,dup-wildcard"),
            ["tier1", "no-reject", "sgtm-mismatch", "gclid-loss", "mobile-block", "dup-wildcard"],
        )
        with self.assertRaises(ValueError):
            parse_fail_on_rules("nonexistent-rule")

        gate_eval = evaluate_fail_on_gate(
            {"tier1_cold_load": None, "gclid_redirect_or_js_loss": True, "raw_html_h1_missing": False},
            ["tier1", "gclid-loss", "missing-h1"],
        )
        self.assertTrue(gate_eval["failed"])
        self.assertEqual(gate_eval["triggered"], ["gclid-loss"])
        self.assertEqual(gate_eval["passed"], ["missing-h1"])
        self.assertEqual(gate_eval["skipped"], ["tier1"])

        rc_fail = cli_main([f"http://127.0.0.1:{self.port}/strip", "--no-browser", "--fail-on", "gclid-loss,dup-wildcard", "--json"])
        self.assertEqual(rc_fail, 1)

        rc_ok = cli_main([f"http://127.0.0.1:{self.port}/landing", "--no-browser", "--fail-on", "missing-h1", "--markdown"])
        self.assertEqual(rc_ok, 0)

        rc_invalid = cli_main([f"http://127.0.0.1:{self.port}/landing", "--no-browser", "--fail-on", "bogus"])
        self.assertEqual(rc_invalid, 2)


if __name__ == "__main__":
    unittest.main()
