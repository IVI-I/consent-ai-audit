"""End-to-end Playwright browser test against a local fixture server."""

from __future__ import annotations

import http.server
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path

try:
    import playwright  # noqa: F401

    HAS_PLAYWRIGHT = True
except ImportError:
    HAS_PLAYWRIGHT = False

from consent_ai_audit.cli import audit_url, main as cli_main


@unittest.skipUnless(HAS_PLAYWRIGHT, "Playwright not installed in this environment")
class BrowserE2ETests(unittest.TestCase):
    def setUp(self) -> None:
        class FixtureHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_GET(self):
                if self.path.startswith("/robots.txt"):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(b"User-agent: *\nAllow: /\n")
                    return
                if self.path.startswith("/llms.txt"):
                    self.send_response(404)
                    self.end_headers()
                    return
                if self.path.startswith("/challenge"):
                    html = (
                        b"<!doctype html><html><head><title>Just a moment...</title></head>"
                        b"<body><h1>Verify you are human</h1>"
                        b"<script>window._cf_chl_opt={};</script>"
                        b"<script src='/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1'></script>"
                        b"</body></html>"
                    )
                    self.send_response(403)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("cf-mitigated", "challenge")
                    self.end_headers()
                    self.wfile.write(html)
                    return
                if self.path.startswith("/basic-cm"):
                    html = b"""<!doctype html>
<html>
<head>
  <title>Basic Consent Mode Fixture</title>
  <script>
    window.google_tag_data = {
      ics: {
        entries: {
          ad_storage: { default: false },
          analytics_storage: { default: false },
          ad_user_data: { default: false },
          ad_personalization: { default: false }
        }
      }
    };
    window.cmpmngr = { host: "cdn.example.test" };
    window.__tcfapi = function() {};
  </script>
</head>
<body>
  <h1>Clean Basic Consent Mode Landing</h1>
  <p>Server rendered body text for Basic Consent Mode verification.</p>
  <div id="cmpbox" class="cmpbox" style="position:fixed;bottom:0;left:0;right:0;height:140px;background:#fff;z-index:999;">
    <a href="#reject" class="cmp-reject-link" onclick="document.getElementById('cmpbox').style.display='none';return false;">Alle ablehnen</a>
    <button>Akzeptieren</button>
  </div>
</body>
</html>"""
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.end_headers()
                    self.wfile.write(html)
                    return
                html = b"""<!doctype html>
<html>
<head>
  <title>Browser E2E Fixture</title>
  <script type="application/ld+json">{"@context":"https://schema.org","@type":"WebSite","name":"Fixture"}</script>
  <style>
    .cookie-banner-overlay {
      position: fixed; inset: 0; background: rgba(0,0,0,0.7); z-index: 9999;
      display: flex; align-items: center; justify-content: center;
    }
    .cookie-box { background: #fff; padding: 24px; }
  </style>
</head>
<body>
  <h1>Visible Headline Behind Banner</h1>
  <p>Sample homepage body content for browser audit verification.</p>
  <div id="cookie-consent-banner" class="cookie-banner-overlay" role="dialog">
    <div class="cookie-box">
      <p>We use cookies.</p>
      <button>Accept all</button>
      <button>Settings</button>
    </div>
  </div>
  <script>
    document.cookie = "_ga=GA1.1.123456.7890; path=/";
  </script>
</body>
</html>"""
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

    def test_full_browser_audit_detects_cookie_and_mobile_backdrop(self) -> None:
        report = audit_url(f"http://127.0.0.1:{self.port}/", use_browser=True, timeout=15.0)
        self.assertTrue(report["browser"]["available"])
        self.assertEqual(report["meta"]["mode"], "full-browser")
        self.assertEqual(report["browser"]["cold_load"]["cold_tier_exclusive"], "tier1_tracking")
        self.assertIn("_ga", report["browser"]["cold_load"]["tracking_cookies"])
        self.assertTrue(report["browser"]["cmp"]["detected"])
        self.assertTrue(report["browser"]["cmp"]["first_layer_reject_missing"])
        self.assertTrue(report["browser"]["mobile_390px"]["fullscreen_backdrop"])
        self.assertTrue(report["browser"]["mobile_390px"]["combined_mobile_flag"])
        self.assertTrue(report["browser"]["gclid_present_after_js"])

        rc = cli_main([f"http://127.0.0.1:{self.port}/", "--fail-on", "tier1,no-reject,mobile-block", "--json"])
        self.assertEqual(rc, 1)

    def test_basic_consent_mode_first_party_cmp_and_interactive_link_reject(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report = audit_url(
                f"http://127.0.0.1:{self.port}/basic-cm",
                use_browser=True,
                interactive=True,
                timeout=15.0,
                screenshots_dir=tmp,
            )
            self.assertTrue(report["browser"]["available"])
            cold = report["browser"]["cold_load"]
            self.assertEqual(cold["cold_tier_exclusive"], "none")
            cm = cold["consent_mode_v2"]
            assert cm is not None
            self.assertEqual(cm["implementation_mode"], "basic")
            self.assertEqual(cm["dom_summary"], "default_denied")
            self.assertTrue(cold["privacy_apis"]["tcfapi"])
            self.assertIn("consentmanager", report["browser"]["cmp"]["vendors"])
            self.assertIn("consentmanager", report["browser"]["cmp"]["sources"]["js_globals"])
            self.assertFalse(report["browser"]["cmp"]["first_layer_reject_missing"])
            pr = report["browser"]["post_reject"]
            assert pr is not None
            self.assertEqual(pr["clicked_button"], "Alle ablehnen")
            self.assertFalse(pr["post_reject_tier1_fired"])
            shots = report["browser"]["screenshots"]
            self.assertTrue(shots["desktop"] and Path(shots["desktop"]).is_file())
            self.assertTrue(shots["mobile"] and Path(shots["mobile"]).is_file())
            self.assertTrue(shots["after_reject"] and Path(shots["after_reject"]).is_file())

    def test_browser_bot_challenge_returns_inconclusive_exit_3(self) -> None:
        report = audit_url(
            f"http://127.0.0.1:{self.port}/challenge",
            use_browser=True,
            timeout=15.0,
            fail_on=["tier1", "missing-h1"],
        )
        self.assertFalse(report["browser"]["available"])
        self.assertTrue(report["browser"]["inconclusive"])
        self.assertTrue(report["browser"]["bot_challenge"]["detected"])
        self.assertEqual(report["browser"]["bot_challenge"]["vendor"], "Cloudflare")
        self.assertTrue(report["summary"]["bot_challenge_detected"])
        self.assertTrue(report["summary"]["gate"]["inconclusive"])
        self.assertEqual(report["summary"]["gate"]["status"], "INCONCLUSIVE")

        rc_inc = cli_main([f"http://127.0.0.1:{self.port}/challenge", "--fail-on", "tier1,missing-h1", "--json"])
        self.assertEqual(rc_inc, 3)

        rc_allow = cli_main([
            f"http://127.0.0.1:{self.port}/challenge",
            "--fail-on",
            "tier1,missing-h1",
            "--allow-skipped",
            "--json",
        ])
        self.assertEqual(rc_allow, 0)


if __name__ == "__main__":
    unittest.main()
