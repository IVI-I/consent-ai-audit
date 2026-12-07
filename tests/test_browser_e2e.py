"""End-to-end Playwright browser test against a local fixture server."""

from __future__ import annotations

import http.server
import socketserver
import threading
import unittest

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


if __name__ == "__main__":
    unittest.main()
