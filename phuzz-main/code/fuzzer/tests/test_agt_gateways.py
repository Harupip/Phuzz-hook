"""AGT over all WordPress gateways (spec 2026-12-18 section 3).

The admin-ajax gateway keeps its own bootstrap step (POST, retries), so AGT sends the other nine. wp-admin
pages redirect to wp-login.php before admin_init unless logged in, so those two carry the login cookies.
A gateway that fails must be reported, not stop the run, and the report must never hold a cookie value.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

FUZZER_DIR = Path(__file__).resolve().parents[1]
if str(FUZZER_DIR) not in sys.path:
    sys.path.insert(0, str(FUZZER_DIR))

from discovery.wordpress.agt_gateways import login_cookies, run_agt  # noqa: E402
from discovery.wordpress.bootstrap_probe_runner import default_probes  # noqa: E402

COOKIES = {"wordpress_logged_in_abc": "admin|9999|SECRETTOKEN|hmac", "wordpress_abc": "admin|9999|OTHERSECRET|hmac"}


class FakeClient:
    """Records each request; answers by path, or raises for paths listed in `fail`."""

    def __init__(self, *, fail=(), status=None):
        self.calls: list[dict] = []
        self.fail = set(fail)
        self.status = dict(status or {})

    def request(self, **kwargs):
        self.calls.append(kwargs)
        path = kwargs["url"].split("8080", 1)[1]
        if path in self.fail:
            raise ConnectionError(f"boom at {path} with cookie {COOKIES['wordpress_logged_in_abc']}")
        return SimpleNamespace(status_code=self.status.get(path, 200), cookies=[])


class Hooks:
    """A hook counter that grows by one per gateway request, so new_hooks is measured per gateway."""

    def __init__(self, client):
        self.client = client

    def __call__(self):
        return 10 + len(self.client.calls)


class RunAgtTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.report_path = Path(self._tmp.name) / "agt-report.json"

    def tearDown(self):
        self._tmp.cleanup()

    def run_agt(self, client, cookies=COOKIES):
        return run_agt("http://localhost:8080", self.report_path, admin_cookies=cookies,
                       count_hooks=Hooks(client), http_client=client)

    def test_agt_sends_nine_probes_admin_pages_logged_in(self):
        client = FakeClient()
        report = self.run_agt(client)
        expected = [probe for probe in default_probes() if probe.name != "admin_ajax_probe"]
        self.assertEqual(len(client.calls), 9)
        self.assertEqual([call["url"] for call in client.calls],
                         ["http://localhost:8080" + probe.path for probe in expected])
        self.assertEqual([call["method"] for call in client.calls], [probe.method for probe in expected])
        logged_in = {call["url"].rsplit("/", 1)[1] for call in client.calls if call.get("cookies")}
        self.assertEqual(logged_in, {"index.php", "admin.php"})
        for call in client.calls:
            if call.get("cookies"):
                self.assertEqual(call["cookies"], COOKIES)
            # The response of the gateway itself is measured, not the page it redirects to.
            self.assertFalse(call["allow_redirects"])
        self.assertEqual([row["probe_id"] for row in report["probes"]], [probe.probe_id for probe in expected])
        self.assertEqual(json.loads(self.report_path.read_text(encoding="utf-8")), report)

    def test_rows_have_status_redirect_and_new_hooks(self):
        client = FakeClient(status={"/wp-cron.php": 302})
        report = self.run_agt(client)
        for row in report["probes"]:
            self.assertEqual(set(row), {"probe_id", "status_code", "redirected", "error", "new_hooks"})
        cron = report["probes"][-1]
        self.assertEqual((cron["status_code"], cron["redirected"], cron["error"]), (302, True, None))
        self.assertEqual(report["probes"][0]["redirected"], False)
        self.assertEqual({row["new_hooks"] for row in report["probes"]}, {1})

    def test_gateway_error_does_not_raise_and_is_reported(self):
        client = FakeClient(fail={"/wp-json/"})
        report = self.run_agt(client)
        self.assertEqual(len(client.calls), 9)
        [row] = [row for row in report["probes"] if row["probe_id"].endswith("rest_api_index")]
        self.assertIsNone(row["status_code"])
        self.assertIn("ConnectionError", row["error"])

    def test_hook_counter_failure_leaves_new_hooks_unknown(self):
        client = FakeClient()

        def broken():
            raise OSError("docker not running")

        report = run_agt("http://localhost:8080", self.report_path, admin_cookies=COOKIES,
                         count_hooks=broken, http_client=client)
        self.assertEqual(len(client.calls), 9)
        self.assertEqual({row["new_hooks"] for row in report["probes"]}, {None})

    def test_report_has_no_cookie_values(self):
        client = FakeClient(fail={"/wp-admin/index.php"})
        self.run_agt(client)
        text = self.report_path.read_text(encoding="utf-8")
        for value in COOKIES.values():
            self.assertNotIn(value, text)
        self.assertNotIn("SECRETTOKEN", text)
        self.assertNotIn("Cookie", text)

    def test_without_login_admin_pages_are_reported_not_skipped(self):
        client = FakeClient(status={"/wp-admin/index.php": 302, "/wp-admin/admin.php": 302})
        report = self.run_agt(client, cookies=None)
        self.assertEqual(len(client.calls), 9)
        admin = [row for row in report["probes"] if "wp_admin" in row["probe_id"]]
        self.assertEqual([row["error"] for row in admin], ["NOT_LOGGED_IN", "NOT_LOGGED_IN"])
        self.assertFalse(report["logged_in"])


class LoginCookiesTests(unittest.TestCase):
    def test_login_posts_credentials_and_keeps_only_auth_cookies(self):
        calls = []

        def request(**kwargs):
            calls.append(kwargs)
            jar = [SimpleNamespace(name=name, value=value) for name, value in COOKIES.items()]
            jar.append(SimpleNamespace(name="wordpress_test_cookie", value="WP Cookie check"))
            return SimpleNamespace(status_code=302, cookies=jar)

        cookies = login_cookies("http://localhost:8080", "admin", "pw", http_client=request)
        self.assertEqual(cookies, COOKIES)
        [call] = calls
        self.assertEqual((call["method"], call["url"]), ("POST", "http://localhost:8080/wp-login.php"))
        self.assertEqual((call["data"]["log"], call["data"]["pwd"]), ("admin", "pw"))
        # WordPress refuses a login whose browser did not send its test cookie.
        self.assertIn("wordpress_test_cookie", call["cookies"])
        self.assertFalse(call["allow_redirects"])

    def test_rejected_login_raises_without_the_password(self):
        def request(**kwargs):
            return SimpleNamespace(status_code=200, cookies=[])

        with self.assertRaises(RuntimeError) as caught:
            login_cookies("http://localhost:8080", "admin", "hunter2", http_client=request)
        self.assertIn("LOGIN_FAILED", str(caught.exception))
        self.assertNotIn("hunter2", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
