"""Phase-1 outputs never hold sensitive values (spec 2026-12-18 section 8).

A redacted value is exactly "<redacted>": no length or hash, which would still leak about the original. Values of
other params are kept only when they are literals of the plugin's own code.
"""

from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from online_linked.redaction import (
    REDACTED, is_sensitive, plugin_literals, redact_request, redact_trace, redact_value,
)


def request(body=None, query=None, headers=None, cookies=None, target="/wp-admin/admin-ajax.php"):
    return {"request_id": "r1", "run_id": "run-v0", "http_method": "POST", "http_target": target,
            "request_params": {"body_params": body or {}, "query_params": query or {},
                               "headers": headers or {}, "cookies": cookies or []},
            "input_signature": {"body": body or {}}, "response": {"status_code": 200}}


class RedactionTests(unittest.TestCase):
    def test_urls_drop_userinfo_and_fragments_in_all_report_fields(self):
        req = request(target="https://user:private@example.test/path#private")
        req["endpoint"] = "/path?token=private&mode=public"
        out = redact_request(req, frozenset({"private", "public"}))
        self.assertEqual(out["http_target"], "https://example.test/path")
        self.assertNotIn("private", json.dumps(out))
        self.assertIn("mode=public", out["endpoint"])
        trace = redact_trace({"uri": "/path#private"}, frozenset())
        self.assertEqual(trace["uri"], "/path")

    def test_malformed_url_is_not_copied(self):
        self.assertEqual(redact_trace({"uri": "https://[broken/?token=private"}, frozenset())["uri"], REDACTED)

    def test_cookie_names_only_and_numeric_sensitive_result(self):
        out = redact_request(request(cookies=["sid=private", "pref"]), frozenset())
        self.assertEqual(out["request_params"]["cookies"], ["sid", "pref"])
        event = {"path": ["profile", "token"], "result": 1234}
        self.assertEqual(redact_trace({"events": [event]}, frozenset())["events"][0]["result"], REDACTED)

    def test_nested_sensitive_fields_override_literals(self):
        req = request(body={"profile": {"password": "demo", "plan": "demo"}})
        req["request_params"]["json_params"] = ["private", 42, {"users": [{"token": "demo"}]}, "demo"]
        params = redact_request(req, frozenset({"demo"}))["request_params"]
        self.assertEqual(params["body_params"]["profile"], {"password": REDACTED, "plan": "demo"})
        self.assertEqual(params["json_params"], [REDACTED, REDACTED, {"users": [{"token": REDACTED}]}, "demo"])

    def test_json_array_without_literals(self):
        req = request()
        req["request_params"]["json_params"] = ["private", ["nested"]]
        self.assertEqual(redact_request(req, frozenset())["request_params"]["json_params"],
                         [REDACTED, [REDACTED]])

    def test_sensitive_trace_path_at_any_depth(self):
        for path in (["profile", "token"], ["users", 0, "password", "value"]):
            trace = {"events": [{"path": path, "value": "demo", "allowed_values": ["demo"]}]}
            event = redact_trace(trace, frozenset({"demo"}))["events"][0]
            self.assertEqual(event["value"], REDACTED)
            self.assertEqual(event["allowed_values"], [REDACTED])

    def test_sensitive_values_never_written(self):
        req = request(body={"pass": "secret123", "_wpnonce": "a1b2c3", "request": "use_license", "free": "zzz"})
        out = json.dumps(redact_request(req, frozenset({"use_license"})))
        self.assertNotIn("secret123", out)
        self.assertNotIn("a1b2c3", out)
        self.assertIn("use_license", out)
        self.assertNotIn("zzz", out)
        self.assertEqual(out.count(REDACTED), 3)

    def test_sensitive_name_beats_literal(self):
        # A nonce value that happens to be a code literal is still a nonce.
        self.assertEqual(redact_value("my_token", "abc", frozenset({"abc"})), REDACTED)

    def test_sensitive_names(self):
        for name in ("PASSWORD", "pwd", "x_nonce", "api_token", "client_secret", "license_key", "Authorization",
                     "cookie_id", "session", "user_email", "card_no"):
            self.assertTrue(is_sensitive(name), name)
        self.assertFalse(is_sensitive("plan"))
        self.assertTrue(is_sensitive("plan", location="cookie"))

    def test_no_length_or_hash_left(self):
        out = redact_request(request(body={"pass": "secret123"}), frozenset())
        self.assertEqual(out["request_params"]["body_params"]["pass"], REDACTED)

    def test_cookie_and_auth_header_redacted(self):
        req = request(headers={"Cookie": "wordpress_logged_in=abc", "Authorization": "Basic Zm9v", "X-Mode": "on"},
                      cookies=["wordpress_logged_in"])
        out = redact_request(req, frozenset({"on"}))
        text = json.dumps(out)
        self.assertNotIn("wordpress_logged_in=abc", text)
        self.assertNotIn("Zm9v", text)
        self.assertEqual(out["request_params"]["headers"]["Cookie"], REDACTED)
        self.assertEqual(out["request_params"]["headers"]["X-Mode"], "on")

    def test_query_string_of_target_is_redacted(self):
        out = redact_request(request(target="/wp-admin/admin-ajax.php?action=x&_wpnonce=a1b2c3&q=free"),
                             frozenset({"x"}))
        self.assertNotIn("a1b2c3", json.dumps(out))
        self.assertNotIn("free", json.dumps(out))
        self.assertIn("action=x", out["http_target"])

    def test_unknown_fields_are_dropped(self):
        # input_signature repeats every value; only the known, redacted fields are copied.
        out = redact_request(request(body={"pass": "secret123"}), frozenset())
        self.assertNotIn("input_signature", out)

    def test_trace_operands_redacted(self):
        trace = {"request_id": "r1", "run_id": "run-v0", "uri": "/wp-admin/admin-ajax.php?pass=secret123",
                 "events": [{"source": "POST", "path": ["pass"], "operation": "read", "line": 3,
                             "callback_context": {"attributed": True, "root_callback": "Demo::run"}}],
                 "comparison_events": [
                     {"source": "POST", "path": ["pass"], "operation": "==", "runtime_value": "secret123",
                      "comparison_value": "secret123", "line": 4},
                     {"source": "POST", "path": ["plan"], "operation": "in_array", "runtime_value": "zzz",
                      "allowed_values": ["pro", "free"], "line": 5}]}
        out = redact_trace(trace, frozenset({"pro"}))
        text = json.dumps(out)
        self.assertNotIn("secret123", text)
        self.assertNotIn("zzz", text)
        self.assertNotIn("free", text)
        self.assertIn("pro", text)
        self.assertEqual(out["events"][0]["path"], ["pass"])
        self.assertEqual(out["events"][0]["callback_context"]["root_callback"], "Demo::run")

    def test_without_literals_everything_is_redacted(self):
        out = redact_request(request(body={"request": "use_license", "n": 5}), frozenset())
        self.assertEqual(out["request_params"]["body_params"], {"request": REDACTED, "n": REDACTED})

    def test_plugin_literals_read_php_strings(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "p.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("p/p.php", "<?php if ($_POST['request'] === 'use_license' || $x == \"pro\") {}")
                archive.writestr("p/readme.txt", "'not_php'")
            literals = plugin_literals(path)
            self.assertIn("use_license", literals)
            self.assertIn("pro", literals)
            self.assertNotIn("not_php", literals)
            self.assertIs(plugin_literals(path), literals)  # cached by path


if __name__ == "__main__":
    unittest.main()
