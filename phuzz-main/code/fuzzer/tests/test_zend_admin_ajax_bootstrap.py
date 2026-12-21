"""The registry is only as complete as the requests bootstrap sends before it is snapshotted.

Plugins such as Smush (`wp_doing_ajax()` in plugins_loaded), BackWPup (`DOING_AJAX` inside
admin_init) and Breadcrumb NavXT (inside admin_init) only register their `wp_ajax_*` hooks
during a request to admin-ajax.php. These tests run the real PowerShell probe against a local
HTTP server.
"""

from __future__ import annotations

import http.server
import shutil
import socket
import subprocess
import threading
import unittest
from pathlib import Path


FUZZER_DIR = Path(__file__).resolve().parents[1]
SCRIPT = FUZZER_DIR.parent / "scripts" / "wordpress" / "run-wordpress-phuzz.ps1"
FUNCTION = "Invoke-ZendAdminAjaxBootstrap"


def _shell() -> str | None:
    return shutil.which("pwsh") or shutil.which("powershell")


def _invoke_probe(base_url: str, shell: str | None = None) -> subprocess.CompletedProcess[str]:
    # Load only the probe function from the runner; running the whole script would start Docker.
    command = (
        "$ErrorActionPreference = 'Stop'; "
        f"$ast = [System.Management.Automation.Language.Parser]::ParseFile('{SCRIPT}', [ref]$null, [ref]$null); "
        "$fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] "
        f"-and $n.Name -eq '{FUNCTION}' }}, $true); "
        f"if (-not $fn) {{ throw 'missing {FUNCTION}' }}; "
        ". ([scriptblock]::Create($fn.Extent.Text)); "
        f"{FUNCTION} -Url '{base_url}'"
    )
    return subprocess.run(
        [shell or _shell(), "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True, text=True, timeout=60,
    )


class _Server:
    """Answers every request with a fixed status/body and records what it received.

    The first `redirects` requests get a 302 to a host that only exists inside Docker, as WordPress sends it.
    """

    def __init__(self, status: int, body: bytes, redirects: int = 0) -> None:
        requests: list[dict[str, str]] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def _answer(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                requests.append({
                    "method": self.command,
                    "path": self.path,
                    "body": self.rfile.read(length).decode("utf-8"),
                })
                if len(requests) <= redirects:
                    self.send_response(302)
                    self.send_header("Location", "http://web.invalid/wp-admin/admin.php?page=welcome")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = _answer

            def log_message(self, *args) -> None:
                pass

        self.requests = requests
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@unittest.skipUnless(_shell(), "PowerShell required")
class ZendAdminAjaxBootstrapTests(unittest.TestCase):
    def _run_against(self, status: int, body: bytes):
        server = _Server(status, body)
        self.addCleanup(server.close)
        return _invoke_probe(server.url), server.requests

    def test_probe_reaches_admin_ajax_so_ajax_only_hooks_register(self) -> None:
        # admin-post.php fires admin_init but never sets DOING_AJAX, so it would miss Smush/BackWPup.
        result, requests = self._run_against(400, b"0")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0]["method"], "POST")
        self.assertEqual(requests[0]["path"], "/wp-admin/admin-ajax.php")
        self.assertIn("action=", requests[0]["body"])

    def test_unknown_action_400_counts_as_success(self) -> None:
        # WordPress answers an unregistered action with 400 "0" after every plugin has registered
        # its hooks; treating that as a failure would abort every run.
        result, _ = self._run_against(400, b"0")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("admin-ajax bootstrap completed", result.stdout)

    def test_plugin_fatal_warns_but_keeps_run(self) -> None:
        # Registrations made before a fatal are still flushed at shutdown, so a 500 must not stop
        # the whole run; it must still be visible.
        result, _ = self._run_against(500, b"fatal")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("500", result.stdout + result.stderr)

    def _redirected(self, redirects: int):
        # Windows PowerShell and PowerShell 7 report a redirect that is not followed in different ways.
        for shell in filter(shutil.which, ("pwsh", "powershell")):
            server = _Server(400, b"0", redirects)
            self.addCleanup(server.close)
            yield _invoke_probe(server.url, shell), server.requests

    def test_activation_redirects_are_used_up_instead_of_followed(self) -> None:
        # A fresh plugin redirects the first admin requests to its welcome pages (Happy Addons: two) and
        # exits inside admin_init, before later plugins register hooks. The target host is unknown here.
        for result, requests in self._redirected(2):
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual([r["method"] for r in requests], ["POST"] * 3)
            self.assertIn("admin-ajax bootstrap completed", result.stdout)
            self.assertIn("status=400", result.stdout)

    def test_endless_redirect_warns_but_keeps_run(self) -> None:
        for result, requests in self._redirected(1000):
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(requests), 6)
            self.assertIn("redirect", result.stdout + result.stderr)
            self.assertNotIn("bootstrap completed", result.stdout)

    def test_no_web_server_fails_the_run(self) -> None:
        # Without any response nothing was registered; continuing would silently lose the hooks.
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            closed_url = f"http://127.0.0.1:{sock.getsockname()[1]}"

        result = _invoke_probe(closed_url)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("admin-ajax bootstrap failed", result.stdout + result.stderr)


class ZendAdminAjaxBootstrapWiringTests(unittest.TestCase):
    def test_probe_runs_for_every_plugin_right_after_rest_bootstrap(self) -> None:
        # The gateway step moved to Invoke-PhuzzGatewayBootstrap; the runner calls it for every plugin.
        self.assertIn("Invoke-PhuzzGatewayBootstrap", SCRIPT.read_text(encoding="utf-8-sig"))
        script = (SCRIPT.parent / "invoke-online-linked.ps1").read_text(encoding="utf-8-sig")
        rest_call = 'Invoke-ZendRestRouteBootstrap -Url "http://localhost:8080/?rest_route=/"'
        ajax_call = f'{FUNCTION} -Url "http://localhost:8080"'

        self.assertIn(ajax_call, script)
        between = script[script.index(rest_call) + len(rest_call):script.index(ajax_call)]
        # Nothing plugin-specific may gate it: the hooks it exposes are not plugin-specific.
        self.assertNotIn("PluginSlug", between)


if __name__ == "__main__":
    unittest.main()
