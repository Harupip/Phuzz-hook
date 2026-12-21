"""AGT over all WordPress gateways (spec 2026-12-18 section 3).

Sends every default bootstrap probe except admin-ajax, which keeps its own bootstrap step (POST, retries).
wp-admin pages carry the login cookies: without them WordPress redirects to wp-login.php before admin_init.
A failing gateway is reported, never raised. The report holds no cookie or header value.

CLI (from phuzz-main/code):
    python -m fuzzer.discovery.wordpress.agt_gateways --base-url http://localhost:8080 --report agt-report.json \
        --login-user admin --login-password-env HOOKPHUZZ_AGT_PASSWORD [--web-container <id>]
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
from pathlib import Path
from typing import Any, Callable, Mapping

from .bootstrap_probe_runner import _build_url, _send_request, _utc_now, default_probes

SKIPPED_PROBES = frozenset({"admin_ajax_probe"})
LOGGED_IN_PROBES = frozenset({"wp_admin_index", "wp_admin_admin"})
COVERAGE_FILE = "/shared-tmpfs/hook-coverage/total_coverage.json"


def login_cookies(base_url: str, user: str, password: str, *, http_client: Any = None,
                  timeout: float = 30.0) -> dict[str, str]:
    """Log in through wp-login.php; return the auth cookies, or raise LOGIN_FAILED (never with the password)."""
    response = _send_request(
        http_client, method="POST", url=_build_url(base_url, "/wp-login.php"), timeout=timeout,
        data={"log": user, "pwd": password, "wp-submit": "Log In", "testcookie": "1"},
        # WordPress refuses a login whose browser did not send its test cookie.
        cookies={"wordpress_test_cookie": "WP Cookie check"}, allow_redirects=False,
    )
    cookies = {cookie.name: cookie.value for cookie in getattr(response, "cookies", None) or []
               if cookie.name.startswith("wordpress_") and cookie.name != "wordpress_test_cookie"}
    if not any(name.startswith("wordpress_logged_in_") for name in cookies):
        raise RuntimeError(f"LOGIN_FAILED: HTTP {getattr(response, 'status_code', None)}, no logged-in cookie")
    return cookies


def _count(count_hooks: Callable[[], int]) -> int | None:
    try:
        value = count_hooks()
    except Exception:
        return None
    return value if type(value) is int else None


def _scrub(text: str, secrets: Mapping[str, str]) -> str:
    for value in secrets.values():
        if value:
            text = text.replace(value, "<redacted>")
    return text


def run_agt(base_url: str, report_path: Path, *, admin_cookies: Mapping[str, str] | None,
            count_hooks: Callable[[], int], http_client: Any = None, timeout: float = 30.0) -> dict:
    """Send the nine AGT gateways once each and write the report; returns the report."""
    cookies = dict(admin_cookies or {})
    started_at = _utc_now()
    rows: list[dict[str, Any]] = []
    for probe in default_probes():
        if probe.name in SKIPPED_PROBES:
            continue
        headers = {"X-HookPhuzz-Probe-ID": probe.probe_id, "X-HookPhuzz-Probe-Name": probe.name,
                   "X-Fuzzer-Covid": probe.probe_id, **(probe.headers or {})}
        request: dict[str, Any] = {"method": probe.method, "url": _build_url(base_url, probe.path),
                                   "headers": headers, "timeout": timeout, "data": probe.data,
                                   "allow_redirects": False}
        logged_in_page = probe.name in LOGGED_IN_PROBES
        if logged_in_page and cookies:
            request["cookies"] = cookies
        before = _count(count_hooks)
        status_code = None
        error = None
        try:
            status_code = getattr(_send_request(http_client, **request), "status_code", None)
        except Exception as exc:  # a failing gateway is reported, never raised
            error = _scrub(f"{type(exc).__name__}: {exc}", cookies)
        after = _count(count_hooks)
        if error is None and logged_in_page and not cookies:
            error = "NOT_LOGGED_IN"
        rows.append({
            "probe_id": probe.probe_id,
            "status_code": status_code,
            "redirected": type(status_code) is int and 300 <= status_code < 400,
            "error": error,
            "new_hooks": after - before if before is not None and after is not None else None,
        })
    report = {"schema_version": 1, "base_url": base_url.rstrip("/"), "started_at": started_at,
              "finished_at": _utc_now(), "logged_in": bool(cookies), "probes": rows}
    report_path = Path(report_path)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def container_hook_counter(container: str, *, run_command: Callable[..., Any] = subprocess.run) -> Callable[[], int]:
    """Registered callbacks in the web container's Zend coverage file."""
    def count() -> int:
        result = run_command(["docker", "exec", container, "cat", COVERAGE_FILE],
                             capture_output=True, text=True, timeout=30, check=True)
        return int(json.loads(result.stdout)["metadata"]["total_registered_callbacks"])
    return count


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m fuzzer.discovery.wordpress.agt_gateways")
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--login-user", required=True)
    parser.add_argument("--login-password-env", required=True,
                        help="Name of the environment variable holding the password (never the password itself)")
    parser.add_argument("--web-container", default="", help="Web container id, to count new hooks per gateway")
    parser.add_argument("--timeout", type=float, default=30.0)
    args = parser.parse_args(argv)

    cookies: dict[str, str] = {}
    password = os.environ.get(args.login_password_env, "")
    try:
        if not password:
            raise RuntimeError(f"LOGIN_FAILED: {args.login_password_env} is not set")
        cookies = login_cookies(args.base_url, args.login_user, password, timeout=args.timeout)
    except Exception as exc:
        print(f"AGT login failed; wp-admin gateways are sent without it: {_scrub(str(exc), {'p': password})}")
    count_hooks = container_hook_counter(args.web_container) if args.web_container else (lambda: None)
    report = run_agt(args.base_url, Path(args.report), admin_cookies=cookies, count_hooks=count_hooks,
                     timeout=args.timeout)
    failed = sum(row["error"] is not None for row in report["probes"])
    print(f"AGT gateways: sent={len(report['probes'])} failed={failed} logged_in={report['logged_in']} "
          f"report={args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
