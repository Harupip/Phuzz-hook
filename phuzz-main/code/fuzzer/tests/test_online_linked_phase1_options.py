"""Phase-1 options (spec 2026-12-18, section 1) are default-off and travel phuzz.env -> PowerShell -> campaign.

All three off must leave a run exactly as it is today, so each default is pinned here; turning
ONLINE_STATIC_PRIMARY on must also turn ONLINE_STATIC_PARAMS on because the schema-2 report builds on it.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from online_linked.coordination.campaign import build_argument_parser


CODE_DIR = Path(__file__).resolve().parents[2]
REQUIRED_ARGS = [
    "--suggested-seeds", "s.json", "--config-root", "c", "--output-root", "o",
    "--plugin-slug", "p", "--legacy-run-id", "r", "--callback-registry", "reg.json",
]


def _shell() -> str | None:
    return shutil.which("pwsh") or shutil.which("powershell")


def read_settings(env_text: str, bound: str = "@{}") -> dict:
    """Run Resolve-PhuzzRuntimeSettings on an env file holding env_text."""
    shell = _shell()
    if shell is None:
        raise unittest.SkipTest("no PowerShell")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "phuzz.env").write_text(env_text, encoding="utf-8")
        probe = root / "probe.ps1"
        probe.write_text(
            "param($CodeDir, $Root)\n"
            "$ErrorActionPreference = 'Stop'\n"
            ". (Join-Path $CodeDir 'scripts/wordpress/read-phuzz-env.ps1')\n"
            f"$s = Resolve-PhuzzRuntimeSettings -Path (Join-Path $Root 'phuzz.env') -BoundParameters {bound}\n"
            "$s | ConvertTo-Json -Compress\n",
            encoding="utf-8",
        )
        result = subprocess.run(
            [shell, "-NoProfile", "-NonInteractive", "-File", str(probe), str(CODE_DIR), str(root)],
            capture_output=True, text=True, timeout=60,
        )
    if result.returncode != 0:
        raise AssertionError(result.stderr)
    return json.loads(result.stdout)


class CampaignArgumentTests(unittest.TestCase):
    def test_phase1_flags_default_off(self):
        args = build_argument_parser().parse_args(REQUIRED_ARGS)
        self.assertEqual(args.static_primary_configs, "")
        self.assertFalse(args.experiment)
        self.assertEqual(args.plugin_zip, "")
        self.assertEqual(args.agt_report, "")

    def test_phase1_flags_parse(self):
        args = build_argument_parser().parse_args(REQUIRED_ARGS + [
            "--static-primary-configs", "cfg", "--experiment",
            "--plugin-zip", "p.zip", "--agt-report", "agt.json",
        ])
        self.assertEqual(args.static_primary_configs, "cfg")
        self.assertTrue(args.experiment)
        self.assertEqual(args.plugin_zip, "p.zip")
        self.assertEqual(args.agt_report, "agt.json")


class PhuzzEnvTests(unittest.TestCase):
    def test_options_default_zero(self):
        settings = read_settings("")
        for key in ("OnlineAgtAllGateways", "OnlineStaticPrimary"):
            self.assertEqual(settings[key], 0, key)
        self.assertNotIn("OnlineExperiment", settings)
        self.assertEqual(settings["OnlineStaticParams"], 0)

    def test_env_turns_each_option_on(self):
        settings = read_settings("ONLINE_AGT_ALL_GATEWAYS=1\n")
        self.assertEqual(settings["OnlineAgtAllGateways"], 1)
        self.assertEqual(settings["OnlineStaticPrimary"], 0)

    def test_static_primary_turns_on_static_params(self):
        settings = read_settings("ONLINE_STATIC_PRIMARY=1\nONLINE_STATIC_PARAMS=0\n")
        self.assertEqual(settings["OnlineStaticPrimary"], 1)
        self.assertEqual(settings["OnlineStaticParams"], 1)

    def test_flag_turns_static_primary_off_for_one_run(self):
        # Static primary deletes the test database, so one run must be able to opt out of the env file.
        settings = read_settings("ONLINE_STATIC_PRIMARY=1\n", "@{ OnlineStaticPrimary = 0 }")
        self.assertEqual(settings["OnlineStaticPrimary"], 0)
        self.assertEqual(settings["OnlineStaticParams"], 0)

    def test_shipped_phuzz_env_lists_the_options(self):
        # Whether they are on is the user's choice; the on and off cases above set their own values.
        text = (CODE_DIR / "phuzz.env").read_text(encoding="utf-8")
        for key in ("ONLINE_AGT_ALL_GATEWAYS", "ONLINE_STATIC_PRIMARY"):
            self.assertRegex(text, rf"(?m)^{key}=[01]$", key)
        # The report comes with static primary itself; there is no separate experiment switch.
        self.assertNotIn("ONLINE_EXPERIMENT", text)


class InvokeOnlineLinkedArgsTests(unittest.TestCase):
    """Options off must give the exact argument list of today; on, each adds its flag."""

    def _args(self, extra: str, prelude: str = "") -> list[str]:
        shell = _shell()
        if shell is None:
            self.skipTest("no PowerShell")
        script = CODE_DIR / "scripts" / "wordpress" / "invoke-online-linked.ps1"
        with tempfile.TemporaryDirectory() as directory:
            seeds = Path(directory) / "s.json"
            registry = Path(directory) / "reg.json"
            seeds.write_text("{}", encoding="utf-8")
            registry.write_text("{}", encoding="utf-8")
            # `python` and the compose command are stubbed: only the argument list is under test.
            command = (
                "$ErrorActionPreference = 'Stop'; "
                f". '{script}'; "
                "function python { $global:captured = $args; $global:LASTEXITCODE = 0 }; "
                "function fakecompose { $global:LASTEXITCODE = 0 }; "
                f"{prelude}"
                f"Invoke-OnlineLinked -ScriptRoot '{CODE_DIR}' -PluginSlug p -LegacyRunId r "
                f"-SuggestedSeedsPath '{seeds}' -BootstrapConfig b -CallbackRegistry '{registry}' -Service svc "
                "-OnlineTimeoutSeconds 60 -OnlineMaxVersions 2 -OnlineMaxCandidates 8 -OnlineCampaignTimeoutSeconds 600 "
                "-OverridePath o.yml -ComposeArgs @('fakecompose','x') "
                f"{extra} | Out-Null; ConvertTo-Json -InputObject @($global:captured) -Compress"
            )
            result = subprocess.run(
                [shell, "-NoProfile", "-NonInteractive", "-Command", command],
                capture_output=True, text=True, timeout=60,
            )
        if result.returncode != 0:
            raise AssertionError(result.stderr + result.stdout)
        return [str(a) for a in json.loads(result.stdout.strip().splitlines()[-1])]

    def test_off_adds_no_phase1_flags(self):
        args = self._args("")
        for flag in ("--static-primary-configs", "--experiment", "--plugin-zip", "--agt-report"):
            self.assertNotIn(flag, args)

    def test_on_adds_flags(self):
        args = self._args("-StaticPrimaryConfigsDir cfg -Experiment $true "
                          "-PluginZip z.zip -AgtReportPath agt.json")
        joined = " ".join(args)
        self.assertIn("--static-primary-configs cfg", joined)
        self.assertIn("--experiment ", joined + " ")
        self.assertIn("--plugin-zip z.zip", joined)
        self.assertIn("--agt-report agt.json", joined)


class StaticPrimaryReportWiringTests(InvokeOnlineLinkedArgsTests):
    """Static primary brings its own report: --experiment, the run's plugin ZIP and run_conditions.json.

    With static primary off the campaign must get today's argument list exactly, whatever AGT says.
    """

    def _with(self, static_primary: int, agt: int) -> list[str]:
        prelude = (f"$p = Get-StaticPrimaryOnlineLinkedParameters -StaticPrimary {static_primary} "
                   f"-AgtAllGateways {agt} -StaticConfigsDir cfg -PluginZip z.zip "
                   "-RunConditionsPath rc.json -AgtReportPath agt.json; ")
        return self._args("@p", prelude)

    @staticmethod
    def _without_temp_dirs(args: list[str]) -> list[str]:
        # Each call writes its seeds/registry files in a fresh temporary directory.
        return [Path(arg).name if arg.endswith(("s.json", "reg.json")) else arg for arg in args]

    def test_static_primary_off_keeps_todays_campaign_arguments(self):
        today = self._without_temp_dirs(self._args(""))
        for agt in (0, 1):
            with self.subTest(agt=agt):
                self.assertEqual(self._without_temp_dirs(self._with(0, agt)), today)

    def test_static_primary_on_adds_the_report_flags(self):
        args = self._with(1, 0)
        joined = " ".join(args) + " "
        for flag in ("--static-primary-configs cfg ", "--experiment ", "--plugin-zip z.zip ",
                     "--run-conditions rc.json "):
            self.assertIn(flag, joined)
        # No AGT step ran, so there is no report to point at.
        self.assertNotIn("--agt-report", args)

    def test_agt_report_is_passed_when_agt_ran(self):
        self.assertIn("--agt-report agt.json", " ".join(self._with(1, 1)))

    def test_runner_uses_the_parameter_set(self):
        text = (CODE_DIR / "scripts" / "wordpress" / "run-wordpress-phuzz.ps1").read_text(encoding="utf-8")
        self.assertIn("Get-StaticPrimaryOnlineLinkedParameters", text)
        self.assertIn("@staticPrimaryParameters", text)
        self.assertIn("Write-PhuzzRunConditions", text)
        self.assertIn("Invoke-PhuzzGatewayBootstrap", text)
        self.assertNotIn("-StaticPrimaryConfigsDir $(", text)


def _run_ps(command: str) -> str:
    shell = _shell()
    if shell is None:
        raise unittest.SkipTest("no PowerShell")
    script = CODE_DIR / "scripts" / "wordpress" / "invoke-online-linked.ps1"
    result = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command",
                             f"$ErrorActionPreference = 'Stop'; . '{script}'; {command}"],
                            capture_output=True, text=True, timeout=60)
    if result.returncode != 0:
        raise AssertionError(result.stderr + result.stdout)
    return result.stdout.strip().splitlines()[-1] if result.stdout.strip() else ""


class RunConditionsTests(unittest.TestCase):
    """run_conditions.json says what the report's run was: same ZIP and code, reset or not, which options."""

    DF = ("'Filesystem 1024-blocks Used Available Capacity Mounted on'; "
          "'tmpfs 1048576 52429 996147 5% /shared-tmpfs'")

    def _write(self, directory: Path, compose_body: str) -> dict:
        zip_path = directory / "p.zip"
        zip_path.write_bytes(b"plugin bytes")
        path = directory / "out" / "run_conditions.json"
        _run_ps("function git { 'abc123'; $global:LASTEXITCODE = 0 }; "
                f"function fakecompose {{ {compose_body} }}; "
                f"Write-PhuzzRunConditions -Path '{path}' -ScriptRoot '{CODE_DIR}' -PluginZip '{zip_path}' "
                "-EnvironmentReset $true -AgtAllGateways 1 -StaticPrimary 1 -ComposeArgs @('fakecompose','x')")
        return json.loads(path.read_text(encoding="utf-8"))

    def test_writes_every_field(self):
        import hashlib
        with tempfile.TemporaryDirectory() as directory:
            conditions = self._write(Path(directory), self.DF + "; $global:LASTEXITCODE = 0")
        self.assertEqual(conditions, {
            "zip_sha256": hashlib.sha256(b"plugin bytes").hexdigest(),
            "code_commit": "abc123",
            "environment_reset": True,
            "tmpfs_percent_start": 5.0,
            "arm": {"agt_all_gateways": 1, "static_primary": 1},
        })

    def test_unreadable_tmpfs_is_unknown_not_zero(self):
        with tempfile.TemporaryDirectory() as directory:
            conditions = self._write(Path(directory), "$global:LASTEXITCODE = 1")
        self.assertIsNone(conditions["tmpfs_percent_start"])


class GatewayBootstrapTests(unittest.TestCase):
    """AGT replaces the REST bootstrap request; admin-ajax keeps its own step (POST, retries) in both cases."""

    def _calls(self, agt: int) -> list[str]:
        out = _run_ps(
            "$global:calls = @(); "
            "function Invoke-ZendRestRouteBootstrap { $global:calls += 'rest' }; "
            "function Invoke-ZendAdminAjaxBootstrap { $global:calls += 'ajax' }; "
            "function Invoke-PhuzzAgtGateways { $global:calls += 'agt' }; "
            f"Invoke-PhuzzGatewayBootstrap -AgtAllGateways {agt} -ScriptRoot x -AgtReportPath r.json "
            "-ComposeArgs @('fakecompose','x'); ConvertTo-Json -InputObject @($global:calls) -Compress")
        return json.loads(out)

    def test_off_keeps_todays_bootstrap(self):
        self.assertEqual(self._calls(0), ["rest", "ajax"])

    def test_on_sends_agt_and_keeps_admin_ajax(self):
        self.assertEqual(self._calls(1), ["agt", "ajax"])


class InvokeAgtGatewaysTests(unittest.TestCase):
    def _run(self, exit_code: int) -> dict:
        out = _run_ps(
            "function python { $global:captured = $args; $global:seen = $env:HOOKPHUZZ_AGT_PASSWORD; "
            f"$global:LASTEXITCODE = {exit_code} }}; "
            "function fakecompose { 'cid123'; $global:LASTEXITCODE = 0 }; "
            f"Invoke-PhuzzAgtGateways -ScriptRoot '{CODE_DIR}' -ReportPath r.json -ComposeArgs @('fakecompose','x'); "
            "ConvertTo-Json -Compress -InputObject @{ args = @($global:captured); seen = $global:seen; "
            "after = $env:HOOKPHUZZ_AGT_PASSWORD }")
        return json.loads(out)

    def test_runs_the_cli_with_the_password_only_in_the_environment(self):
        result = self._run(0)
        joined = " ".join(result["args"])
        for part in ("-m fuzzer.discovery.wordpress.agt_gateways", "--base-url http://localhost:8080",
                     "--report r.json", "--login-user admin", "--login-password-env HOOKPHUZZ_AGT_PASSWORD",
                     "--web-container cid123"):
            self.assertIn(part, joined)
        self.assertNotIn("--login-password ", joined + " ")
        self.assertTrue(result["seen"])
        # The password reaches the CLI only through the environment (here it equals the user name).
        args = result["args"]
        self.assertEqual([i for i, arg in enumerate(args) if arg == result["seen"]],
                         [args.index("--login-user") + 1])
        self.assertIsNone(result["after"])

    def test_failed_agt_does_not_stop_the_run(self):
        self.assertIsNone(self._run(1)["after"])


class EnvironmentResetTests(unittest.TestCase):
    """A static-primary run starts on an empty database and tmpfs; a normal run keeps the database as today.

    A reset that fails must stop the run: a report claiming a clean start on the old database is worse than none.
    """

    DB = ["rm", "-s", "-f", "-v", "db"]
    TMPFS = ["run", "--rm", "--no-deps", "-T", "--entrypoint", "sh", "web", "-c", "find /shared-tmpfs -mindepth 1 -delete"]

    def _reset(self, static_primary: int, codes=(0, 0)) -> tuple[str, list[list[str]]]:
        shell = _shell()
        if shell is None:
            self.skipTest("no PowerShell")
        script = CODE_DIR / "scripts" / "wordpress" / "invoke-online-linked.ps1"
        codes_ps = ",".join(str(code) for code in codes)
        command = (
            f". '{script}'; $global:calls = @(); $global:codes = @({codes_ps}); "
            "function fakecompose { $global:calls += ,@($args); "
            "$global:LASTEXITCODE = $global:codes[$global:calls.Count - 1] }; "
            "try { $r = Reset-PhuzzStaticPrimaryEnvironment -StaticPrimary "
            f"{static_primary} -ComposeArgs @('fakecompose','-f','docker-compose.yml'); $outcome = [string]$r }} "
            "catch { $outcome = $_.Exception.Message }; "
            "ConvertTo-Json -Compress -Depth 4 -InputObject @{ outcome = $outcome; calls = @($global:calls) }"
        )
        result = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", command],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout.strip().splitlines()[-1])
        return data["outcome"], [list(call)[2:] for call in data["calls"] or []]

    def test_normal_run_keeps_the_database(self):
        outcome, calls = self._reset(0)
        self.assertEqual((outcome, calls), ("False", []))

    def test_static_primary_removes_db_then_empties_tmpfs(self):
        outcome, calls = self._reset(1)
        self.assertEqual(outcome, "True")
        self.assertEqual(calls, [self.DB, self.TMPFS])

    def test_failed_db_removal_stops_the_run(self):
        outcome, calls = self._reset(1, codes=(1, 0))
        self.assertIn("ENVIRONMENT_RESET_FAILED", outcome)
        self.assertEqual(calls, [self.DB])

    def test_failed_tmpfs_cleanup_stops_the_run(self):
        outcome, _ = self._reset(1, codes=(0, 1))
        self.assertIn("ENVIRONMENT_RESET_FAILED", outcome)

    def test_runner_resets_after_static_configs_and_before_wordpress_starts(self):
        text = (CODE_DIR / "scripts" / "wordpress" / "run-wordpress-phuzz.ps1").read_text(encoding="utf-8")
        generate = text.index("New-PhuzzOldConfigs -ScriptRoot")
        reset = text.index("$environmentReset = Reset-PhuzzStaticPrimaryEnvironment")
        start = text.index("    Start-WordPressWithTheme `")
        self.assertLess(generate, reset)
        self.assertLess(reset, start)

    def test_static_primary_never_asks_to_compare(self):
        # Its configs start from the PHUZZ old ones and keep every static param, so the diff has nothing to tell.
        text = (CODE_DIR / "scripts" / "wordpress" / "run-wordpress-phuzz.ps1").read_text(encoding="utf-8")
        line = next(row.strip() for row in text.splitlines() if row.strip().startswith("$comparePrompt ="))
        for setting, no_prompt, static_primary, expected in (
                (1, "$false", 1, "False"), (1, "$false", 0, "True"), (1, "$true", 0, "False"), (0, "$false", 0, "False")):
            with self.subTest(setting=setting, no_prompt=no_prompt, static_primary=static_primary):
                output = _run_ps(f"$runtimeSettings = @{{ OnlineComparePrompt = {setting} }}; "
                                 f"$NoComparePrompt = {no_prompt}; $OnlineStaticPrimary = {static_primary}; "
                                 f"{line}; \"$comparePrompt\"")
                self.assertEqual(output.strip(), expected)


class NewPhuzzOldConfigsStatusTests(unittest.TestCase):
    """Static primary reads <dir>.status.json; a missing ZIP must read as no_input, never as an empty result."""

    def _run(self, zip_path: str, output_dir: Path, python_body: str = "$global:LASTEXITCODE = 0") -> dict:
        shell = _shell()
        if shell is None:
            self.skipTest("no PowerShell")
        script = CODE_DIR / "scripts" / "wordpress" / "invoke-online-linked.ps1"
        command = (
            "$ErrorActionPreference = 'Stop'; "
            f". '{script}'; "
            f"function python {{ {python_body} }}; "
            f"New-PhuzzOldConfigs -ScriptRoot '{CODE_DIR}' -PluginZip '{zip_path}' -OutputDir '{output_dir}' | Out-Null"
        )
        result = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", command],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        status = output_dir.with_name(output_dir.name + ".status.json")
        return json.loads(status.read_text(encoding="utf-8-sig"))

    def test_new_phuzz_old_configs_writes_no_input_status(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "configs"
            self.assertEqual(self._run(str(Path(directory) / "missing.zip"), out)["status"], "no_input")

    def test_failed_generation_keeps_last_output_line(self):
        with tempfile.TemporaryDirectory() as directory:
            zip_path = Path(directory) / "p.zip"
            zip_path.write_bytes(b"")
            out = Path(directory) / "configs"
            status = self._run(str(zip_path), out,
                               "'starting'; 'PHUZZ old config generation failed: boom'; $global:LASTEXITCODE = 1")
            self.assertEqual(status, {"status": "failed", "reason": "PHUZZ old config generation failed: boom"})

    def test_success_is_ok(self):
        with tempfile.TemporaryDirectory() as directory:
            zip_path = Path(directory) / "p.zip"
            zip_path.write_bytes(b"")
            out = Path(directory) / "configs"
            self.assertEqual(self._run(str(zip_path), out)["status"], "ok")


if __name__ == "__main__":
    unittest.main()
