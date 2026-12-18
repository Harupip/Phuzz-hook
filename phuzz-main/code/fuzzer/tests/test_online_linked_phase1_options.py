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
        self.assertIsNone(args.experiment_seed)
        self.assertEqual(args.plugin_zip, "")
        self.assertEqual(args.agt_report, "")

    def test_phase1_flags_parse(self):
        args = build_argument_parser().parse_args(REQUIRED_ARGS + [
            "--static-primary-configs", "cfg", "--experiment", "--experiment-seed", "7",
            "--plugin-zip", "p.zip", "--agt-report", "agt.json",
        ])
        self.assertEqual(args.static_primary_configs, "cfg")
        self.assertTrue(args.experiment)
        self.assertEqual(args.experiment_seed, 7)
        self.assertEqual(args.plugin_zip, "p.zip")
        self.assertEqual(args.agt_report, "agt.json")


class PhuzzEnvTests(unittest.TestCase):
    def test_three_options_default_zero(self):
        settings = read_settings("")
        for key in ("OnlineAgtAllGateways", "OnlineStaticPrimary", "OnlineExperiment"):
            self.assertEqual(settings[key], 0, key)
        self.assertEqual(settings["OnlineStaticParams"], 0)

    def test_env_turns_each_option_on(self):
        settings = read_settings("ONLINE_AGT_ALL_GATEWAYS=1\nONLINE_EXPERIMENT=1\n")
        self.assertEqual(settings["OnlineAgtAllGateways"], 1)
        self.assertEqual(settings["OnlineExperiment"], 1)
        self.assertEqual(settings["OnlineStaticPrimary"], 0)

    def test_static_primary_turns_on_static_params(self):
        settings = read_settings("ONLINE_STATIC_PRIMARY=1\nONLINE_STATIC_PARAMS=0\n")
        self.assertEqual(settings["OnlineStaticPrimary"], 1)
        self.assertEqual(settings["OnlineStaticParams"], 1)

    def test_shipped_phuzz_env_keeps_options_off(self):
        text = (CODE_DIR / "phuzz.env").read_text(encoding="utf-8")
        for key in ("ONLINE_AGT_ALL_GATEWAYS", "ONLINE_STATIC_PRIMARY", "ONLINE_EXPERIMENT"):
            self.assertIn(f"\n{key}=0", text, key)


class InvokeOnlineLinkedArgsTests(unittest.TestCase):
    """Options off must give the exact argument list of today; on, each adds its flag."""

    def _args(self, extra: str) -> list[str]:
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
        for flag in ("--static-primary-configs", "--experiment", "--experiment-seed", "--plugin-zip", "--agt-report"):
            self.assertNotIn(flag, args)

    def test_on_adds_flags(self):
        args = self._args("-StaticPrimaryConfigsDir cfg -Experiment $true -ExperimentSeed 5 "
                          "-PluginZip z.zip -AgtReportPath agt.json")
        joined = " ".join(args)
        self.assertIn("--static-primary-configs cfg", joined)
        self.assertIn("--experiment ", joined + " ")
        self.assertIn("--experiment-seed 5", joined)
        self.assertIn("--plugin-zip z.zip", joined)
        self.assertIn("--agt-report agt.json", joined)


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
