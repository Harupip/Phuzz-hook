import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path


CODE_DIR = Path(__file__).resolve().parents[2]
THEME_SCRIPT = CODE_DIR / "scripts/wordpress/wordpress-theme.ps1"
RUNNER = CODE_DIR / "scripts/wordpress/run-wordpress-phuzz.ps1"


def make_theme_zip(path, slug, name=None, requires=None):
    header = f"/*\nTheme Name: {name or slug}\n" + (f"Requires at least: {requires}\n" if requires else "") + "*/\n"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(f"{slug}/style.css", header)
        archive.writestr(f"{slug}/index.php", "<?php\n")


def local_bash():
    return str(Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Git/bin/bash.exe") if os.name == "nt" else shutil.which("bash")


class ThemeCase(unittest.TestCase):
    shell = "pwsh"

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.themes = self.root / "web/applications/wordpress/_themes"
        self.themes.mkdir(parents=True)
        bundled = self.root / "web/applications/wordpress/wp-content/themes/twentytwentyone"
        bundled.mkdir(parents=True)
        (bundled / "style.css").write_text("/*\nTheme Name: Twenty Twenty-One\n*/\n")
        version = self.root / "web/applications/wordpress/wp-includes"
        version.mkdir()
        (version / "version.php").write_text("<?php\n$wp_version = '6.1.1';\n")

    def run_ps(self, body, answers=(), **variables):
        """Runs body after loading the theme script; $answers feeds Read-Host, and no answer left means non-interactive."""
        probe = self.root / "probe.ps1"
        probe.write_text(
            'param($Script, $Root)\n$ErrorActionPreference = "Stop"\n'
            "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n"
            f"$global:answers = [System.Collections.Queue]::new(@((ConvertFrom-Json -InputObject '{json.dumps(list(answers))}') | ForEach-Object {{ $_ }}))\n"
            'function Read-Host { param($Prompt) if ($global:answers.Count -eq 0) { throw "non-interactive" }; $global:answers.Dequeue() }\n'
            ". $Script\n"
            "function Test-PhuzzCanAsk { $true }\n"
            + "".join(f"$env:PROBE_{key} = $env:PROBE_{key}\n" for key in variables)
            + body,
            encoding="utf-8-sig",
        )
        env = dict(os.environ, **{f"PROBE_{key}": value for key, value in variables.items()})
        return subprocess.run(
            [self.shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(probe), str(THEME_SCRIPT), str(self.root)],
            capture_output=True, text=True, encoding="utf-8", timeout=60, env=env,
        )

    def json_ps(self, body, answers=(), **variables):
        result = self.run_ps(body, answers, **variables)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        return json.loads(result.stdout.strip().splitlines()[-1])


class RequiredThemeTest(ThemeCase):
    def required(self, text):
        return self.json_ps("Find-PhuzzRequiredTheme -Text $env:PROBE_TEXT | ConvertTo-Json -Compress", TEXT=text)

    def test_reads_theme_name_from_messages_that_stop_a_plugin(self):
        messages = {
            'Error: The theme directory "astra" does not exist.': "astra",
            "Error: This plugin requires the Astra theme to be installed and activated.": "astra",
            "<p><strong>Houzez Theme</strong> is required.</p>": "houzez",
            "The Astra Pro theme must be active before you use this add-on.": "astra-pro",
            "Please install and activate the &quot;Kadence&quot; theme first.": "kadence",
            "This plugin requires the \u2018Astra\u2019 theme.": "astra",
            "This plugin requires the \u201cAstra\u201d theme.": "astra",
        }
        for text, slug in messages.items():
            with self.subTest(text=text):
                self.assertEqual(self.required(text), {"Needed": True, "Slug": slug})

    def test_theme_problem_without_a_name_is_still_a_theme_problem(self):
        # The user must get the list of theme ZIPs instead of a wrong guess.
        for text in ("Error: Your active theme is not supported, this plugin requires a compatible theme.",
                     "This plugin needs a parent theme to be installed."):
            with self.subTest(text=text):
                self.assertEqual(self.required(text), {"Needed": True, "Slug": ""})

    def test_other_failures_are_not_blamed_on_the_theme(self):
        for text in (
            "Error: Plugin requires Elementor to be installed and activated.",
            "PHP Fatal error: Uncaught Error in /var/www/html/wp-content/themes/twentytwentythree/functions.php:3",
            "Warning: The 'demo' plugin could not be found.",
            "",
        ):
            with self.subTest(text=text):
                self.assertEqual(self.required(text), {"Needed": False, "Slug": ""})


class ResolveThemeTest(ThemeCase):
    RESOLVE = "Resolve-PhuzzTheme -ScriptRoot $Root -Slug $env:PROBE_SLUG -Reason 'original message' | ConvertTo-Json -Compress"

    def resolve(self, slug, answers=()):
        return self.run_ps(self.RESOLVE, answers, SLUG=slug)

    def resolved(self, slug, answers=()):
        return self.json_ps(self.RESOLVE, answers, SLUG=slug)

    def test_single_local_zip_is_used_without_asking(self):
        # Matching is by the folder inside the ZIP, so version suffixes in the file name do not matter.
        make_theme_zip(self.themes / "my-download.4.1.0.zip", "astra")
        self.assertEqual(self.resolved("astra"), {"Slug": "astra", "Zip": "my-download.4.1.0.zip"})

    def test_display_name_matches_a_zip_whose_folder_is_named_differently(self):
        make_theme_zip(self.themes / "t.zip", "astra-child-x", name="Astra Pro")
        self.assertEqual(self.resolved("astra-pro"), {"Slug": "astra-child-x", "Zip": "t.zip"})

    def test_bundled_theme_needs_no_zip(self):
        # Windows finds the folder in any case, the Linux container does not.
        for typed in ("twentytwentyone", "TwentyTwentyOne"):
            with self.subTest(typed=typed):
                self.assertEqual(self.resolved(typed), {"Slug": "twentytwentyone", "Zip": ""})

    def test_several_versions_ask_and_use_the_chosen_zip(self):
        make_theme_zip(self.themes / "astra.3.zip", "astra")
        make_theme_zip(self.themes / "astra.4.zip", "astra")
        self.assertEqual(self.resolved("astra", ["2"]), {"Slug": "astra", "Zip": "astra.4.zip"})

    def test_zip_file_name_selects_one_of_several_versions(self):
        # The only way to choose a version in a non-interactive run.
        make_theme_zip(self.themes / "astra.3.zip", "astra")
        make_theme_zip(self.themes / "astra.4.zip", "astra")
        self.assertEqual(self.resolved("astra.3"), {"Slug": "astra", "Zip": "astra.3.zip"})

    def test_unknown_name_offers_every_local_theme(self):
        make_theme_zip(self.themes / "a.zip", "astra")
        make_theme_zip(self.themes / "k.zip", "kadence")
        self.assertEqual(self.resolved("", ["2"]), {"Slug": "kadence", "Zip": "k.zip"})

    def test_stop_and_non_interactive_end_with_a_theme_error(self):
        # phuzz.ps1 -AllPlugins lists these plugins at the end; it recognises them by this data key.
        body = ("try { Resolve-PhuzzTheme -ScriptRoot $Root -Slug astra -Reason 'original message' | Out-Null }"
                " catch { @{ Data = $_.Exception.Data['PhuzzTheme']; Message = $_.Exception.Message } | ConvertTo-Json -Compress }")
        for answers in ([], ["2"]):
            with self.subTest(answers=answers):
                error = self.json_ps(body, answers)
                self.assertEqual(error["Data"], "astra")
                self.assertIn("original message", error["Message"])

    def test_download_happens_only_after_the_user_picks_it(self):
        make_theme_zip(self.root / "remote.zip", "astra")
        web = "function Invoke-WebRequest { param($Uri, $OutFile) Add-Content (Join-Path $Root 'urls.txt') $Uri; Copy-Item (Join-Path $Root 'remote.zip') $OutFile }\n"
        urls = self.root / "urls.txt"
        self.assertNotEqual(self.run_ps(web + self.RESOLVE, SLUG="astra").returncode, 0)
        self.assertFalse(urls.exists())
        self.assertEqual(self.json_ps(web + self.RESOLVE, ["1"], SLUG="astra"), {"Slug": "astra", "Zip": "astra.zip"})
        self.assertEqual(urls.read_text().split(), ["https://downloads.wordpress.org/theme/astra.zip"])
        self.assertTrue((self.themes / "astra.zip").is_file())

    def test_failed_download_leaves_no_zip_and_tells_where_to_put_one(self):
        web = "function Invoke-WebRequest { param($Uri, $OutFile) Set-Content $OutFile 'not a zip' }\n"
        result = self.run_ps(web + self.RESOLVE, ["1"], SLUG="astra")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("_themes", result.stderr)
        self.assertEqual(list(self.themes.iterdir()), [])

    def test_theme_that_needs_newer_wordpress_is_refused(self):
        make_theme_zip(self.themes / "astra.zip", "astra", requires="6.5")
        result = self.resolve("astra")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("6.5", result.stderr)
        self.assertIn("6.1.1", result.stderr)

    def test_broken_zip_does_not_hide_the_others(self):
        (self.themes / "broken.zip").write_text("x")
        make_theme_zip(self.themes / "astra.zip", "astra")
        self.assertEqual(self.resolved("astra")["Zip"], "astra.zip")


class PipedInputTest(ThemeCase):
    def test_piped_input_never_answers_a_question(self):
        # A script can pipe anything into the runner; "1" would otherwise be a yes to a download nobody asked for.
        probe = self.root / "piped.ps1"
        probe.write_text("param($Script)\n. $Script\nWrite-Output \"chosen $(Read-PhuzzChoice -Options @('Download astra'))\"\n")
        for text in ("1\n", ""):
            with self.subTest(text=text):
                result = subprocess.run(
                    [self.shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(probe), str(THEME_SCRIPT)],
                    input=text, capture_output=True, text=True, timeout=60)
                self.assertIn("chosen -1", result.stdout)
                self.assertNotIn("null-valued", result.stdout + result.stderr)


class RememberedThemeTest(ThemeCase):
    def test_choice_is_kept_per_plugin(self):
        make_theme_zip(self.themes / "astra.4.zip", "astra")
        state = self.json_ps(
            "Save-PhuzzPluginTheme -ScriptRoot $Root -PluginSlug one -Theme ([pscustomobject]@{Slug='astra';Zip='astra.4.zip'})\n"
            "Save-PhuzzPluginTheme -ScriptRoot $Root -PluginSlug two -Theme ([pscustomobject]@{Slug='twentytwentyone';Zip=''})\n"
            "@{one = Get-PhuzzPluginTheme -ScriptRoot $Root -PluginSlug one; two = Get-PhuzzPluginTheme -ScriptRoot $Root -PluginSlug two;"
            " none = Get-PhuzzPluginTheme -ScriptRoot $Root -PluginSlug other} | ConvertTo-Json -Compress")
        self.assertEqual(state, {"one": {"Slug": "astra", "Zip": "astra.4.zip"},
                                 "two": {"Slug": "twentytwentyone", "Zip": ""}, "none": None})

    def test_deleted_zip_falls_back_to_the_default_theme(self):
        result = self.run_ps(
            "Save-PhuzzPluginTheme -ScriptRoot $Root -PluginSlug one -Theme ([pscustomobject]@{Slug='astra';Zip='gone.zip'})\n"
            "$theme = Get-PhuzzPluginTheme -ScriptRoot $Root -PluginSlug one\nif ($null -ne $theme) { throw 'stale theme' }")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("gone.zip", result.stdout)


def runner_function(name, following):
    text = RUNNER.read_text(encoding="utf-8-sig")
    return f"function {name}" + text.split(f"function {name}", 1)[1].split(f"function {following}", 1)[0]


class StartWordPressTest(ThemeCase):
    """Drives the runner's start step with Docker replaced by scripted results."""

    def start(self, states, theme="", answers=()):
        # One state per web start: {"active": bool, "ready": bool, "message": str, "mentions": str}
        body = (
            "$pluginZipDir = ''; $fuzzerService = 'fuzzer-wordpress-plugin'; $env:TEMP = $Root; $webUrl = 'http://localhost:8080/'\n"
            + runner_function("New-PluginOverrideFile", "Assert-PathExists")
            + runner_function("Start-WordPressWithTheme", "Wait-ForWebReady")
            + r"""
$global:states = @((ConvertFrom-Json -InputObject $env:PROBE_STATES) | ForEach-Object { $_ })
$global:starts = @()
$override = New-PluginOverrideFile -PluginSlug demo -BootstrapConfigSlug wordpress/bootstrap-generated -UseZendDiscovery
$global:compose = @()
function Invoke-Compose { param($ComposeArgs, $AdditionalArgs) $global:compose += $AdditionalArgs -join ' '
  if ($AdditionalArgs -notcontains 'web') { return }
  $global:starts += ((Get-Content $override) -match 'WP_THEME') -join ';' -replace ' ', '' }
function Wait-ForWebReady { param($Url, $TimeoutSeconds) if (-not $global:states[$global:starts.Count - 1].ready) { throw 'Timed out waiting for web' } }
function Get-PhuzzPluginStartState { param($ComposeArgs, $PluginSlug) $s = $global:states[$global:starts.Count - 1]
  if ($s.gone) { throw 'Could not check plugin' }
  [pscustomobject]@{ Active = $s.active; Theme = $s.theme; Message = $s.message; Mentions = $s.mentions } }
$failure = $null
try {
  Start-WordPressWithTheme -ScriptRoot $Root -PluginSlug demo -Theme $env:PROBE_THEME -ComposeArgs @() -OverrideParameters @{
    PluginSlug = 'demo'; BootstrapConfigSlug = 'wordpress/bootstrap-generated'; UseZendDiscovery = $true } -TimeoutSeconds 1
} catch { $failure = $_.Exception.Message }
@{ starts = $global:starts; compose = $global:compose; failure = $failure; saved = (Get-PhuzzPluginTheme -ScriptRoot $Root -PluginSlug demo) } | ConvertTo-Json -Compress -Depth 5
"""
        )
        result = self.run_ps(body, answers, STATES=json.dumps(states), THEME=theme)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        return json.loads(result.stdout.strip().splitlines()[-1]), result.stdout

    GOOD = {"active": True, "ready": True, "message": "", "mentions": ""}
    MISSING = {"active": False, "ready": True, "message": "Error: This plugin requires the Astra theme.", "mentions": ""}

    def test_plugin_without_theme_needs_starts_once_and_remembers_nothing(self):
        state, _ = self.start([self.GOOD])
        self.assertEqual(len(state["starts"]), 1)
        self.assertIsNone(state["failure"])
        self.assertIsNone(state["saved"])

    def test_every_start_recreates_web_but_keeps_the_database_container(self):
        # init.sh resets the theme only when the container starts. Docker keeps a running container
        # when nothing changed, so a second run of the same plugin would inherit a theme changed by fuzzing.
        make_theme_zip(self.themes / "astra.zip", "astra")
        state, _ = self.start([self.MISSING, self.GOOD])
        web = [line for line in state["compose"] if " web" in line]
        self.assertEqual(len(web), 2)
        for line in web:
            self.assertIn("--force-recreate", line)
        self.assertIn("up -d db", state["compose"])
        self.assertFalse([line for line in state["compose"] if " db" in line and "--force-recreate" in line])

    def test_missing_theme_with_local_zip_restarts_once_with_it_and_remembers(self):
        make_theme_zip(self.themes / "astra.zip", "astra")
        state, _ = self.start([self.MISSING, self.GOOD])
        self.assertIsNone(state["failure"])
        self.assertEqual(len(state["starts"]), 2)
        self.assertNotIn("astra", state["starts"][0])
        self.assertEqual(state["starts"][1], 'WP_THEME:astra;WP_THEME_ZIP:"astra.zip"')
        self.assertEqual(state["saved"], {"Slug": "astra", "Zip": "astra.zip"})
        again, _ = self.start([self.GOOD])
        self.assertEqual(again["starts"], ['WP_THEME:astra;WP_THEME_ZIP:"astra.zip"'])

    def test_web_that_never_gets_ready_because_of_the_theme_is_retried(self):
        make_theme_zip(self.themes / "astra.zip", "astra")
        broken = {"active": True, "ready": False, "message": 'The theme directory "astra" does not exist.', "mentions": ""}
        state, _ = self.start([broken, self.GOOD])
        self.assertIsNone(state["failure"])
        self.assertEqual(len(state["starts"]), 2)

    def test_theme_that_does_not_help_stops_with_the_original_message(self):
        # One retry only: otherwise a plugin that always fails would loop forever.
        make_theme_zip(self.themes / "astra.zip", "astra")
        state, _ = self.start([self.MISSING, self.MISSING, self.GOOD])
        self.assertEqual(len(state["starts"]), 2)
        self.assertIn("requires the Astra theme", state["failure"])
        self.assertIsNone(state["saved"])

    def test_explicit_theme_is_used_from_the_first_start(self):
        state, _ = self.start([self.GOOD], theme="twentytwentyone")
        self.assertEqual(state["starts"], ['WP_THEME:twentytwentyone'])
        self.assertEqual(state["saved"], {"Slug": "twentytwentyone", "Zip": ""})

    def test_selected_theme_that_did_not_activate_is_not_ignored(self):
        # Otherwise the run would silently use the wrong theme and remember the broken choice.
        state, _ = self.start([dict(self.GOOD, theme="twentytwentythree")], theme="twentytwentyone")
        self.assertIn("could not be activated", state["failure"])
        self.assertIsNone(state["saved"])

    def test_failure_unrelated_to_themes_keeps_the_old_behaviour(self):
        other = {"active": False, "ready": True, "message": "Error: requires Elementor to be active", "mentions": ""}
        state, output = self.start([other])
        self.assertIsNone(state["failure"])
        self.assertEqual(len(state["starts"]), 1)
        self.assertIn("requires Elementor to be active", output)
        timeout = dict(other, ready=False)
        state, _ = self.start([timeout])
        self.assertIn("Timed out waiting for web", state["failure"])

    def test_dead_web_container_reports_the_timeout_not_the_failed_check(self):
        state, _ = self.start([{"ready": False, "gone": True}])
        self.assertIn("Timed out waiting for web", state["failure"])

    def test_working_plugin_that_mentions_a_theme_only_warns(self):
        state, output = self.start([dict(self.GOOD, mentions="switch_theme( 'astra' );")])
        self.assertIsNone(state["failure"])
        self.assertEqual(len(state["starts"]), 1)
        self.assertIn("-Theme astra", output)
        make_theme_zip(self.themes / "astra.zip", "astra")
        _, output = self.start([dict(self.GOOD, mentions="switch_theme( 'astra' );")], theme="astra")
        self.assertNotIn("-Theme astra", output)


def fake_docker(root, warning=""):
    """Sets $compose to a real program, so PowerShell's own argument quoting is part of the test. It runs the command in a local bash."""
    (root / "docker.py").write_text(
        "import subprocess, sys\n"
        f"sys.stderr.write({warning!r})\n"
        "command = sys.argv[sys.argv.index('-c') + 1:]\n"
        f"sys.exit(subprocess.run([{local_bash()!r}, '-c', 'cd() {{ :; }}; ' + command[0], *command[1:]], cwd={str(root / 'site')!r}, timeout=30).returncode)\n",
        encoding="utf-8")
    return f"$compose = @('{sys.executable}', (Join-Path $Root 'docker.py'))\n"


class PluginStartStateTest(ThemeCase):
    """Runs the real in-container check in a local bash with a scripted wp-cli."""

    def state(self, theme, active, activate_output, plugin_code="<?php\n", docker_warning=""):
        site = self.root / "site"
        (site / "wp-content/themes/twentytwentythree").mkdir(parents=True)
        (site / "wp-content/plugins/demo").mkdir(parents=True)
        (site / "wp-content/plugins/demo/demo.php").write_text(plugin_code)
        (site / "activate.txt").write_text(activate_output, newline="\n")
        (site / "wp-cli.phar").write_text(
            '#!/bin/bash\ncase "$1 $2" in\n'
            f'"option get") echo "Deprecated: noise"; echo {theme};;\n'
            '"plugin activate") cat activate.txt;;\n'
            f'"plugin is-active") exit {0 if active else 1};;\nesac\n', newline="\n")
        (site / "wp-cli.phar").chmod(0o755)
        return self.json_ps(
            fake_docker(self.root, docker_warning)
            + "Get-PhuzzPluginStartState -ComposeArgs $compose -PluginSlug demo | ConvertTo-Json -Compress")

    def test_active_plugin_reports_theme_and_hardcoded_switch(self):
        state = self.state("twentytwentythree", True, "Warning: Plugin 'demo' is already active.\n", "<?php switch_theme( 'astra' );\n")
        self.assertTrue(state["Active"])
        self.assertEqual(state["Theme"], "twentytwentythree")
        self.assertEqual(state["Mentions"], "switch_theme( 'astra'")

    def test_message_keeps_the_plugin_error_without_runtime_noise(self):
        # These lines come from the instrumented PHP build on every wp-cli call and would bury the real reason.
        state = self.state("twentytwentythree", False,
                           "Cannot load Zend OPcache - it was already loaded\n"
                           "hookphuzz_opcode: request artifact skipped: missing X-Fuzzer-Covid\n"
                           "Error: This plugin requires the Astra theme.\n")
        self.assertFalse(state["Active"])
        self.assertEqual(state["Message"], "Error: This plugin requires the Astra theme.")

    def test_database_theme_without_files_is_reported(self):
        state = self.state("astra", True, "")
        self.assertEqual(state["Message"], 'The theme directory "astra" does not exist.')


    def test_docker_warning_is_not_a_failed_check(self):
        # Windows PowerShell turns redirected stderr of a program into an error that stops the script.
        self.assertTrue(self.state("twentytwentythree", True, "", docker_warning="level=warning msg=orphans\n")["Active"])


class WindowsPowerShell:
    """The same checks in Windows PowerShell 5.1, which Windows still starts by default."""

    shell = "powershell"

    def setUp(self):
        if not shutil.which(self.shell):
            self.skipTest("Windows PowerShell is not available")
        super().setUp()


class RequiredThemeWindowsPowerShellTest(WindowsPowerShell, RequiredThemeTest):
    pass


class PipedInputWindowsPowerShellTest(WindowsPowerShell, PipedInputTest):
    pass


class RememberedThemeWindowsPowerShellTest(WindowsPowerShell, RememberedThemeTest):
    pass


class PluginStartStateWindowsPowerShellTest(WindowsPowerShell, PluginStartStateTest):
    pass


class InitScriptTest(unittest.TestCase):
    def install_script(self, **env):
        bash = local_bash()
        source = (CODE_DIR / "web/applications/wordpress/init.sh").read_text(encoding="utf-8")
        recipe = "resolve_plugin_zip()" + source.split("resolve_plugin_zip()", 1)[1].split("\nEOF", 1)[0] + "\nEOF\n"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "probe.sh").write_text(recipe, encoding="utf-8", newline="\n")
            clean = {key: value for key, value in os.environ.items() if not key.startswith(("WP_THEME", "WP_REQUIRED"))}
            result = subprocess.run([bash, "probe.sh"], cwd=root, env=dict(clean, WP_TARGET_PLUGIN="demo", **env), capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            checked = subprocess.run([bash, "-n", "install.sh"], cwd=root, capture_output=True, text=True, timeout=20)
            self.assertEqual(checked.returncode, 0, checked.stderr)
            return [line for line in (root / "install.sh").read_text().splitlines() if line.startswith("./wp-cli.phar")]

    def assert_theme_before_plugin(self, lines, expected):
        theme = [i for i, line in enumerate(lines) if " theme " in line]
        plugin = next(i for i, line in enumerate(lines) if "plugin install" in line)
        self.assertEqual([lines[i] for i in theme], expected)
        self.assertLess(theme[-1], plugin)

    def test_every_start_sets_the_default_theme_before_the_plugin(self):
        # The database survives between runs, so a theme left by an earlier plugin must not survive with it.
        self.assert_theme_before_plugin(self.install_script(), ["./wp-cli.phar theme activate twentytwentythree --skip-plugins"])

    def test_selected_zip_and_bundled_theme(self):
        self.assert_theme_before_plugin(
            self.install_script(WP_THEME="astra", WP_THEME_ZIP="astra (1).zip"),
            ['./wp-cli.phar theme install "./_themes/astra (1).zip" --force --activate --skip-plugins'])
        self.assert_theme_before_plugin(
            self.install_script(WP_THEME="twentytwentyone"), ["./wp-cli.phar theme activate twentytwentyone --skip-plugins"])

    def test_plugins_left_active_by_an_earlier_run_are_cleared_before_the_first_install(self):
        # Their files are gone with the old container, so WordPress would look for them on every request and
        # PHUZZ would report a payload that happens to be part of such a path ("uzz" in hookphuzz-...) as PathTraversal.
        lines = self.install_script(WP_REQUIRED_PLUGIN_ZIPS="./_plugins/required/elementor.zip")
        clear = "./wp-cli.phar option update active_plugins '[]' --format=json --skip-plugins"
        self.assertEqual(lines.count(clear), 1)
        self.assertLess(lines.index(clear), next(i for i, line in enumerate(lines) if "plugin install" in line))


class BatchThemeTest(unittest.TestCase):
    def test_batch_continues_and_lists_plugins_that_need_a_theme_or_plugin(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "scripts/wordpress").mkdir(parents=True)
            (root / "zips").mkdir()
            for name in ("a-needs", "b-broken", "c-good", "d-addon"):
                (root / f"zips/{name}.zip").touch()
            shutil.copy(CODE_DIR / "phuzz.ps1", root)
            shutil.copy(CODE_DIR / "scripts/wordpress/read-phuzz-env.ps1", root / "scripts/wordpress")
            (root / "phuzz.env").write_text("PLUGIN_ZIP_DIR=zips\n")
            (root / "scripts/wordpress/run-wordpress-phuzz.ps1").write_text(r'''
param($PluginSlug, [switch]$NoDependencyPrompt, [switch]$NoComparePrompt, [switch]$UseZendDiscovery, [Parameter(ValueFromRemainingArguments)]$Rest)
if (-not $NoDependencyPrompt) { throw "batch must not ask" }
if ($PluginSlug -eq "a-needs") { $e = [System.Exception]::new("needs theme"); $e.Data["PhuzzTheme"] = "astra"; throw $e }
if ($PluginSlug -eq "b-broken") { throw "other" }
if ($PluginSlug -eq "d-addon") { $e = [System.Exception]::new("needs plugin"); $e.Data["PhuzzRequiredPlugin"] = "elementor"; throw $e }
Write-Host "ran $PluginSlug"
''')
            command = ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(root / "phuzz.ps1"), "-AllPlugins"]
            result = subprocess.run(command, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("ran c-good", result.stdout)
            tail = result.stdout.split("Batch finished", 1)[1]
            self.assertIn(r".\phuzz.ps1 -PluginSlug a-needs -Theme astra", tail)
            self.assertIn("d-addon needs elementor", tail)
            self.assertNotIn("b-broken", tail)
            # One theme for a whole batch would be saved for every plugin in it.
            both = subprocess.run(command + ["-Theme", "astra"], capture_output=True, text=True, timeout=60)
            self.assertNotEqual(both.returncode, 0)
            self.assertNotIn("ran c-good", both.stdout)


if __name__ == "__main__":
    unittest.main()
