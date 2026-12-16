import json
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

import test_wordpress_theme_selection as theme_tests


CODE_DIR = theme_tests.CODE_DIR
LOAD = ". (Join-Path (Split-Path -Parent $Script) 'wordpress-required-plugins.ps1')\n"


def make_plugin_zip(path, slug, headers=(), code="", folder=None, other=""):
    header = "".join(f" * {line}\n" for line in (f"Plugin Name: {slug}", *headers))
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(f"{folder or slug}/{slug}.php", f"<?php\n/**\n{header} */\n{code}")
        archive.writestr(f"{folder or slug}/includes/other.php", f"<?php\n{other}")


class RequiredPluginCase(theme_tests.ThemeCase):
    def setUp(self):
        super().setUp()
        self.plugins = self.root / "web/applications/wordpress/_plugins"
        self.preferred = self.root / "my-zips"
        self.preferred.mkdir()
        self.target = self.plugins / "demo.zip"

    def result(self, depends_on="", answers=(), before="", tail=""):
        return self.run_ps(
            LOAD + before +
            "$found = @(Resolve-PhuzzRequiredPlugins -ScriptRoot $Root -PluginZipDirectory (Join-Path $Root 'my-zips')"
            " -PluginZip (Join-Path $Root 'web/applications/wordpress/_plugins/demo.zip') -DependsOn $env:PROBE_DEPENDS)\n"
            "ConvertTo-Json -InputObject $found -Compress\n" + tail,
            answers, DEPENDS=depends_on)

    def resolved(self, depends_on="", answers=(), before=""):
        result = self.result(depends_on, answers, before)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        return json.loads(result.stdout.strip().splitlines()[-1])


class DetectionTest(RequiredPluginCase):
    def needed(self, **plugin):
        make_plugin_zip(self.target, "demo", **plugin)
        return self.json_ps(
            LOAD + "ConvertTo-Json -Compress -InputObject @(Find-PhuzzRequiredPlugins -Plugin (Read-PhuzzPluginZip -Path"
            " (Join-Path $Root 'web/applications/wordpress/_plugins/demo.zip')) | ForEach-Object { \"$($_.Slug) $($_.Version)\" })")

    def test_headers_and_install_link_of_the_main_file_name_the_plugin(self):
        cases = {
            "header": (dict(headers=["Requires Plugins: woocommerce, advanced-custom-fields"]), ["woocommerce ", "advanced-custom-fields "]),
            "elementor add-on": (dict(headers=["Elementor tested up to: 3.12.1", "Elementor Pro tested up to: 3.12.2"]), ["elementor 3.12.1"]),
            "both, once": (dict(headers=["Requires Plugins: elementor", "Elementor tested up to: 3.12.1"]), ["elementor 3.12.1"]),
            "install link": (dict(code="$u = 'update.php?action=install-plugin&plugin=elementor';"), ["elementor "]),
        }
        for name, (plugin, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.needed(**plugin), expected)

    def test_optional_integrations_do_not_install_anything(self):
        # learnpress, wpforms-lite and email-subscribers look like this and run without these plugins.
        self.assertEqual(self.needed(
            headers=["WC tested up to: 8.0.2"],
            code="if ( ! did_action( 'elementor/loaded' ) ) { return; } if ( class_exists( 'WooCommerce' ) ) {}",
            other="$u = 'update.php?action=install-plugin&plugin=updraftplus';"), [])

    def test_plugin_does_not_require_itself(self):
        self.assertEqual(self.needed(code="$u = 'update.php?action=install-plugin&plugin=demo';"), [])


class ResolveRequiredPluginsTest(RequiredPluginCase):
    def setUp(self):
        super().setUp()
        make_plugin_zip(self.target, "demo", ["Elementor tested up to: 3.12.1"])

    def test_local_zip_is_used_without_asking_from_every_folder(self):
        # The path is the one inside the web container, where init.sh installs it.
        for path, expected in (
            (self.plugins / "required/elementor.3.5.0.zip", "./_plugins/required/elementor.3.5.0.zip"),
            (self.plugins / "elementor.zip", "./_plugins/elementor.zip"),
            (self.preferred / "elementor.zip", "/plugin-zips/elementor.zip"),
        ):
            with self.subTest(path=path.name):
                make_plugin_zip(path, "elementor", ["Version: 3.5.0"])
                self.assertEqual(self.resolved(), [{"Slug": "elementor", "Path": expected}])

    def test_similar_names_are_not_the_required_plugin(self):
        make_plugin_zip(self.plugins / "elementor-pro.zip", "elementor-pro")
        make_plugin_zip(self.plugins / "elementor.zip", "elementor", folder="something-else")
        self.assertNotEqual(self.result().returncode, 0)

    def test_version_the_addon_was_tested_with_wins(self):
        # A much newer Elementor can break an old add-on, so the version matters more than the plain name.
        make_plugin_zip(self.plugins / "elementor.zip", "elementor", ["Version: 3.20.0"])
        make_plugin_zip(self.plugins / "elementor.3.12.1.zip", "elementor", ["Version: 3.12.1"])
        self.assertEqual(self.resolved()[0]["Path"], "./_plugins/elementor.3.12.1.zip")
        self.assertEqual(self.resolved("elementor")[0]["Path"], "./_plugins/elementor.zip")

    def test_several_other_versions_ask(self):
        make_plugin_zip(self.plugins / "elementor.3.5.zip", "elementor", ["Version: 3.5"])
        make_plugin_zip(self.plugins / "elementor.3.6.zip", "elementor", ["Version: 3.6"])
        self.assertEqual(self.resolved(answers=["2"])[0]["Path"], "./_plugins/elementor.3.6.zip")
        self.assertNotEqual(self.result().returncode, 0)

    def test_plugin_zip_dir_inside_the_plugins_folder_does_not_count_a_zip_twice(self):
        # PLUGIN_ZIP_DIR may be a folder that is searched anyway; one ZIP must not look like several versions to choose from.
        for folder in (self.plugins, self.plugins / "required"):
            for typed in (folder, f"{folder}\\", str(folder).upper()):
                with self.subTest(folder=folder.name, typed=str(typed)[-12:]):
                    make_plugin_zip(folder / "woocommerce.3.0.zip", "woocommerce", ["Version: 3.0"])
                    result = self.json_ps(
                        LOAD + "ConvertTo-Json -Compress -InputObject @(Resolve-PhuzzRequiredPlugins -ScriptRoot $Root"
                        " -PluginZipDirectory $env:PROBE_DIRECTORY -DependsOn woocommerce -NoPrompt)", DIRECTORY=str(typed))
                    self.assertEqual(result, [{"Slug": "woocommerce", "Path": "/plugin-zips/woocommerce.3.0.zip"}])
                    (folder / "woocommerce.3.0.zip").unlink()

    def test_explicit_version_is_never_replaced_by_another(self):
        make_plugin_zip(self.plugins / "elementor.zip", "elementor", ["Version: 3.20.0"])
        make_plugin_zip(self.plugins / "elementor.3.5.0.zip", "elementor", ["Version: 3.5.0"])
        self.assertEqual(self.resolved("elementor.3.5.0")[0]["Path"], "./_plugins/elementor.3.5.0.zip")
        result = self.result("elementor.3.9.9")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("3.9.9", result.stderr)

    def test_none_and_run_without_it_install_nothing(self):
        self.assertEqual(self.resolved("none"), [])
        self.assertEqual(self.resolved(answers=["2"]), [])

    def test_several_names_are_accepted(self):
        make_plugin_zip(self.plugins / "elementor.zip", "elementor")
        make_plugin_zip(self.plugins / "woocommerce.zip", "woocommerce")
        self.assertEqual([item["Slug"] for item in self.resolved("elementor, woocommerce")], ["elementor", "woocommerce"])

    def test_stop_and_non_interactive_end_with_an_error_the_batch_can_list(self):
        body = ("try { Resolve-PhuzzRequiredPlugins -ScriptRoot $Root -PluginZip (Join-Path $Root 'web/applications/wordpress/_plugins/demo.zip')"
                " | Out-Null } catch { @{ Data = $_.Exception.Data['PhuzzRequiredPlugin']; Message = $_.Exception.Message } | ConvertTo-Json -Compress }")
        for answers in ([], ["3"]):
            with self.subTest(answers=answers):
                error = self.json_ps(LOAD + body, answers)
                self.assertEqual(error["Data"], "elementor")
                self.assertIn("-DependsOn none", error["Message"])

    def web(self, *headers):
        make_plugin_zip(self.root / "remote.zip", "elementor", headers)
        return ("function Invoke-WebRequest { param($Uri, $OutFile) Add-Content (Join-Path $Root 'urls.txt') $Uri;"
                " Copy-Item (Join-Path $Root 'remote.zip') $OutFile }\n")

    def test_download_only_after_a_yes_and_outside_the_batch_folder(self):
        # -AllPlugins and the menu take every ZIP directly in _plugins as a plugin to fuzz.
        web, urls = self.web("Version: 3.12.1"), self.root / "urls.txt"
        self.assertNotEqual(self.result(before=web).returncode, 0)
        self.assertFalse(urls.exists())
        self.assertEqual(self.resolved(before=web, answers=["1"]),
                         [{"Slug": "elementor", "Path": "./_plugins/required/elementor.3.12.1.zip"}])
        self.assertEqual(urls.read_text().split(), ["https://downloads.wordpress.org/plugin/elementor.3.12.1.zip"])
        self.assertEqual([path.name for path in self.plugins.glob("*.zip")], ["demo.zip"])

    def test_download_without_a_known_version_takes_the_latest(self):
        self.resolved("elementor", before=self.web(), answers=["1"])
        self.assertEqual((self.root / "urls.txt").read_text().split(), ["https://downloads.wordpress.org/plugin/elementor.zip"])

    def test_download_that_needs_newer_wordpress_is_not_kept(self):
        # A kept ZIP would be picked up, and refused, on every later run.
        result = self.result(before=self.web("Requires at least: 6.6"), answers=["1"])
        self.assertNotEqual(result.returncode, 0)
        for text in ("6.6", "6.1.1", "-DependsOn elementor.<version>"):
            self.assertIn(text, " ".join(result.stderr.split()))
        self.assertEqual(list((self.plugins / "required").iterdir()), [])

    def test_local_zip_that_needs_newer_wordpress_is_skipped_with_a_note(self):
        make_plugin_zip(self.plugins / "elementor.zip", "elementor", ["Requires at least: 6.6"])
        result = self.result()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("elementor.zip", result.stdout)
        self.assertIn("6.6", result.stdout)

    def test_unreadable_target_keeps_the_old_behaviour(self):
        self.target.write_text("not a zip")
        self.assertEqual(self.resolved(), [])


class StartWithRequiredPluginTest(theme_tests.ThemeCase):
    def override(self, plugins):
        return self.run_ps(
            "$pluginZipDir = ''; $fuzzerService = 'fuzzer-wordpress-plugin'; $env:TEMP = $Root\n"
            + theme_tests.runner_function("New-PluginOverrideFile", "Assert-PathExists")
            + "$list = @((ConvertFrom-Json -InputObject $env:PROBE_PLUGINS) | ForEach-Object { $_ })\n"
            "Get-Content (New-PluginOverrideFile -PluginSlug demo -BootstrapConfigSlug x -RequiredPlugins $list)", PLUGINS=json.dumps(plugins))

    def test_override_passes_the_zips_to_the_web_container(self):
        result = self.override([{"Slug": "elementor", "Path": "./_plugins/elementor (1).zip"}, {"Slug": "woocommerce", "Path": "/plugin-zips/woocommerce.zip"}])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('WP_REQUIRED_PLUGIN_ZIPS: "./_plugins/elementor (1).zip|/plugin-zips/woocommerce.zip"', result.stdout)
        self.assertNotIn("WP_REQUIRED_PLUGIN_ZIPS", self.override([]).stdout)

    def test_start_stops_when_a_required_plugin_is_not_active(self):
        # Otherwise the run looks fine but misses the hooks this feature is for.
        body = (
            "$webUrl = ''\n"
            + theme_tests.runner_function("Start-WordPressWithTheme", "Wait-ForWebReady")
            + """
function New-PluginOverrideFile { }
function Invoke-Compose { }
function Wait-ForWebReady { if ($env:PROBE_WEB -eq 'down') { throw 'Timed out waiting for web' } }
function Get-PhuzzPluginStartState { param($ComposeArgs, $PluginSlug, $RequiredPlugins)
  [pscustomobject]@{ Active = $true; Theme = ''; Message = ''; Mentions = ''; InactiveRequired = @($RequiredPlugins | Where-Object { $_ -eq 'elementor' }) } }
Start-WordPressWithTheme -ScriptRoot $Root -PluginSlug demo -Theme '' -ComposeArgs @() -TimeoutSeconds 1 -OverrideParameters @{ RequiredPlugins = @([pscustomobject]@{ Slug = $env:PROBE_SLUG; Path = 'x' }) }
""")
        result = self.run_ps(body, SLUG="elementor")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("elementor", result.stderr)
        self.assertEqual(self.run_ps(body, SLUG="woocommerce").returncode, 0)
        down = self.run_ps(body, SLUG="elementor", WEB="down")
        self.assertIn("Timed out waiting for web", down.stderr)

    def test_container_check_reports_only_the_inactive_required_plugins(self):
        site = self.root / "site"
        (site / "wp-content/plugins/demo").mkdir(parents=True)
        (site / "wp-cli.phar").write_text(
            '#!/bin/bash\ncase "$1 $2 $3" in "plugin is-active elementor") exit 1;; "plugin is-active "*) exit 0;; esac\n', newline="\n")
        (site / "wp-cli.phar").chmod(0o755)
        state = self.json_ps(
            theme_tests.fake_docker(self.root)
            + "Get-PhuzzPluginStartState -ComposeArgs $compose -PluginSlug demo -RequiredPlugins woocommerce, elementor | ConvertTo-Json -Compress")
        self.assertEqual(state["InactiveRequired"], ["elementor"])
        self.assertTrue(state["Active"])


class InitScriptTest(theme_tests.InitScriptTest):
    def test_required_plugins_are_installed_before_the_target(self):
        lines = self.install_script(WP_REQUIRED_PLUGIN_ZIPS="./_plugins/elementor (1).zip|/plugin-zips/woocommerce.zip")
        self.assertEqual([line for line in lines if "plugin install" in line][-3:], [
            './wp-cli.phar plugin install "./_plugins/elementor (1).zip" --activate',
            './wp-cli.phar plugin install "/plugin-zips/woocommerce.zip" --activate',
            './wp-cli.phar plugin install "./_plugins/demo.zip" --activate',
        ])


class CommandLineTest(unittest.TestCase):
    def dry_run(self, *arguments):
        return subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-Command", f"& '{CODE_DIR / 'phuzz.ps1'}' -DryRun {' '.join(arguments)}"],
            capture_output=True, text=True, timeout=60)

    def test_list_reaches_the_runner_as_one_value(self):
        for typed in ("elementor,woocommerce", "'elementor,woocommerce'"):
            with self.subTest(typed=typed):
                result = self.dry_run("-PluginSlug demo -DependsOn", typed)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("-DependsOn elementor,woocommerce", result.stdout)

    def test_one_list_is_not_applied_to_a_whole_batch(self):
        self.assertNotEqual(self.dry_run("-AllPlugins -DependsOn elementor").returncode, 0)


if __name__ == "__main__":
    unittest.main()
