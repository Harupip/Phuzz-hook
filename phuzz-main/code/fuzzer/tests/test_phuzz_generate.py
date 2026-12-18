from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

FUZZER_DIR = Path(__file__).resolve().parents[1]
if str(FUZZER_DIR) not in sys.path:
    sys.path.insert(0, str(FUZZER_DIR))

from config_comparison import phuzz_generate


class PhuzzGenerateTests(unittest.TestCase):
    """PHUZZ's own script must give usable configs for the ZIP of the run, on Windows too.

    A half-generated folder would be reported as hooks PHUZZ old does not have, so failures leave no folder.
    """

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.output = self.root / "generated"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _zip(self, source: str) -> Path:
        path = self.root / "demo.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("demo/demo.php", source)
        return path

    def _configs(self) -> dict[str, dict]:
        return {path.name: json.loads(path.read_text(encoding="utf-8"))
                for path in self.output.glob("fuzzer-config.*.json")}

    def _handlers(self) -> dict[str, str]:
        return json.loads((self.output / "handlers.json").read_text(encoding="utf-8"))

    def test_priv_and_nopriv_hooks_of_a_plugin_with_non_ansi_source(self) -> None:
        # U+200B is what broke cookie-notice: the script's analysis dump is written with the locale encoding.
        count = phuzz_generate.generate(self._zip(
            "<?php // \u200b\nadd_action('wp_ajax_save', 'save_cb'); add_action('wp_ajax_nopriv_save', 'save_cb');\n"
            "function save_cb() { // \u200b\n echo $_POST['title'] . $_GET['id']; }"), self.output)

        self.assertEqual(count, 2)
        configs = self._configs()
        self.assertEqual(set(configs), {"fuzzer-config.save.json", "fuzzer-config.nopriv_save.json"})
        config = configs["fuzzer-config.nopriv_save.json"]
        self.assertEqual(config["query_params"]["data"],
                         [{"name": "action", "value": "save"}, {"name": "id", "value": "fuzz"}])
        self.assertEqual(config["body_params"]["fuzz"], ["title"])

    def test_names_windows_forbids_keep_the_real_action(self) -> None:
        # theme-editor ("Class::method" callback) and wpforms-lite ("{$this->slug}" hook) stopped the original script.
        count = phuzz_generate.generate(self._zip(
            "<?php add_action('wp_ajax_x_{$this->slug}', 'Demo::save_cb');\n"
            "function save_cb() { echo $_POST['title']; }"), self.output)

        self.assertEqual(count, 1)
        (name, config), = self._configs().items()
        self.assertEqual(name, "fuzzer-config.x_{$this-_slug}.json")
        self.assertEqual(config["query_params"]["data"][0]["value"], "x_{$this->slug}")

    def test_one_hook_with_two_callbacks_keeps_both_configs(self) -> None:
        # The report excludes a hook declared twice and says so; dropping one copy here would hide that.
        count = phuzz_generate.generate(self._zip(
            "<?php add_action('wp_ajax_save', 'first_cb'); add_action('wp_ajax_save', 'second_cb');\n"
            "function first_cb() { echo $_POST['one']; }\nfunction second_cb() { echo $_POST['two']; }"), self.output)

        self.assertEqual(count, 2)
        configs = self._configs()
        self.assertEqual(set(configs), {"fuzzer-config.save.json", "fuzzer-config.save.2.json"})
        self.assertEqual({config["body_params"]["fuzz"][0] for config in configs.values()}, {"one", "two"})

    def test_handlers_json_keeps_function_of_each_config(self) -> None:
        """Static primary (spec 2026-12-18 section 2) needs the function PHUZZ took as each config's handler.

        vendor/01-analyze-plugin.py:330 writes configs/<zip>/<safe_filename(hook_func)>/fuzzer-config.<hook>.json:
        the hook_func folder is the config's direct parent, and its name is the function with Windows-forbidden
        characters turned into "_" ("Demo::b" -> "Demo__b").
        """
        count = phuzz_generate.generate(self._zip(
            "<?php add_action('wp_ajax_x', 'first_cb'); add_action('wp_ajax_x', 'Demo::b');\n"
            "function first_cb() { echo $_POST['one']; }\n"
            "class Demo { static function b() { echo $_POST['two']; } }"), self.output)

        self.assertEqual(count, 2)
        handlers = self._handlers()
        self.assertEqual(set(handlers), set(self._configs()))
        by_param = {self._configs()[name]["body_params"]["fuzz"][0]: func for name, func in handlers.items()}
        self.assertEqual(by_param, {"one": "first_cb", "two": "Demo__b"})

    def test_names_that_become_one_file_name_keep_every_config(self) -> None:
        # Distinct names can share a file name: "A::cb" and "A__cb" once cleaned, and hooks differing only by
        # case on Windows. Overwriting one hides a hook or a duplicate registration from the comparison.
        cases = {
            "callbacks": ("add_action('wp_ajax_save', 'A::cb'); add_action('wp_ajax_save', 'A__cb');\n"
                          "class A { static function cb() { echo $_POST['one']; } }\n"
                          "function A__cb() { echo $_POST['two']; }", {("save", "one"), ("save", "two")}),
            "hooks": ("add_action('wp_ajax_x<', 'cb'); add_action('wp_ajax_x>', 'cb');\n"
                      "function cb() { echo $_POST['one']; }", {("x<", "one"), ("x>", "one")}),
            "case": ("add_action('wp_ajax_save', 'cb'); add_action('wp_ajax_Save', 'cb');\n"
                     "function cb() { echo $_POST['one']; }", {("save", "one"), ("Save", "one")}),
        }
        for name, (source, expected) in cases.items():
            with self.subTest(name):
                self.output = self.root / f"generated-{name}"
                self.assertEqual(phuzz_generate.generate(self._zip(f"<?php {source}"), self.output), 2)
                self.assertEqual({(config["query_params"]["data"][0]["value"], config["body_params"]["fuzz"][0])
                                  for config in self._configs().values()}, expected)

    def test_copy_failure_halfway_leaves_no_folder(self) -> None:
        # The prompt treats an existing folder as a finished generation, so a half-copied one would be compared.
        archive = self._zip("<?php add_action('wp_ajax_a', 'cb'); add_action('wp_ajax_b', 'cb');\n"
                            "function cb() { echo $_POST['one']; }")
        real_copy, copied = phuzz_generate.shutil.copyfile, []

        def fail_on_second_config(source, target):
            if Path(source).name.startswith("fuzzer-config."):
                if copied:
                    raise OSError("disk full")
                copied.append(target)
            return real_copy(source, target)

        with patch.object(phuzz_generate.shutil, "copyfile", side_effect=fail_on_second_config), \
                self.assertRaisesRegex(phuzz_generate.GenerationError, "disk full"):
            phuzz_generate.generate(archive, self.output)
        self.assertEqual(len(copied), 1)
        self.assertEqual([path.name for path in self.root.iterdir()], ["demo.zip"])

    def test_folders_of_another_call_are_never_removed(self) -> None:
        # A second call for the same output may fail or succeed, but may only clean up what it created itself.
        archive = self._zip("<?php add_action('wp_ajax_a', 'cb');\nfunction cb() { echo $_POST['one']; }")
        other_staging = self.root / "generated.partial"
        other_staging.mkdir()
        (other_staging / "marker").touch()
        self.assertEqual(phuzz_generate.generate(archive, self.output), 1)
        self.assertTrue((other_staging / "marker").exists())

        (self.output / "marker").touch()
        with self.assertRaises(phuzz_generate.GenerationError):
            phuzz_generate.generate(archive, self.output)
        self.assertEqual({path.name for path in self.output.iterdir()}, {"fuzzer-config.a.json", "handlers.json", "marker"})
        self.assertEqual({path.name for path in self.root.iterdir()}, {"demo.zip", "generated", "generated.partial"})

    def test_staging_folder_that_already_exists_is_kept(self) -> None:
        archive = self._zip("<?php add_action('wp_ajax_a', 'cb');\nfunction cb() { echo $_POST['one']; }")
        taken = self.root / "generated.partial-taken"
        taken.mkdir()
        (taken / "marker").touch()
        with patch.object(phuzz_generate, "_staging_dir", return_value=taken), \
                self.assertRaises(phuzz_generate.GenerationError):
            phuzz_generate.generate(archive, self.output)
        self.assertTrue((taken / "marker").exists())
        self.assertFalse(self.output.exists())

    def test_same_zip_gives_the_same_configs_every_time(self) -> None:
        # The script shares one param list between a callback's hooks, so which copy loses its nonce from `fuzz`
        # follows set order. Without a fixed hash seed the diff of one ZIP would change between runs.
        hooks = "".join(f"add_action('wp_ajax_h{i}', 'cb'); " for i in range(6))
        archive = self._zip(f"<?php {hooks}\nfunction cb() {{ echo $_POST['nonce'] . $_POST['nonce_b'] . $_POST['id']; }}")
        results = []
        for index in range(4):
            self.output = self.root / f"generated-{index}"
            phuzz_generate.generate(archive, self.output)
            results.append(self._configs())
        self.assertTrue(all(result == results[0] for result in results))

    def test_plugin_without_ajax_params_is_empty_not_an_error(self) -> None:
        self.assertEqual(phuzz_generate.generate(self._zip("<?php echo 1;"), self.output), 0)
        self.assertEqual(list(self.output.glob("fuzzer-config.*.json")), [])
        self.assertEqual(self._handlers(), {})

    def test_broken_zip_and_timeout_leave_no_folder(self) -> None:
        broken = self.root / "broken.zip"
        broken.write_text("not a zip")
        with self.assertRaisesRegex(phuzz_generate.GenerationError, "not a zip file"):
            phuzz_generate.generate(broken, self.output)
        self.assertFalse(self.output.exists())
        with patch.object(phuzz_generate.subprocess, "run", side_effect=subprocess.TimeoutExpired("x", 5)), \
                self.assertRaisesRegex(phuzz_generate.GenerationError, "5 seconds"):
            phuzz_generate.generate(self._zip("<?php"), self.output, timeout=5)
        self.assertFalse(self.output.exists())

    def test_cli_reports_count_and_failure(self) -> None:
        archive = self._zip("<?php add_action('wp_ajax_save', 'cb');\nfunction cb() { echo $_POST['a']; }")
        for zip_path, code, text in ((archive, 0, "1 configs"), (self.root / "missing.zip", 1, "failed")):
            with self.subTest(zip=zip_path.name):
                result = subprocess.run(
                    [sys.executable, "-m", "fuzzer.config_comparison.phuzz_generate", "--zip", str(zip_path),
                     "--output", str(self.root / zip_path.stem)],
                    cwd=FUZZER_DIR.parent, capture_output=True, text=True, timeout=60)
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertIn(text, result.stdout)


if __name__ == "__main__":
    unittest.main()
