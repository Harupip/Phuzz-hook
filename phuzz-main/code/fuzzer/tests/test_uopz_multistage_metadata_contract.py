from __future__ import annotations

import json
import os
import subprocess
import re
import unittest
from pathlib import Path


UOPZ_HOOK_FILE = (
    Path(__file__).resolve().parents[2]
    / "web"
    / "instrumentation"
    / "hook_coverage"
    / "uopz_hook_wp.php"
)


class UopzMultistageMetadataContractTests(unittest.TestCase):
    def test_uopz_runtime_declares_callback_stack_helpers(self) -> None:
        source = UOPZ_HOOK_FILE.read_text(encoding="utf-8")

        self.assertIn("$GLOBALS['__hookphuzz_callback_stack'] = [];", source)
        self.assertIn("function __uopz_current_parent_callback_metadata(): ?array", source)
        self.assertIn("function __uopz_push_callback_stack(", source)
        self.assertIn("function __uopz_pop_callback_stack(): void", source)

    def test_registered_callback_records_multistage_metadata(self) -> None:
        source = UOPZ_HOOK_FILE.read_text(encoding="utf-8")

        register_body = re.search(
            r"function __uopz_register_callback\([\s\S]+?\n}\n\nfunction __uopz_unregister_callback",
            source,
        )
        self.assertIsNotNone(register_body)
        body = register_body.group(0)

        self.assertIn("'registered_inside_callback' =>", body)
        self.assertIn("'parent_callback' =>", body)
        self.assertIn("'hook_level' =>", body)
        self.assertIn("'parent_hook_name' =>", body)
        self.assertIn("'parent_callback_id' =>", body)
        self.assertIn("'parent_callback_repr' =>", body)
        self.assertIn("'registration_stack_depth' =>", body)

    def test_actual_invocation_pushes_and_pops_callback_stack(self) -> None:
        source = UOPZ_HOOK_FILE.read_text(encoding="utf-8")

        invocation_body = re.search(
            r"function __uopz_record_actual_callback_invocation\([\s\S]+?\n}\n\n// Duyet",
            source,
        )
        self.assertIsNotNone(invocation_body)
        body = invocation_body.group(0)

        self.assertIn("__uopz_push_callback_stack(", body)
        self.assertIn("try {", body)
        self.assertIn("__uopz_pop_callback_stack();", body)
        self.assertIn("finally {", body)

    def test_rest_get_param_hook_uses_existing_retry_capable_method_installer(self) -> None:
        source = UOPZ_HOOK_FILE.read_text(encoding="utf-8")

        self.assertIn(
            "__uopz_try_hook_method('WP_REST_Request', 'get_param', function (...$args)",
            source,
        )
        self.assertIn("__uopz_record_rest_parameter('WP_REST_Request::get_param', $args[0]);", source)
        self.assertIn(
            "__uopz_try_hook_method('WP_REST_Request', 'get_parameter_order', function ()",
            source,
        )
        self.assertIn("'rest_parameter_events'", source)

    @unittest.skipUnless(os.environ.get("HOOKPHUZZ_REQUEST_TEST_CONTAINER"), "needs the web container")
    def test_rest_isset_and_null_coalesce_are_recorded_by_real_wordpress_requests(self) -> None:
        # PHP itself calls offsetExists() here and uopz hooks only see calls written in code,
        # so only running the hooks proves that the key is recorded.
        source = UOPZ_HOOK_FILE.read_text(encoding="utf-8")
        helpers = source[source.index("function __uopz_try_hook_method("):
                         source.index("// Day la diem cai dat chinh.")]
        first = source.index("$installResults[] = __uopz_try_hook_method('WP_REST_Request', 'get_param'")
        hooks = source[first:source.index("$installResults[] = __uopz_try_hook_function('remove_filter'", first)]
        script = """<?php
function apply_filters($name, $value) { return $value; }
function __is_target_app_code(): bool { return true; }
function __uopz_record_install_failure($reason): void { throw new RuntimeException($reason); }
require '/var/www/html/wp-includes/rest-api/class-wp-rest-request.php';
""" + helpers + hooks + """
$r = new WP_REST_Request('POST', '/x');
$r->set_body_params(['sent' => '1']);
$events = [];
foreach ([
    'isset' => function () use ($r) { return isset($r['k']); },
    'empty' => function () use ($r) { return empty($r['k']); },
    'coalesce' => function () use ($r) { return $r['k'] ?? ''; },
    'coalesce_sent' => function () use ($r) { return $r['sent'] ?? ''; },
    'read' => function () use ($r) { return $r['k']; },
    'all' => function () use ($r) { return $r->get_params(); },
] as $name => $access) {
    $GLOBALS['__uopz_request'] = ['rest_parameter_events' => []];
    $access();
    $events[$name] = array_map(function ($event) {
        return str_replace('WP_REST_Request::', '', $event['accessor']) . ' ' . $event['name'];
    }, $GLOBALS['__uopz_request']['rest_parameter_events']);
}
echo "\n", json_encode($events);
"""
        result = subprocess.run(
            ["docker", "exec", "-i", os.environ["HOOKPHUZZ_REQUEST_TEST_CONTAINER"],
             "php", "-d", "auto_prepend_file=", "-d", "display_errors=stderr"],
            input=script, capture_output=True, text=True, encoding="utf-8", timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout.strip().splitlines()[-1]), {
            "isset": ["offsetExists k"],
            "empty": ["offsetExists k"],
            "coalesce": ["offsetExists k"],
            "coalesce_sent": ["offsetExists sent", "get_param sent"],
            "read": ["get_param k"],
            "all": [],
        })

    def test_zend_artifact_declares_complete_target_and_event_buffer_contract(self) -> None:
        source = (
            Path(__file__).resolve().parents[1]
            / "zend_discovery"
            / "extension"
            / "hookphuzz_opcode.c"
        ).read_text(encoding="utf-8")

        self.assertIn('add_assoc_zval(document, "target_loading"', source)
        self.assertIn('add_assoc_long(&document, "event_capacity"', source)
        self.assertIn('add_assoc_long(&document, "dropped_event_count"', source)


if __name__ == "__main__":
    unittest.main()
