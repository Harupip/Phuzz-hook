from __future__ import annotations

import copy
import hashlib
import importlib
import json
import sys
import tempfile
import unittest
import base64
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

FUZZER_DIR = Path(__file__).resolve().parents[1]
if str(FUZZER_DIR) not in sys.path:
    sys.path.insert(0, str(FUZZER_DIR))

from tests.test_request_artifact_compaction import CompactPhpProducerTests, static_heavy_request


def referenced_request():
    descriptor = {"callback_id": "child", "hook_name": "wp_ajax_child", "callback_repr": "child_handler",
                  "registered_inside_callback": True, "parent_callback_id": "parent", "hook_level": 2,
                  "argument_definitions": {"limit": {"default": 18446744073709551617}}}
    raw = json.dumps(descriptor, separators=(",", ":"))
    digest = hashlib.sha256(raw.encode()).hexdigest()
    request = {"schema_version": "uopz-request-v5", "request_id": "r1", "hook_coverage": {
        "registered_callbacks": {"child": {"descriptor_hash": digest, "status": "registered_only"}},
        "executed_callbacks": {}}}
    return request, digest, raw, descriptor


class DescriptorReaderTests(unittest.TestCase):
    def codec(self):
        self.assertTrue((FUZZER_DIR / "artifacts/request_artifacts.py").exists(),
                        "shared descriptor reader has not been implemented")
        return importlib.import_module("artifacts.request_artifacts")

    def test_v6_restores_common_request_fields_and_descriptor_defaults(self):
        request, _, _, callback = referenced_request()
        callback.update(is_active=True, status='registered_only', removed_at=None, removed_from=None)
        record = {'callback': callback, 'request_fields': ['request_id', 'endpoint', 'input_signature']}
        raw = json.dumps(record, separators=(',', ':'))
        digest = hashlib.sha256(raw.encode()).hexdigest()
        request.update(schema_version='uopz-request-v6', endpoint='ADMIN_AJAX:child', input_signature='signature')
        request['hook_coverage']['registered_callbacks']['child'] = {'descriptor_hash': digest, 'status': 'covered'}
        actual = self.codec().expand_request_artifact(request, descriptor_jsons={digest: raw})
        self.assertEqual(actual['schema_version'], 'uopz-request-v4')
        self.assertEqual(actual['hook_coverage']['registered_callbacks']['child'],
                         {**callback, 'status': 'covered', 'request_id': 'r1',
                          'endpoint': 'ADMIN_AJAX:child', 'input_signature': 'signature'})
        for field in ('request_id', 'endpoint', 'input_signature'):
            bad = copy.deepcopy(request)
            del bad[field]
            with self.subTest(missing=field), self.assertRaisesRegex(ValueError, 'REQUEST_DESCRIPTOR'):
                self.codec().expand_request_artifact(bad, descriptor_jsons={digest: raw})
        bad = copy.deepcopy(request)
        bad['hook_coverage']['registered_callbacks']['child']['endpoint'] = 'different'
        with self.assertRaisesRegex(ValueError, 'REQUEST_DESCRIPTOR'):
            self.codec().expand_request_artifact(bad, descriptor_jsons={digest: raw})

    def test_expands_typed_descriptors_without_mutating_request_or_leaking_status(self):
        codec = self.codec()
        request, digest, raw, descriptor = referenced_request()
        original = copy.deepcopy(request)
        result = codec.expand_request_artifact(request, descriptor_jsons={digest: raw})
        self.assertEqual(result["schema_version"], "uopz-request-v4")
        self.assertEqual(result["hook_coverage"]["registered_callbacks"]["child"],
                         {**descriptor, "status": "registered_only"})
        request["hook_coverage"]["registered_callbacks"]["child"]["status"] = "covered"
        other = codec.expand_request_artifact(request, descriptor_jsons={digest: raw})
        self.assertEqual(result["hook_coverage"]["registered_callbacks"]["child"]["status"], "registered_only")
        self.assertEqual(other["hook_coverage"]["registered_callbacks"]["child"]["status"], "covered")
        self.assertEqual(original["schema_version"], "uopz-request-v5")

    def test_missing_corrupt_traversal_and_wrong_identity_fail_closed(self):
        codec = self.codec()
        request, digest, raw, _ = referenced_request()
        for descriptors in ({}, {digest: raw + " "}, {digest: "{}"}):
            with self.subTest(descriptors=descriptors), self.assertRaisesRegex(ValueError, "REQUEST_DESCRIPTOR"):
                codec.expand_request_artifact(request, descriptor_jsons=descriptors)
        request["hook_coverage"]["registered_callbacks"]["child"]["descriptor_hash"] = "../secret"
        with self.assertRaisesRegex(ValueError, "REQUEST_DESCRIPTOR"):
            codec.expand_request_artifact(request, descriptor_jsons={})
        request, digest, raw, _ = referenced_request()
        request["hook_coverage"]["registered_callbacks"]["other"] = request["hook_coverage"]["registered_callbacks"].pop("child")
        with self.assertRaisesRegex(ValueError, "REQUEST_DESCRIPTOR"):
            codec.expand_request_artifact(request, descriptor_jsons={digest: raw})

    def test_filesystem_loader_and_legacy_payloads(self):
        codec = self.codec()
        request, digest, raw, _ = referenced_request()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requests").mkdir()
            (root / "callback-descriptors").mkdir()
            (root / "callback-descriptors" / f"{digest}.json").write_text(raw, encoding="utf-8")
            path = root / "requests/r1.json"
            path.write_text(json.dumps(request), encoding="utf-8")
            self.assertEqual(codec.load_request_artifact_file(path),
                             codec.expand_request_artifact(request, descriptor_jsons={digest: raw}))
            legacy = {"schema_version": "uopz-request-v3", "hook_coverage": {}}
            path.write_text(json.dumps(legacy), encoding="utf-8")
            self.assertEqual(codec.load_request_artifact_file(path), legacy)

    def test_empty_php_callback_maps_are_supported(self):
        request, digest, raw, _ = referenced_request()
        request["hook_coverage"]["executed_callbacks"] = []
        actual = self.codec().expand_request_artifact(request, descriptor_jsons={digest: raw})
        self.assertEqual(actual["hook_coverage"]["executed_callbacks"], [])

    def test_scoring_and_bootstrap_read_shared_descriptors_from_disk(self):
        from hook_energy.bootstrap_entry_discovery import _registry_from_request_artifacts
        from hook_guidance.coverage.collector import HookCollector
        request, digest, raw, descriptor = referenced_request()
        request["blindspot_callback_ids"] = ["child"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requests").mkdir()
            (root / "callback-descriptors").mkdir()
            (root / "callback-descriptors" / f"{digest}.json").write_text(raw, encoding="utf-8")
            path = root / "requests/r1.json"
            path.write_text(json.dumps(request), encoding="utf-8")
            loaded = HookCollector().read_request_file(str(path))
            self.assertEqual(loaded["hook_coverage"]["registered_callbacks"]["child"]["callback_repr"],
                             descriptor["callback_repr"])
            registry = _registry_from_request_artifacts(root)
            self.assertEqual(registry["data"]["registered_callbacks"]["child"]["callback_repr"], "child_handler")

    def test_production_scoring_tracker_resolves_and_rejects_missing_descriptors(self):
        from hook_guidance.integration.integration import HookEnergyTracker
        request, digest, raw, _ = referenced_request()
        request['request_params'] = {'headers': {'X-Fuzzer-Covid': 'cov-1'}}
        request['hook_coverage']['executed_callbacks'] = {
            'child': {'descriptor_hash': digest, 'executed_count': 1}}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'requests').mkdir()
            path = root / 'requests/r1.json'
            path.write_text(json.dumps(request), encoding='utf-8')
            tracker = HookEnergyTracker(str(root / 'requests'))
            with self.assertRaisesRegex(ValueError, 'REQUEST_DESCRIPTOR_MISSING'):
                tracker.consume_candidate('cov-1')
            self.assertNotIn('child', tracker.state.callbacks)
            (root / 'callback-descriptors').mkdir()
            (root / 'callback-descriptors' / f'{digest}.json').write_text(raw, encoding='utf-8')
            report = tracker.consume_candidate('cov-1')
            self.assertIsNotNone(report)
            self.assertEqual(tracker.state.callbacks['child'].hook_name, 'wp_ajax_child')
            self.assertEqual(tracker.state.callbacks['child'].callback_identity, 'child_handler')


class DescriptorProducerTests(CompactPhpProducerTests):
    def test_common_context_and_default_values_are_not_repeated_per_callback(self):
        payload = static_heavy_request()
        payload.update(endpoint='ADMIN_AJAX:parent', input_signature='request-signature')
        for entry in payload['hook_coverage']['registered_callbacks'].values():
            entry.update(request_id=payload['request_id'], endpoint=payload['endpoint'],
                         input_signature=payload['input_signature'], is_active=True,
                         status='registered_only', removed_at=None, removed_from=None)
        # An actual per-callback difference must remain inline, including its original type.
        payload['hook_coverage']['registered_callbacks']['child'].update(endpoint='different-context', is_active=1)
        encoded = base64.b64encode(json.dumps(payload).encode()).decode()
        result, _ = self.php(
            "$dir = sys_get_temp_dir() . '/phuzz-context-' . bin2hex(random_bytes(8));\n"
            f"$payload = json_decode(base64_decode('{encoded}'), true);\n"
            "$packed = __uopz_externalize_callbacks($payload, $dir); $descriptors = [];\n"
            "foreach (glob($dir . '/*.json') as $p) { $descriptors[basename($p,'.json')] = file_get_contents($p); unlink($p); }\n"
            "rmdir($dir); echo json_encode(['packed'=>$packed,'descriptors'=>$descriptors]);"
        )
        packed = result['packed']
        self.assertEqual(packed['schema_version'], 'uopz-request-v6')
        for callback_id, state in packed['hook_coverage']['registered_callbacks'].items():
            self.assertNotIn('request_id', state)
            self.assertNotIn('input_signature', state)
            self.assertNotIn('removed_at', state)
            self.assertNotIn('removed_from', state)
            self.assertNotIn('status', state)
            if callback_id != 'child':
                self.assertNotIn('endpoint', state)
                self.assertNotIn('is_active', state)
        child = packed['hook_coverage']['registered_callbacks']['child']
        self.assertEqual(child['endpoint'], 'different-context')
        self.assertEqual(type(child['is_active']), int)
        self.assertEqual(DescriptorReaderTests().codec().expand_request_artifact(
            packed, descriptor_jsons=result['descriptors']), payload)

    def test_php_transports_read_actual_shared_files_without_numeric_loss(self):
        for schema in ('uopz-request-v5', 'uopz-request-v6'):
            with self.subTest(schema=schema):
                self.check_php_transports(schema)

    def check_php_transports(self, schema):
        import base64
        from artifacts.request_artifacts import REQUEST_READ_SCRIPT, decode_request_transport
        from online_linked.evidence import RUNTIME_BATCH_SCRIPT, read_runtime_batch
        request, digest, raw, descriptor = referenced_request()
        if schema == 'uopz-request-v6':
            request['schema_version'] = schema
            raw = json.dumps({'callback': descriptor, 'request_fields': ['request_id']}, separators=(',', ':'))
            digest = hashlib.sha256(raw.encode()).hexdigest()
            request['hook_coverage']['registered_callbacks']['child']['descriptor_hash'] = digest
        request.update(run_id='run', target_plugin='fixture', large_integer=18446744073709551617)
        encoded = base64.b64encode(json.dumps(request).encode()).decode()
        descriptor64 = base64.b64encode(raw.encode()).decode()
        setup = (
            "$root = sys_get_temp_dir() . '/phuzz-transport-' . bin2hex(random_bytes(8));\n"
            "mkdir($root); foreach (['requests','callback-descriptors','zend'] as $dir) { mkdir($root . '/' . $dir); }\n"
            f"file_put_contents($root . '/requests/r1.json', base64_decode('{encoded}'));\n"
            f"file_put_contents($root . '/callback-descriptors/{digest}.json', base64_decode('{descriptor64}'));\n"
            "file_put_contents($root . '/zend/r1.json', '{\"request_id\":\"r1\",\"run_id\":\"run\"}');\n"
        )
        batch_script = RUNTIME_BATCH_SCRIPT.replace("'/shared-tmpfs/hook-coverage/requests'", "$root . '/requests'")
        batch_script = batch_script.replace("'/shared/opcode-events'", "$root . '/zend'")
        result, _ = self.php(setup + "try {\n$argv = ['', $root . '/requests/r1.json']; ob_start();\n" +
            REQUEST_READ_SCRIPT + "\n$individual = json_decode(ob_get_clean(), true);\n" +
            "$argv = ['', 'run', 'fixture']; ob_start();\n" + batch_script +
            "\n$batch = json_decode(ob_get_clean(), true);\n" +
            "} finally { foreach (['requests','callback-descriptors','zend'] as $dir) {\n" +
            "foreach (glob($root . '/' . $dir . '/*') as $p) { unlink($p); } rmdir($root . '/' . $dir); } rmdir($root); }\n" +
            "echo json_encode(['individual' => $individual, 'batch' => $batch]);")
        decoded = decode_request_transport(json.dumps(result['individual']))
        self.assertEqual(decoded['large_integer'], request['large_integer'])
        batch = read_runtime_batch(run_id='run', plugin_slug='fixture', timeout=1,
                                  run_command=lambda *a, **kw: SimpleNamespace(
                                      returncode=0, stdout=json.dumps(result['batch']), stderr=''))
        self.assertEqual(batch['pairs'][0]['request'], decoded)
        self.assertEqual(decoded['hook_coverage']['registered_callbacks']['child'],
                         {**descriptor, 'status': 'registered_only',
                          **({'request_id': 'r1'} if schema == 'uopz-request-v6' else {})})

    def test_concurrent_publishers_reuse_immutable_descriptor_files(self):
        import base64
        import uuid
        from concurrent.futures import ThreadPoolExecutor
        payload = static_heavy_request()
        payload['hook_coverage']['registered_callbacks']['child']['parent_callback'] = {
            'callback_id': 'parent', 'runtime_id': 'object-instance-1', 'hook_name': 'wp_ajax_parent'}
        encoded = base64.b64encode(json.dumps(payload).encode()).decode()
        directory = "/tmp/phuzz-concurrent-" + uuid.uuid4().hex
        script = (f"$payload = json_decode(base64_decode('{encoded}'), true);\n"
                  f"echo json_encode(__uopz_externalize_callbacks($payload, '{directory}'));\n")
        try:
            with ThreadPoolExecutor(max_workers=4) as executor:
                results = list(executor.map(lambda _: self.php(script)[0], range(4)))
            self.assertTrue(all(result == results[0] for result in results))
            data, _ = self.php(
                f"$files = glob('{directory}/*.json'); $raw = [];\n"
                "foreach ($files as $p) { $raw[basename($p, '.json')] = file_get_contents($p); }\n"
                "echo json_encode($raw);"
            )
            decoded = DescriptorReaderTests().codec().expand_request_artifact(results[0], descriptor_jsons=data)
            self.assertEqual(decoded, payload)
            self.assertEqual(len(data), len(set(entry["descriptor_hash"] for section in
                results[0]["hook_coverage"].values() for entry in section.values())))
        finally:
            self.php(f"foreach (glob('{directory}/*') as $p) {{ unlink($p); }} rmdir('{directory}'); echo '{{}}';")

    def test_shared_descriptors_reused_and_request_specific_state_round_trips(self):
        import base64
        payload = static_heavy_request()
        payload['hook_coverage']['registered_callbacks']['child']['parent_callback'] = {
            'callback_id': 'parent', 'runtime_id': 'object-instance-1', 'hook_name': 'wp_ajax_parent'}
        encoded = base64.b64encode(json.dumps(payload).encode()).decode()
        result, _ = self.php(
            "$dir = sys_get_temp_dir() . '/phuzz-registry-' . bin2hex(random_bytes(8));\n"
            f"$payload = json_decode(base64_decode('{encoded}'), true);\n"
            "$first = __uopz_externalize_callbacks($payload, $dir);\n"
            "$count = count(glob($dir . '/*.json'));\n"
            "$payload['request_id'] = 'r2';\n"
            "foreach ($payload['hook_coverage']['registered_callbacks'] as &$entry) {\n"
            "  if (($entry['request_id'] ?? null) === 'req-compact') { $entry['request_id'] = 'r2'; }\n"
            "} unset($entry);\n"
            "$payload['hook_coverage']['registered_callbacks']['child']['registered_at'] = 'later';\n"
            "$payload['hook_coverage']['registered_callbacks']['child']['parent_callback']['runtime_id'] = 'instance-2';\n"
            "$second = __uopz_externalize_callbacks($payload, $dir);\n"
            "$descriptors = []; foreach (glob($dir . '/*.json') as $p) {\n"
            "  $descriptors[basename($p, '.json')] = file_get_contents($p); unlink($p); } rmdir($dir);\n"
            "echo json_encode(['first' => $first, 'second' => $second, 'count' => $count, 'descriptors' => $descriptors]);"
        )
        self.assertEqual(result["first"]["schema_version"], "uopz-request-v6")
        self.assertEqual(result["count"], len(result["descriptors"]))
        codec = DescriptorReaderTests().codec()
        decoded = codec.expand_request_artifact(result["first"], descriptor_jsons=result["descriptors"])
        self.assertEqual(decoded, payload)
        second = codec.expand_request_artifact(result["second"], descriptor_jsons=result["descriptors"])
        self.assertEqual(second['hook_coverage']['registered_callbacks']['child']['parent_callback']['runtime_id'],
                         'instance-2')
        self.assertLess(len(json.dumps(result["first"])), len(json.dumps(payload)))

    def test_descriptor_write_failure_keeps_self_contained_payload(self):
        import base64
        payload = static_heavy_request()
        encoded = base64.b64encode(json.dumps(payload).encode()).decode()
        actual, stderr = self.php(
            "$path = tempnam(sys_get_temp_dir(), 'phuzz-registry-blocked-');\n"
            f"$payload = json_decode(base64_decode('{encoded}'), true);\n"
            "$result = __uopz_externalize_callbacks($payload, $path); unlink($path); echo json_encode($result);"
        )
        self.assertEqual(actual, payload)
        self.assertIn("HOOKPHUZZ_DESCRIPTOR_WRITE_FAILED", stderr)


class DescriptorTransportTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which('pwsh'), 'requires PowerShell 7')
    def test_powershell_proof_archiver_handles_no_executed_callbacks(self):
        self.check_powershell_proof('uopz-request-v5')

    @unittest.skipUnless(shutil.which('pwsh'), 'requires PowerShell 7')
    def test_powershell_proof_archiver_restores_v6_request_context(self):
        self.check_powershell_proof('uopz-request-v6')

    def check_powershell_proof(self, schema):
        source = (FUZZER_DIR.parent / 'scripts/wordpress/run-wordpress-phuzz.ps1').read_text(encoding='utf-8')
        function = source[source.index('function Copy-WebRequestArtifact {'):
                          source.index('function Read-WebNonceProofArtifact {')]
        request, digest, raw, descriptor = referenced_request()
        descriptor['parent_callback'] = {'hook_name': 'wp_ajax_parent'}
        record = ({'callback': descriptor, 'request_fields': ['request_id']}
                  if schema == 'uopz-request-v6' else descriptor)
        request['schema_version'] = schema
        raw = json.dumps(record, separators=(',', ':'))
        digest = hashlib.sha256(raw.encode()).hexdigest()
        request['hook_coverage']['registered_callbacks']['child'].update(
            descriptor_hash=digest, parent_callback={'runtime_id': 'parent-instance'})
        request['hook_coverage']['executed_callbacks'] = []
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'callback-descriptors').mkdir()
            (root / 'callback-descriptors' / f'{digest}.json').write_text(raw, encoding='utf-8')
            encoded = base64.b64encode(json.dumps(request).encode()).decode()
            script = "$ErrorActionPreference='Stop';\n" + function + f"\n$encoded='{encoded}';\n" + r'''
function docker {
    $global:LASTEXITCODE=0
    $line=$args -join ' '
    if ($line -like '*ps -q web*') { return 'mock-web' }
    if ($line -like '*find *') { return 'r1.json' }
    if ($line -like '* cat *') { return [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($encoded)) }
}
$result = Copy-WebRequestArtifact -ComposeArgs @('docker','compose') -RequestId 'r1' -OutputPath $args[0]
$result.hook_coverage.registered_callbacks.child | Select-Object request_id,parent_callback | ConvertTo-Json -Depth 10 -Compress
'''
            path = root / 'requests/r1.json'
            script_file = root / 'check.ps1'
            script_file.write_text(script, encoding='utf-8')
            result = subprocess.run([shutil.which('pwsh'), '-NoProfile', '-File', str(script_file), str(path)],
                                    capture_output=True, text=True, encoding='utf-8', timeout=20)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(json.loads(result.stdout.strip()),
                             {'request_id': 'r1' if schema == 'uopz-request-v6' else None,
                              'parent_callback': {'hook_name': 'wp_ajax_parent', 'runtime_id': 'parent-instance'}})
            self.assertEqual(DescriptorReaderTests().codec().load_request_artifact_file(path)['request_id'], 'r1')

    def test_runtime_batch_restores_descriptors_and_preserves_large_integer(self):
        from online_linked.evidence import read_runtime_batch
        request, digest, raw, descriptor = referenced_request()
        envelope = {"pairs": [{"request_name": "r1.json", "zend_name": "r1.json",
                              "request_json": json.dumps(request), "zend_json": "{}"}],
                    "descriptor_jsons": {digest: raw}}
        result = read_runtime_batch(run_id="run", plugin_slug="fixture", timeout=1,
                                   run_command=lambda *a, **kw: SimpleNamespace(
                                       returncode=0, stdout=json.dumps(envelope), stderr=""))
        self.assertEqual(result["pairs"][0]["request"]["hook_coverage"]["registered_callbacks"]["child"],
                         {**descriptor, "status": "registered_only"})
        self.assertNotIn("descriptor_jsons", result)

    @patch("hook_energy.seed_generation.generated_config_runner.subprocess.run")
    def test_individual_artifact_transport_restores_descriptors(self, run):
        from hook_energy.seed_generation.generated_config_runner import load_request_artifact
        request, digest, raw, descriptor = referenced_request()
        run.return_value = SimpleNamespace(returncode=0, stdout=json.dumps(
            {"request_json": json.dumps(request), "descriptor_jsons": {digest: raw}}), stderr="")
        result = load_request_artifact("r1.json")
        self.assertEqual(result["hook_coverage"]["registered_callbacks"]["child"],
                         {**descriptor, "status": "registered_only"})


if __name__ == "__main__":
    unittest.main()
