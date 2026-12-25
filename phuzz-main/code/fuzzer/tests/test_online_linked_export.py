from __future__ import annotations

import copy
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

FUZZER_DIR = Path(__file__).resolve().parents[1]
if str(FUZZER_DIR) not in __import__("sys").path:
    __import__("sys").path.insert(0, str(FUZZER_DIR))

from hook_energy.seed_generation.online_common import config_hash
from online_linked.export import (
    _covers_version,
    export_online_linked_batch,
    parameter_replay_failures,
)
from tests.test_redirect_gate import REDIRECT_LOCATION, add_redirect_evidence


class OnlineLinkedExportTests(unittest.TestCase):
    def baseline_version(self, name="v1", *, auth_context="guest"):
        version = self.version(name, config=self.config(auth_context=auth_context))
        proof = {
            "request_id": "baseline-request", "run_id": "baseline-run",
            "plugin_slug": "fixture", "callback_id": version["callback_id"],
            "http_method": "POST", "auth_context": auth_context, "seed_variant_id": "post",
        }
        version.update(plugin_slug="fixture", resolved_method="POST", auth_context=auth_context, seed_variant_id="post")
        gate = {
            "passed": True, "verification_policy": "callback_baseline_v1",
            "baseline_evidence": proof,
            "config_path": version["config_path"], "config_hash": version["config_hash"],
            "runner": {"legacy_run_id": proof["run_id"], "runs": [{
                "callback_reached": True, "validation_status": "callback_reached",
                "process_status": "stopped_on_callback", "callback_id": version["callback_id"],
                "hook_name": version["hook_name"], "resolved_method": "POST", "seed_variant_id": "post",
                "matched_artifact": proof["request_id"] + ".json",
                "request_payload": {
                    "request_id": proof["request_id"], "run_id": proof["run_id"],
                    "target_plugin": "fixture", "http_method": "POST", "auth_context": auth_context,
                    "response": {"status_code": 200},
                },
                "zend_payload": {"request_id": proof["request_id"], "run_id": proof["run_id"]},
            }]},
        }
        version["replay_config_path"] = version["config_path"]
        version["replay_config_hash"] = version["config_hash"]
        version["readiness" if name == "v0" else "replay_result"] = gate
        return version

    def test_baseline_policy_exports_without_pass2(self):
        for name in ("v0", "v1"):
            with self.subTest(name=name):
                version = self.baseline_version(name)
                candidate, _ = self.write_state(versions=[version])
                self.assertEqual(export_online_linked_batch(self.batch([candidate]), self.root / name), 1)

    def test_baseline_redirect_exports_only_with_correlated_guard_proof(self):
        for name in ("v0", "v1"):
            with self.subTest(name=name):
                version = self.baseline_version(name, auth_context="authenticated")
                gate = version["readiness" if name == "v0" else "replay_result"]
                row = gate["runner"]["runs"][0]
                row["request_payload"]["response"]["status_code"] = 302
                candidate, _ = self.write_state(versions=[version])
                self.assertEqual(export_online_linked_batch(self.batch([candidate]), self.root / (name + "-unverified")), 0)
                # Artifacts from before redirect evidence existed must say so, not look like a failed check.
                summary = json.loads((self.root / f"{name}-unverified-summary.json").read_text())
                self.assertEqual(summary["candidates"][0]["skipped_versions"][0]["reason"],
                                 "BASELINE_REDIRECT_EVIDENCE_MISSING")
                add_redirect_evidence(row["request_payload"], row["zend_payload"], callback_id=version["callback_id"],
                                      callback_repr="Fixture::handle", status=303)
                if name == "v1":
                    row.update(response_status=303, response_location=REDIRECT_LOCATION)
                candidate, _ = self.write_state(versions=[version])
                self.assertEqual(export_online_linked_batch(self.batch([candidate]), self.root / name), 1)
                row["request_payload"]["guard_redirect_events"].pop(0)
                candidate, _ = self.write_state(versions=[version])
                self.assertEqual(export_online_linked_batch(self.batch([candidate]), self.root / (name + "-bad-proof")), 0)
                # Evidence that is present but fails stays a verification failure.
                summary = json.loads((self.root / f"{name}-bad-proof-summary.json").read_text())
                self.assertEqual(summary["candidates"][0]["skipped_versions"][0]["reason"],
                                 "BASELINE_HTTP_NOT_VERIFIED")
                add_redirect_evidence(row["request_payload"], row["zend_payload"], callback_id=version["callback_id"],
                                      callback_repr="Fixture::handle", status=303)
                row["callback_reached"] = False
                candidate, _ = self.write_state(versions=[version])
                self.assertEqual(export_online_linked_batch(self.batch([candidate]), self.root / (name + "-no-callback")), 0)

    def test_baseline_policy_rejects_incomplete_or_mismatched_proof(self):
        for field in ("request_id", "run_id", "plugin_slug", "callback_id", "http_method", "auth_context", "seed_variant_id"):
            for value in (None, "wrong"):
                with self.subTest(field=field, value=value):
                    version = self.baseline_version()
                    proof = version["replay_result"]["baseline_evidence"]
                    if value is None:
                        proof.pop(field)
                    else:
                        proof[field] = value
                    candidate, _ = self.write_state(versions=[version])
                    self.assertEqual(export_online_linked_batch(self.batch([candidate]), self.root / f"{field}-{value}"), 0)

    def parameter_version(self, status_code=500):
        version = self.baseline_version()
        version["canonical_callback"] = "Fixture->callback"
        version["known_parameters"] = [{"name": "other", "source": "POST", "location": "form"}]
        gate = version["replay_result"]
        gate["verification_policy"] = "parameter_replay_v1"
        gate["verified_parameters"] = [{
            "bucket": "body_params", "name": "other", "source": "POST", "location": "form",
            "canonical_callback": "Fixture::callback",
        }]
        row = gate["runner"]["runs"][0]
        row["request_payload"]["response"]["status_code"] = status_code
        row["request_payload"]["request_params"] = {"body_params": {"option_id": "8uzz", "other": "x"}}
        row["zend_payload"]["events"] = [{
            "source": "POST", "path": ["other"], "operation": "read",
            "callback_context": {"attributed": True, "root_callback": "Fixture::callback", "depth": 0},
        }]
        return version

    def test_export_rechecks_parameter_replay_proof(self):
        candidate, _ = self.write_state(versions=[self.parameter_version(500)])
        self.assertEqual(export_online_linked_batch(self.batch([candidate]), self.root / "valid"), 1)

        def wrong_field(version):
            version["replay_result"]["verified_parameters"][0]["bucket"] = "query_params"

        def wrong_hash(version):
            version["replay_result"]["config_hash"] = "0" * 64

        def no_read(version):
            version["replay_result"]["runner"]["runs"][0]["zend_payload"]["events"] = []

        def no_fields(version):
            version["replay_result"]["verified_parameters"] = []

        def other_callback(version):
            # Proof row and trace agree with each other, but not with the version's callback.
            version["replay_result"]["verified_parameters"][0]["canonical_callback"] = "Another::callback"
            for event in version["replay_result"]["runner"]["runs"][0]["zend_payload"]["events"]:
                event["callback_context"]["root_callback"] = "Another::callback"

        def short_batch(version):
            version["known_parameters"].append({"name": "extra", "source": "POST", "location": "form"})

        for name, mutate in (("field", wrong_field), ("hash", wrong_hash), ("read", no_read), ("empty", no_fields),
                             ("callback", other_callback), ("batch", short_batch)):
            with self.subTest(tampered=name):
                version = self.parameter_version(500)
                mutate(version)
                candidate, _ = self.write_state(versions=[version])
                self.assertEqual(export_online_linked_batch(self.batch([candidate]), self.root / name), 0)
        # The callback baseline policy still rejects HTTP 500.
        version = self.baseline_version()
        version["replay_result"]["runner"]["runs"][0]["request_payload"]["response"]["status_code"] = 500
        candidate, _ = self.write_state(versions=[version])
        self.assertEqual(export_online_linked_batch(self.batch([candidate]), self.root / "legacy-500"), 0)

    def test_unknown_verification_policy_cannot_use_legacy_pass2(self):
        version = self.version("v1")
        version["replay_result"]["verification_policy"] = "unknown"
        candidate, _ = self.write_state(versions=[version])
        self.assertEqual(export_online_linked_batch(self.batch([candidate])), 0)

    def test_baseline_rejects_actual_artifact_context_mismatch(self):
        for field, value in (("auth_context", "other"), ("seed_variant_id", "other"),
                             ("http_method", "GET"), ("run_id", "other")):
            with self.subTest(field=field):
                version = self.baseline_version()
                row = version["replay_result"]["runner"]["runs"][0]
                row["request_payload"][field] = value
                candidate, _ = self.write_state(versions=[version])
                self.assertEqual(export_online_linked_batch(self.batch([candidate]), self.root / field), 0)

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.states = self.root / "states"
        self.states.mkdir()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def config(self, *, auth_context: str = "guest", variant: str = "post") -> dict:
        return {
            "target": "http://web/wp-admin/admin-ajax.php",
            "methods": ["POST"],
            "body_params": {
                "data": [
                    {"name": "action", "value": "fixture"},
                    {"name": "settings[nested]", "value": {"enabled": False, "count": 0}},
                ],
                "fixed": ["action"],
                "fuzz": ["settings\\[nested\\]"],
                "weight": 3,
            },
            "query_params": {
                "data": [{"name": "page", "value": 0}],
                "fixed": [],
                "fuzz": ["page"],
                "weight": 1,
            },
            "headers": {
                "data": [{"name": "X-Trace", "value": "fixed"}],
                "fixed": ["X\\-Trace"],
                "fuzz": [],
                "weight": 0,
            },
            "cookies": {
                "data": [{"name": "wordpress_test_cookie", "value": "WP Cookie"}],
                "fixed": ["wordpress_test_cookie"],
                "fuzz": [],
                "weight": 0,
            },
            "metadata": {
                "hook_name": "wp_ajax_nopriv_fixture",
                "callback_id": "cb-fixture",
                "callback_repr": "Fixture::handle",
                "resolved_method": "POST",
                "auth_context": auth_context,
                "seed_variant_id": variant,
                "online_request_seed": {
                    "request_id": "req-1",
                    "run_id": "candidate-1-v1",
                    "values": [{"name": "settings[nested]", "value_origin": "observed"}],
                },
                "runtime_option": {"keep": True},
            },
            "entrypoint_type": "ajax_unauthenticated",
            "config_type": "fuzzing_ready",
            "runtime_option": {"keep": ["exactly", 0, False, None]},
        }

    def write_state(
        self,
        *,
        identity: str = "plugin|cb-fixture|ajax_unauthenticated|wp_ajax_nopriv_fixture|/wp-admin/admin-ajax.php|POST|post",
        run_id: str = "campaign-candidate-1",
        plugin: str = "fixture",
        versions: list[dict] | None = None,
        hook_name: str = "wp_ajax_nopriv_fixture",
        callback_id: str = "cb-fixture",
        terminal_status: str = "BOUNDED_ONLINE_COMPLETE",
        terminal_reason: str = "BUDGET_EXPIRED",
        filename: str = "candidate-1-state.json",
    ) -> tuple[dict, Path]:
        state_path = self.states / filename
        state = {
            "schema_version": 1,
            "mode": "online-linked",
            "plugin_slug": plugin,
            "legacy_run_id": run_id,
            "versions": versions or [],
            "workers": [],
            "terminal_status": terminal_status,
            "terminal_reason": terminal_reason,
        }
        state_path.write_text(json.dumps(state), encoding="utf-8")
        return {
            "index": 1,
            "hook_name": hook_name,
            "callback_id": callback_id,
            "run_id": run_id,
            "identity": identity,
            "state_path": str(state_path),
        }, state_path

    def version(
        self,
        name: str,
        *,
        config: dict | None = None,
        gate: bool = True,
        pass2: tuple[int, int] = (1, 1),
        worker_status: str = "not_started_budget_expired",
        config_type: str = "fuzzing_ready",
        probe: bool = False,
        config_path: Path | None = None,
    ) -> dict:
        payload = copy.deepcopy(config or self.config())
        payload["config_type"] = config_type
        if probe:
            payload.setdefault("metadata", {})["probe_variant"] = True
        if config_path is None:
            metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
            auth = str(metadata.get("auth_context") or "auth")
            variant = str(metadata.get("seed_variant_id") or "default")
            config_path = self.root / "configs" / f"{name}-{auth}-{variant}.json"
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        accepted, total = pass2
        record = {
            "version": name,
            "config_path": str(config_path),
            "config_type": config_type,
            "config_hash": config_hash(payload),
            "hook_name": "wp_ajax_nopriv_fixture",
            "callback_id": "cb-fixture",
            "worker_status": worker_status,
            "status": "fuzzing",
            "terminal_reason": "",
        }
        gate_record = {
            "passed": gate,
            "pass2_verification": {"accepted": accepted, "total": total},
        }
        if name == "v0":
            record["readiness"] = gate_record
        else:
            record["replay_result"] = {
                **gate_record,
                "config_path": str(config_path),
                "config_hash": config_hash(payload),
            }
        return record

    def batch(self, candidates: list[dict], *, plugin: str = "fixture", run_id: str = "campaign") -> Path:
        batch_path = self.root / "batch-state.json"
        batch_path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "mode": "online-linked-batch",
                    "plugin_slug": plugin,
                    "legacy_run_id": run_id,
                    "campaign_status": "complete_with_skips",
                    "candidates": candidates,
                }
            ),
            encoding="utf-8",
        )
        return batch_path

    def test_flat_folder_preserves_exact_config_bytes(self):
        version = self.version("v0")
        candidate, _ = self.write_state(versions=[version])
        self.assertEqual(export_online_linked_batch(self.batch([candidate])), 1)
        files = list((self.root / "final-configs").iterdir())
        self.assertEqual(len(files), 1)
        self.assertTrue(files[0].name.startswith("fuzzer-config."))
        self.assertEqual(files[0].read_bytes(), Path(version["config_path"]).read_bytes())

    def test_latest_numeric_verified_version_and_fallback(self):
        for rejected in (False, True):
            with self.subTest(rejected=rejected):
                new_config = self.config()
                new_config["metadata"]["online_request_seed"]["request_id"] = "v10-only"
                versions = [self.version("v2"), self.version("v10", config=new_config, gate=not rejected)]
                candidate, _ = self.write_state(versions=versions)
                destination = self.root / str(rejected)
                self.assertEqual(export_online_linked_batch(self.batch([candidate]), destination), 1)
                selected = versions[0 if rejected else 1]
                self.assertEqual(next(destination.iterdir()).read_bytes(), Path(selected["config_path"]).read_bytes())

    def test_keeps_verified_branches_without_duplicate_or_failed_versions(self):
        versions = []
        for name, mode, field, passed in (("v1", "search", "keyword", True),
                                          ("v2", "delete", "item_id", True),
                                          ("v3", "search", "keyword", True),
                                          ("v4", "update", "title", False)):
            config = self.config()
            config["body_params"] = {
                "data": [{"name": "mode", "value": mode}, {"name": field, "value": "fuzz"}],
                "fixed": ["mode"], "fuzz": [field], "weight": 1,
            }
            config["metadata"]["online_request_seed"]["request_id"] = name
            version = self.version(name, config=config, gate=passed)
            version["known_parameters"] = [{"name": field, "source": "POST", "location": "form"}]
            versions.append(version)
        candidate, _ = self.write_state(versions=versions)
        self.assertEqual(export_online_linked_batch(self.batch([candidate])), 2)
        row = json.loads((self.root / "final-config-summary.json").read_text())["candidates"][0]
        self.assertEqual(row["selected_version"], "v3")
        self.assertEqual([item["version"] for item in row["exported_configs"]], ["v3", "v2"])
        self.assertEqual(row["exported_configs"][0]["equivalent_versions"], ["v1"])
        for item, version in zip(row["exported_configs"], (versions[2], versions[1])):
            self.assertEqual(Path(item["config_path"]).read_bytes(), Path(version["config_path"]).read_bytes())
        self.assertEqual({p["name"] for p in row["verified_parameters"]}, {"keyword", "item_id"})
        self.assertEqual([p["name"] for p in row["pending_parameters"]], ["title"])
        self.assertEqual(row["discovery_status"], "PARTIAL")

    def test_same_field_keeps_different_fixed_context_and_transport(self):
        versions = []
        for name, mode, method in (("v1", "search", "POST"), ("v2", "delete", "POST"),
                                    ("v3", "search", "GET")):
            config = self.config()
            config["methods"] = [method]
            config["body_params"]["data"][0] = {"name": "action", "value": mode}
            if method == "GET":
                config["query_params"], config["body_params"] = config["body_params"], config["query_params"]
            versions.append(self.version(name, config=config))
        candidate, _ = self.write_state(versions=versions)
        batch = self.batch([candidate])
        self.assertEqual(export_online_linked_batch(batch), 3)
        destination = self.root / "second-export"
        self.assertEqual(export_online_linked_batch(batch, destination), 3)
        self.assertEqual({p.name for p in destination.iterdir()},
                         {p.name for p in (self.root / "final-configs").iterdir()})

    def test_same_registration_identity_exports_each_context_without_filename_collision(self):
        candidates = []
        for index, (mode, context_key) in enumerate((("list", "context-list"), ("preview", "context-preview")), start=1):
            config = self.config()
            config["body_params"]["data"].append({"name": "mode", "value": mode})
            config["body_params"]["fixed"].append("mode")
            version = self.version("v0", config=config, config_path=self.root / "configs" / f"context-{index}.json")
            candidate, _ = self.write_state(
                versions=[version], run_id=f"campaign-candidate-{index}", filename=f"candidate-{index}.json"
            )
            candidate.update(index=index, context_key=context_key)
            candidates.append(candidate)

        batch_path = self.batch(candidates)
        self.assertEqual(export_online_linked_batch(batch_path), 2)
        summaries = json.loads((self.root / "final-config-summary.json").read_text())["candidates"]
        self.assertEqual([row["identity"] for row in summaries], [candidates[0]["identity"], candidates[1]["identity"]])
        self.assertEqual({row["context_key"] for row in summaries}, {"context-list", "context-preview"})
        paths = [row["config_path"] for summary in summaries for row in summary["exported_configs"]]
        self.assertEqual(len(set(paths)), 2)
        self.assertEqual({json.loads(Path(path).read_text())["body_params"]["data"][-1]["value"] for path in paths},
                         {"list", "preview"})

    def test_cumulative_parameters_export_only_verified_replacement(self):
        for rejected, changed_context, missing_proof in (
            (False, False, False), (True, False, False),
            (False, True, False), (False, False, True),
        ):
            with self.subTest(rejected=rejected, changed_context=changed_context, missing_proof=missing_proof):
                versions = []
                for name, fields in (("v1", ["a"]), ("v2", ["a", "b"])):
                    config = self.config()
                    config["body_params"] = {
                        "data": [{"name": "mode", "value": "search"}] +
                                [{"name": field, "value": "fuzz"} for field in fields],
                        "fixed": ["mode"], "fuzz": fields, "weight": 1,
                    }
                    config["metadata"]["method_evidence"] = {
                        "request_id": name, "run_id": name, "request_method": "POST",
                    }
                    if name == "v2" and changed_context:
                        config["body_params"]["data"][0]["value"] = "delete"
                    version = self.version(name, config=config, gate=not (name == "v2" and rejected))
                    version["known_parameters"] = [
                        {"name": field, "source": "POST", "location": "form"}
                        for field in fields if not (name == "v2" and missing_proof and field == "a")
                    ]
                    versions.append(version)
                candidate, _ = self.write_state(versions=versions)
                destination = self.root / f"case-{rejected}-{changed_context}-{missing_proof}"
                expected = 1 if rejected or not (changed_context or missing_proof) else 2
                self.assertEqual(export_online_linked_batch(self.batch([candidate]), destination), expected)
                summary = json.loads(destination.with_name(destination.name + "-summary.json").read_text())
                row = summary["candidates"][0]
                if expected == 1 and not rejected:
                    self.assertEqual(row["exported_configs"][0]["superseded_versions"], ["v1"])
                    self.assertEqual(len(list(destination.glob("*.json"))), 1)

    def test_static_param_never_read_stays_in_final_config(self):
        # Phase 1: a static param Zend never saw read is carried by every child; the newer version that
        # supersedes the older one must still hold it in the exported final config.
        versions = []
        for name, fields in (("v1", ["a"]), ("v2", ["a", "b"])):
            config = self.config()
            config["body_params"] = {
                "data": [{"name": "mode", "value": "search"}, {"name": "never_read", "value": "fuzz"}]
                        + [{"name": field, "value": "fuzz"} for field in fields],
                "fixed": ["mode"], "fuzz": ["never_read", *fields], "weight": 1,
            }
            version = self.version(name, config=config)
            version["known_parameters"] = [{"name": field, "source": "POST", "location": "form"} for field in fields]
            version["static_params"] = [["body", "never_read"]]
            versions.append(version)
        candidate, _ = self.write_state(versions=versions)
        destination = self.root / "final"
        self.assertEqual(export_online_linked_batch(self.batch([candidate]), destination), 1)
        [exported] = list(destination.glob("*.json"))
        names = {row["name"] for row in json.loads(exported.read_text(encoding="utf-8"))["body_params"]["data"]}
        self.assertIn("never_read", names)
        self.assertIn("b", names)

    def test_numeric_retry_value_still_supersedes_older_version(self):
        # A version opened by a numeric retry publishes form_id="1" where its parent published "fuzz".
        # That value is the input that reaches the new fields, not a new request context, so the older
        # version stays covered. Only the value recorded on the newer version is excused.
        for marker, published, expected in (("1", "1", 1), (None, "1", 2), ("1", "2", 2)):
            with self.subTest(marker=marker, published=published):
                versions = []
                for name, fields, form_id in (("v1", ["form_id"], "fuzz"), ("v2", ["form_id", "post_id"], published)):
                    config = self.config()
                    config["body_params"] = {
                        "data": [{"name": "mode", "value": "search"}, {"name": "form_id", "value": form_id}] +
                                [{"name": field, "value": "fuzz"} for field in fields if field != "form_id"],
                        "fixed": ["mode"], "fuzz": fields, "weight": 1,
                    }
                    version = self.version(name, config=config)
                    version["known_parameters"] = [
                        {"name": field, "source": "POST", "location": "form"} for field in fields
                    ]
                    if name == "v2" and marker is not None:
                        version["numeric_retry_fields"] = [
                            {"bucket": "body_params", "name": "form_id", "value": marker},
                        ]
                    versions.append(version)
                candidate, _ = self.write_state(versions=versions)
                destination = self.root / f"numeric-{marker}-{published}"
                self.assertEqual(export_online_linked_batch(self.batch([candidate]), destination), expected)
                if expected == 1:
                    row = json.loads(destination.with_name(destination.name + "-summary.json").read_text())["candidates"][0]
                    self.assertEqual(row["exported_configs"][0]["superseded_versions"], ["v1"])

    def test_branch_seeds_supersede_versions_whose_value_they_keep(self):
        # A static-branch version publishes request seeds ["payment", "register"]. The older version sent
        # register, or "fuzz" before the guard opened: both are still fuzzed, so the old file is redundant.
        # A value the newer seeds lost would leave that branch unfuzzed if the old file were dropped.
        def config(row, *names):
            return {"target": "http://web/wp-admin/admin-ajax.php", "body_params": {
                "data": [{"name": "request", **row}] + [{"name": name, "value": "fuzz"} for name in names],
                "fixed": [], "fuzz": ["request", *names]}}

        def version(*names, branch=None):
            row = {"known_parameters": [{"name": name, "source": "POST", "location": "form"} for name in names]}
            if branch is not None:
                row["branch_values"] = [{"bucket": "body_params", "name": "request", "values": branch}]
            return row

        newer_config = config({"seeds": ["payment", "register"]}, "terms", "plan")
        older = version("request", "terms")
        for old_row, branch, expected in (
            ({"value": "fuzz"}, ["payment", "register"], True),
            ({"value": "register"}, ["payment", "register"], True),
            ({"seeds": ["register"]}, ["payment", "register"], True),
            ({"value": "other"}, ["payment", "register"], False),
            ({"value": "register"}, None, False),
        ):
            with self.subTest(old_row=old_row, branch=branch):
                self.assertIs(_covers_version(newer_config, version("request", "terms", "plan", branch=branch),
                                              config(old_row, "terms"), older), expected)

    def test_rejected_versions_leave_empty_folder(self):
        versions = [self.version("v0", pass2=(0, 0)), self.version("v1", pass2=(1, 2)),
                    self.version("v2", probe=True), self.version("v3", config_type="replay_only")]
        candidate, _ = self.write_state(versions=versions)
        self.assertEqual(export_online_linked_batch(self.batch([candidate])), 0)
        self.assertEqual(list((self.root / "final-configs").iterdir()), [])

    def test_pass2_does_not_export_when_replay_guard_is_unverified(self):
        version = self.version("v1", gate=False, pass2=(1, 1))
        version["replay_result"] = {
            "passed": False,
            "guard_status": "unknown",
            "pass2_verification": {"accepted": 1, "total": 1},
        }
        candidate, _ = self.write_state(
            versions=[version], terminal_status="PARTIAL", terminal_reason="GUARD_SATISFACTION_UNKNOWN",
        )
        destination = self.root / "final-configs"
        self.assertEqual(export_online_linked_batch(self.batch([candidate]), destination), 0)
        self.assertEqual(list(destination.glob("*.json")), [])
        summary = json.loads(destination.with_name("final-config-summary.json").read_text())
        self.assertEqual(summary["candidates"][0]["exported_configs"], [])

    def test_budget_expiry_preserves_observed_inputs_as_explicit_unverified_draft(self):
        base = self.config()
        base["methods"] = ["GET"]
        base["query_params"] = base.pop("body_params")
        version = self.version("v0", config=base, config_type="replay_only", pass2=(0, 0))
        source_bytes = Path(version["config_path"]).read_bytes()
        candidate, path = self.write_state(versions=[version], terminal_reason="HARD_CANDIDATE_TIME_CAP")
        state = json.loads(path.read_text())
        fields = [{"name": f"field_{i}", "source": "POST", "location": "form"} for i in range(40)]
        fields += [{"name": "guard-only", "source": "GET", "location": "query"}]
        state["probe_attempts"] = [{"candidate": field, "status": "pending"} for field in fields]
        path.write_text(json.dumps(state))
        batch = self.batch([candidate])
        self.assertEqual(export_online_linked_batch(batch), 0, "Drafts must not count as verified exports")
        row = json.loads((self.root / "final-config-summary.json").read_text())["candidates"][0]
        self.assertIsNone(row["selected_version"])
        self.assertEqual(row["exported_configs"], [])
        self.assertEqual(len(row["partial_configs"]), 1)
        draft = Path(row["partial_configs"][0]["config_path"])
        self.assertEqual(draft.parent, self.root / "runtime-draft-configs")
        self.assertTrue(draft.name.endswith(".partial.json"))
        config = json.loads(draft.read_text())
        self.assertEqual(config["config_type"], "partial")
        self.assertFalse(config["metadata"]["fuzzing_ready"])
        warning = config["metadata"]["partial_export"]
        self.assertEqual(warning["status"], "PARTIAL")
        self.assertEqual(warning["reason"], "HARD_CANDIDATE_TIME_CAP")
        self.assertFalse(warning["combined_request_verified"])
        self.assertEqual(warning["pending_parameters"], row["pending_parameters"])
        self.assertEqual(config["methods"], ["POST"])
        self.assertEqual(config["metadata"]["method_confidence"], "unverified")
        self.assertTrue({f"field_{i}" for i in range(40)} <=
                        {p["name"] for p in config["body_params"]["data"]})
        self.assertIn("guard\\-only", config["query_params"]["fuzz"])
        before = draft.read_bytes()
        export_online_linked_batch(batch)
        self.assertEqual(draft.read_bytes(), before)
        self.assertEqual(len(list(draft.parent.glob("*.json"))), 1)
        self.assertEqual(Path(version["config_path"]).read_bytes(), source_bytes)

    def test_budget_draft_does_not_replace_verified_config_or_fake_transport(self):
        version = self.version("v1")
        candidate, path = self.write_state(versions=[version])
        state = json.loads(path.read_text())
        state["events"] = [{"kind": "PARAMETER_DISCOVERY", "parameters": [
            {"name": "extra", "source": "GET", "location": "query"},
            {"name": "unknown", "source": "REQUEST", "location": "request"},
        ]}]
        path.write_text(json.dumps(state))
        self.assertEqual(export_online_linked_batch(self.batch([candidate])), 1)
        row = json.loads((self.root / "final-config-summary.json").read_text())["candidates"][0]
        self.assertEqual(Path(row["config_path"]).read_bytes(), Path(version["config_path"]).read_bytes())
        draft = json.loads(Path(row["partial_configs"][0]["config_path"]).read_text())
        self.assertEqual(draft["metadata"]["partial_export"]["unplaced_parameters"], [
            {"name": "unknown", "source": "REQUEST", "location": "request"},
        ])
        self.assertNotIn("unknown", [p["name"] for p in draft["query_params"]["data"]])

    def test_no_partial_draft_without_observed_parameters_or_budget_stop(self):
        for reason, fields in (("BUDGET_EXPIRED", []), ("WORKER_START_FAILED", [
            {"name": "extra", "source": "GET", "location": "query"},
        ])):
            with self.subTest(reason=reason):
                version = self.version("v0", config_type="replay_only", pass2=(0, 0))
                candidate, path = self.write_state(versions=[version], terminal_reason=reason)
                state = json.loads(path.read_text())
                state["events"] = [{"kind": "PARAMETER_DISCOVERY", "parameters": fields}]
                path.write_text(json.dumps(state))
                self.assertEqual(export_online_linked_batch(self.batch([candidate])), 0)
                self.assertFalse((self.root / "runtime-draft-configs").exists())

    def test_parameter_superset_does_not_hide_request_context_changes(self):
        for change in ("method", "auth", "policy", "fixed_type", "bucket"):
            with self.subTest(change=change):
                old = self.config()
                old["body_params"] = {"data": [{"name": "mode", "value": False}, {"name": "a", "value": "fuzz"}],
                                      "fixed": ["mode"], "fuzz": ["a"], "weight": 1}
                new = copy.deepcopy(old)
                new["body_params"]["data"].append({"name": "b", "value": "fuzz"})
                new["body_params"]["fuzz"].append("b")
                if change == "method":
                    new["methods"] = ["GET"]
                elif change == "auth":
                    new["metadata"]["auth_context"] = "admin"
                elif change == "policy":
                    new["body_params"]["fixed"].append("a")
                elif change == "fixed_type":
                    new["body_params"]["data"][0]["value"] = 0
                else:
                    new["body_params"], new["query_params"] = new["query_params"], new["body_params"]
                versions = [self.version("v1", config=old), self.version("v2", config=new)]
                for version, fields in zip(versions, (["a"], ["a", "b"])):
                    version["known_parameters"] = [{"name": field, "source": "POST", "location": "form"} for field in fields]
                candidate, _ = self.write_state(versions=versions)
                self.assertEqual(export_online_linked_batch(self.batch([candidate]), self.root / change), 2)

    def test_export_reports_fallback_and_observed_fields_missing_from_final(self):
        older = self.version("v1")
        newer = self.version("v2", gate=False, pass2=(0, 0))
        newer["terminal_reason"] = "CANDIDATE_BUDGET_EXPIRED"
        candidate, path = self.write_state(versions=[older, newer], terminal_reason="BUDGET_EXPIRED")
        state = json.loads(path.read_text())
        state["probe_attempts"] = [{"candidate": {
            "name": "notice_id", "source": "POST", "location": "form",
        }, "status": "accepted"}]
        path.write_text(json.dumps(state))
        export_online_linked_batch(self.batch([candidate]))
        summary_path = self.root / "final-config-summary.json"
        self.assertTrue(summary_path.is_file(), "Export must explain which verified version was selected")
        row = json.loads(summary_path.read_text())["candidates"][0]
        self.assertEqual(row["selected_version"], "v1")
        self.assertEqual(row["latest_version"], "v2")
        self.assertEqual(row["discovery_status"], "PARTIAL")
        self.assertEqual(row["pending_parameters"], [{
            "name": "notice_id", "source": "POST", "location": "form",
        }])
        self.assertEqual(row["skipped_versions"][0]["terminal_reason"], "CANDIDATE_BUDGET_EXPIRED")
        self.assertEqual(next((self.root / "final-configs").iterdir()).read_bytes(),
                         Path(older["config_path"]).read_bytes())

    def test_export_reports_direct_read_proposals_that_failed_before_publication(self):
        candidate, path = self.write_state(versions=[self.version("v1")])
        state = json.loads(path.read_text())
        field = {"name": "new_field", "source": "POST", "location": "form"}
        state["events"] = [{"kind": "PARAMETER_DISCOVERY", "parameters": [field]}]
        state["replay_input_trials"] = [{"status": "failed", "expected_parameters": [field]}]
        path.write_text(json.dumps(state))
        export_online_linked_batch(self.batch([candidate]))
        row = json.loads((self.root / "final-config-summary.json").read_text())["candidates"][0]
        self.assertEqual(row["pending_parameters"], [field])

    def test_unrelated_probe_parent_does_not_reject_real_version(self):
        version = self.version("v1", config_path=self.root / "probe" / "project" / "versions" / "v1" / "v1-config.json")
        candidate, _ = self.write_state(versions=[version])
        self.assertEqual(export_online_linked_batch(self.batch([candidate])), 1)

    def test_mismatched_run_and_changed_config_are_skipped(self):
        version = self.version("v0")
        first, _ = self.write_state(versions=[version])
        first["run_id"] = "another-run"
        second, _ = self.write_state(identity="second", filename="second.json", versions=[version])
        Path(version["config_path"]).write_text("{}")
        with redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(export_online_linked_batch(self.batch([first, second])), 0)
        self.assertIn("RUN_MISMATCH", errors.getvalue())

    def test_only_a_broken_hook_is_reported_on_the_console(self):
        # summary.md lists every hook without a final config, so the console keeps real read errors only.
        version = self.version("v0")
        Path(version["config_path"]).write_text("{}")
        unverified, _ = self.write_state(versions=[version])
        never_registered = {"identity": "static-only", "hook_name": "static_hook"}
        broken, _ = self.write_state(identity="broken", filename="broken.json", versions=[version])
        broken["run_id"] = "another-run"
        with redirect_stderr(io.StringIO()) as errors, redirect_stdout(io.StringIO()) as output:
            export_online_linked_batch(self.batch([unverified, never_registered, broken]))
        self.assertEqual(errors.getvalue(), "Config skipped broken: RUN_MISMATCH\n")
        self.assertEqual(output.getvalue(), "")
        rows = json.loads((self.root / "final-config-summary.json").read_text())["candidates"]
        self.assertTrue(rows[0]["skipped_versions"][0]["reason"])

    def test_same_hook_distinct_identities_and_existing_output(self):
        version = self.version("v0")
        first, _ = self.write_state(identity="guest", versions=[version])
        second, _ = self.write_state(identity="auth", filename="second.json", versions=[version])
        batch = self.batch([first, second])
        self.assertEqual(export_online_linked_batch(batch), 2)
        before = {p.name: p.read_bytes() for p in (self.root / "final-configs").iterdir()}
        self.assertEqual(export_online_linked_batch(batch), 2)
        self.assertEqual(before, {p.name: p.read_bytes() for p in (self.root / "final-configs").iterdir()})

    def test_resume_keeps_prior_bytes_and_exports_new_verified_version(self):
        older = self.version("v0")
        older["known_parameters"] = [{"name": "settings[nested]", "source": "POST", "location": "form"}]
        candidate, _ = self.write_state(versions=[older])
        batch = self.batch([candidate])
        self.assertEqual(export_online_linked_batch(batch), 1)
        before = {p: p.read_bytes() for p in (self.root / "final-configs").iterdir()}
        config = self.config()
        config["body_params"]["data"].append({"name": "new", "value": "fuzz"})
        config["body_params"]["fuzz"].append("new")
        newer = self.version("v1", config=config)
        newer["known_parameters"] = older["known_parameters"] + [{"name": "new", "source": "POST", "location": "form"}]
        self.write_state(versions=[older, newer])
        self.assertEqual(export_online_linked_batch(batch), 1)
        for path, content in before.items():
            self.assertEqual((path.parent / "superseded" / path.name).read_bytes(), content)
        self.assertEqual(Path(older["config_path"]).read_bytes(), next(iter(before.values())))
        row = json.loads((self.root / "final-config-summary.json").read_text())["candidates"][0]
        self.assertEqual(row["selected_version"], "v1")
        self.assertEqual(Path(row["config_path"]).read_bytes(), Path(newer["config_path"]).read_bytes())
        files = {p: p.read_bytes() for p in (self.root / "final-configs").glob("*.json")}
        self.assertEqual(len(files), 1)
        self.assertEqual(export_online_linked_batch(batch), 1)
        self.assertEqual(files, {p: p.read_bytes() for p in (self.root / "final-configs").glob("*.json")})


class NestedParameterReplayProofTests(unittest.TestCase):
    """A nested form key such as ``wpforms[id]`` reaches PHP as ``$_POST['wpforms']['id']``."""

    def replay(self, event_path, operation="empty", file="/var/www/html/wp-content/plugins/demo/demo.php"):
        field = {"bucket": "body_params", "name": "wpforms[id]", "canonical_callback": "Demo::submit"}
        request = {
            "http_method": "POST",
            "request_params": {
                # Request artifacts store the parsed $_POST (run wpforms-lite-20261207T165015Z).
                "body_params": {"action": "demo_submit", "wpforms": {"id": "1"}},
                "headers": {"Content-Type": "application/x-www-form-urlencoded"},
            },
        }
        zend = {"events": [{
            "source": "POST", "path": event_path, "operation": operation, "file": file,
            "callback_context": {"attributed": True, "root_callback": "Demo::submit", "depth": 0},
        }]}
        return parameter_replay_failures([field], request, zend), field

    def test_leaf_guard_on_nested_path_proves_bracket_field(self):
        failures, _ = self.replay(["wpforms", "id"])
        self.assertEqual(failures, [])

    def test_null_coalesce_in_the_plugin_proves_the_field(self):
        # $_POST['wpforms']['id'] ?? '' is how the plugin reads it, so the config must not be refused.
        self.assertEqual(self.replay(["wpforms", "id"], "null_coalesce")[0], [])
        failures, field = self.replay(["wpforms", "id"], "null_coalesce", "/var/www/fuzzer/hook_coverage/uopz_hook_wp.php")
        self.assertEqual(failures, [field])

    def test_parent_container_access_does_not_prove_leaf_field(self):
        # Only the guarded leaf proves the field; touching $_POST['wpforms'] says nothing about [id].
        failures, field = self.replay(["wpforms"])
        self.assertEqual(failures, [field])
