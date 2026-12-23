"""Per-candidate tmpfs purge.

2026-11-18: the 1 GB shared tmpfs filled during cookie-notice runs because no
candidate's request/Zend artifacts were ever removed. Later candidates then lost
their v0 evidence. Finished candidates must free their artifacts, and only theirs.
"""

import io
import json
from contextlib import redirect_stdout
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

FUZZER_DIR = Path(__file__).resolve().parents[1]
if str(FUZZER_DIR) not in sys.path:
    sys.path.insert(0, str(FUZZER_DIR))

from online_linked.coordination.campaign import build_argument_parser, run_online_linked
import online_linked.coordination.campaign as campaign_module
from online_linked.evidence import RUNTIME_PURGE_SCRIPT, purge_runtime_artifacts

PREFIX = "run-candidate-001-wp_ajax_x"


def setUpModule():
    """Every campaign reloads the registry into the web container; no test may reach the real Docker."""
    sync = patch("online_linked.coordination.campaign._sync_callback_registry_to_web")
    sync.start()
    unittest.addModuleCleanup(sync.stop)


def _artifact(run_id, request_id, plugin="fixture", field="run_id"):
    return {"request_id": request_id, field: run_id, "target_plugin": plugin}


@unittest.skipUnless(shutil.which("php"), "requires PHP CLI")
def _finding(run_id, *types, payload="<x>"):
    return {"run_id": run_id, "findings": [{"vuln_type": t, "payload": payload} for t in types]}


def tmpfs(*artifacts):
    """Fake collect_finding_artifacts over one shared tmpfs, with FINDING_COLLECT_SCRIPT's ownership rule."""
    def collect(**kwargs):
        prefix = kwargs["run_prefix"]
        return {"unreadable": 0, "artifacts": [dict(a) for a in artifacts
                                               if a["run_id"] == prefix or a["run_id"].startswith(prefix + "-")]}
    return collect


class PurgeScriptTests(unittest.TestCase):
    def run_script(self, root, prefix=PREFIX, plugin="fixture"):
        result = subprocess.run(
            [shutil.which("php"), "-n", "-r", RUNTIME_PURGE_SCRIPT, "--", prefix, plugin,
             str(root / "requests"), str(root / "zend")],
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return json.loads(result.stdout)

    def test_removes_only_this_candidates_request_and_zend_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requests").mkdir()
            (root / "zend").mkdir()
            requests = {
                "r1": _artifact(f"{PREFIX}-v0", "r1"),
                "r2": _artifact(f"{PREFIX}-v2-n3", "r2", field="legacy_run_id"),
                "r3": _artifact(PREFIX, "r3"),
                # Same index prefix without the "-" boundary belongs to another candidate.
                "keep_boundary": _artifact(f"{PREFIX}_other-v0", "keep_boundary"),
                "keep_next": _artifact("run-candidate-002-wp_ajax_y-v0", "keep_next"),
                "keep_plugin": _artifact(f"{PREFIX}-v0", "keep_plugin", plugin="other"),
                "keep_bootstrap": {"request_id": "keep_bootstrap", "run_id": "", "target_plugin": "fixture"},
            }
            for name, payload in requests.items():
                (root / "requests" / f"{name}.json").write_text(json.dumps(payload))
                (root / "zend" / f"{name}.json").write_text(json.dumps(payload))
            # Zend file whose request artifact was never written (e.g. tmpfs already full).
            (root / "zend" / "orphan.json").write_text(json.dumps(_artifact(f"{PREFIX}-v1", "orphan")))
            # A same-named Zend file owned by another run must survive: ownership is read
            # from each file's own metadata, never inferred from the request's name.
            (root / "requests" / "collide.json").write_text(json.dumps(_artifact(f"{PREFIX}-v0", "collide")))
            (root / "zend" / "collide.json").write_text(
                json.dumps(_artifact("run-candidate-002-wp_ajax_y-v0", "collide", plugin="other")))
            (root / "requests" / "r9.json.tmp.ab12").write_text("partial")
            (root / "requests" / "broken.json").write_text("{not json")

            stats = self.run_script(root)

            kept = {path.stem for path in (root / "requests").glob("*.json")}
            self.assertEqual(kept, {"keep_boundary", "keep_next", "keep_plugin", "keep_bootstrap", "broken"})
            kept_zend = {path.stem for path in (root / "zend").glob("*.json")}
            self.assertEqual(kept_zend, {"keep_boundary", "keep_next", "keep_plugin", "keep_bootstrap", "collide"})
            self.assertTrue((root / "requests" / "r9.json.tmp.ab12").exists(), "in-flight writes are not ours")
            self.assertEqual((stats["deleted_requests"], stats["deleted_zend"], stats["failed"]), (4, 4, 0))
            self.assertGreater(stats["freed_bytes"], 0)

    def test_empty_prefix_or_plugin_deletes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requests").mkdir()
            (root / "zend").mkdir()
            (root / "requests" / "r1.json").write_text(json.dumps(_artifact("", "r1")))
            for prefix, plugin in (("", "fixture"), (PREFIX, "")):
                with self.subTest(prefix=prefix, plugin=plugin):
                    self.assertEqual(self.run_script(root, prefix, plugin)["deleted_requests"], 0)
            self.assertTrue((root / "requests" / "r1.json").exists())


class PurgeTransportTests(unittest.TestCase):
    def test_runs_script_in_web_container_and_returns_stats(self):
        calls = []

        def run(command, **kwargs):
            calls.append((command, kwargs))
            return subprocess.CompletedProcess(command, 0, json.dumps(
                {"deleted_requests": 2, "deleted_zend": 2, "failed": 0, "freed_bytes": 10}), "")

        stats = purge_runtime_artifacts(run_prefix=PREFIX, plugin_slug="fixture", timeout=30, run_command=run)
        command, kwargs = calls[0]
        self.assertEqual(command[:5], ["docker", "compose", "exec", "-T", "web"])
        self.assertEqual(command[-4:], [PREFIX, "fixture", "/shared-tmpfs/hook-coverage/requests",
                                        "/shared/opcode-events"])
        self.assertEqual(kwargs["timeout"], 30)
        self.assertEqual(stats["deleted_requests"], 2)

    def test_failures_raise_runtime_error(self):
        cases = (
            lambda command, **kwargs: subprocess.CompletedProcess(command, 1, "", "daemon busy"),
            lambda command, **kwargs: subprocess.CompletedProcess(command, 0, "not json", ""),
            lambda command, **kwargs: (_ for _ in ()).throw(subprocess.TimeoutExpired(command, 30)),
        )
        for run in cases:
            with self.subTest(run=run), self.assertRaises(RuntimeError):
                purge_runtime_artifacts(run_prefix=PREFIX, plugin_slug="fixture", timeout=30, run_command=run)
        with self.assertRaises(ValueError):
            purge_runtime_artifacts(run_prefix="", plugin_slug="fixture", timeout=30, run_command=cases[0])


class CampaignPurgeTests(unittest.TestCase):
    STATUSES = ("BOUNDED_ONLINE_COMPLETE", "NOT_VERIFIED", "VULN_FOUND", "PARTIAL")

    def run_batch(self, root, *, keep, purge, statuses=None, resume=False, item_count=None, clock=None,
                  purge_only=False, collect=None, on_run=None, run_id="run"):
        statuses = self.STATUSES if statuses is None else statuses
        items = [{"hook_name": f"wp_ajax_fixture_{i}", "callback_id": f"cb-{i}", "seed": {"method": "GET"}}
                 for i in range(len(statuses) if item_count is None else item_count)]
        suggested = root / "suggested.json"
        suggested.write_text(json.dumps({"suggested_seeds": items}))
        registry = root / "registry.json"
        registry.write_text("{}")
        remaining = iter(statuses)
        self.tokens = []
        self.coordinator_kwargs = []
        coordinator_kwargs = self.coordinator_kwargs

        class FakeCoordinator:
            def __init__(self, **kwargs):
                tokens.append(kwargs.get("finding_run_token"))
                coordinator_kwargs.append(kwargs)
                self.state_path = root / f"state-{kwargs['legacy_run_id']}.json"
                self.state = {"terminal_status": next(remaining), "terminal_reason": "X", "versions": [],
                              "candidate_queue": []}

            def run(self):
                if on_run:
                    on_run()
                return 0

        args = SimpleNamespace(
            suggested_seeds=str(suggested), bootstrap_config="", config_root=str(root / "configs"),
            output_root=str(root / "output"), plugin_slug="fixture", legacy_run_id=run_id, max_seconds=2,
            max_versions=2, max_candidates=8, campaign_seconds=60, callback_registry=str(registry),
            service="fixture", keep_runtime_artifacts=keep, resume=resume, purge_only=purge_only,
            collect_findings=collect is not None,
        )
        tokens = self.tokens

        def collect_stamped(**kwargs):
            # A fake artifact without "run_token" stands for one this batch's workers wrote: it gets the token
            # the batch handed its coordinators. Tests set "run_token" (or None) to fake another batch's artifact.
            collected = collect(**kwargs)
            for artifact in collected.get("artifacts") or []:
                artifact.setdefault("run_token", tokens[-1] if tokens else None)
                if artifact["run_token"] is None:
                    del artifact["run_token"]
            return collected

        with patch("online_linked.coordination.campaign.OnlineLinkedCoordinator", FakeCoordinator), \
                patch("online_linked.coordination.campaign.purge_runtime_artifacts", purge),                 patch("online_linked.coordination.campaign.collect_finding_artifacts",
                      collect_stamped if collect else MagicMock(side_effect=AssertionError("collection is off"))), \
                patch("online_linked.coordination.campaign.export_online_linked_batch", return_value=0), \
                patch("online_linked.coordination.campaign.time.monotonic", clock or time.monotonic):
            self.exit_code = run_online_linked(args)
        return json.loads((root / "output/online-linked" / run_id / "batch-state.json").read_text())

    def test_finished_candidates_free_their_artifacts_unless_partial_or_vulnerable(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls = []

            def purge(**kwargs):
                calls.append(kwargs)
                return {"deleted_requests": 1, "deleted_zend": 1, "failed": 0, "freed_bytes": 5}

            state = self.run_batch(Path(tmp), keep=False, purge=purge)
            purged = [call["run_prefix"] for call in calls]
            by_status = {row["terminal_status"]: row for row in state["candidates"]}
            self.assertEqual(purged, [by_status["BOUNDED_ONLINE_COMPLETE"]["run_id"],
                                      by_status["NOT_VERIFIED"]["run_id"]])
            self.assertTrue(all(call["plugin_slug"] == "fixture" for call in calls))
            self.assertEqual(by_status["NOT_VERIFIED"]["runtime_artifact_purge"]["deleted_requests"], 1)
            # A finding stays reproducible and a PARTIAL candidate may still be resumed.
            self.assertNotIn("runtime_artifact_purge", by_status["VULN_FOUND"])
            self.assertNotIn("runtime_artifact_purge", by_status["PARTIAL"])

    def test_purge_failure_is_recorded_without_stopping_the_batch(self):
        with tempfile.TemporaryDirectory() as tmp:
            def purge(**kwargs):
                raise RuntimeError("RUNTIME_PURGE_FAILED: daemon busy")

            state = self.run_batch(Path(tmp), keep=False, purge=purge)
            self.assertEqual(len(state["candidates"]), len(self.STATUSES))
            first = state["candidates"][0]
            self.assertEqual(first["terminal_status"], "BOUNDED_ONLINE_COMPLETE")
            self.assertIn("daemon busy", first["runtime_artifact_purge"]["error"])

    def test_resume_retries_a_purge_interrupted_after_the_final_checkpoint(self):
        """The final checkpoint drops the candidate from the queue; a stop before the purge ends
        must not leave its artifacts in tmpfs for good."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def interrupted(**kwargs):
                raise KeyboardInterrupt

            with self.assertRaises(KeyboardInterrupt):
                self.run_batch(root, keep=False, purge=interrupted, statuses=("BOUNDED_ONLINE_COMPLETE",))
            saved = json.loads((root / "output/online-linked/run/batch-state.json").read_text())
            self.assertEqual(saved["candidates"][0]["runtime_artifact_purge"], {"status": "pending"})

            calls = []

            def purge(**kwargs):
                calls.append(kwargs)
                return {"deleted_requests": 3, "deleted_zend": 3, "failed": 0, "freed_bytes": 9}

            state = self.run_batch(root, keep=False, purge=purge, statuses=(), resume=True, item_count=1)
            self.assertEqual([call["run_prefix"] for call in calls], [saved["candidates"][0]["run_id"]])
            record = state["candidates"][0]["runtime_artifact_purge"]
            self.assertEqual((record["status"], record["deleted_requests"]), ("done", 3))

    def test_undeleted_files_keep_the_purge_retryable_on_resume(self):
        """A purge that left files behind is not done: --resume must try again."""
        for first in ({"deleted_requests": 2, "deleted_zend": 1, "failed": 1, "freed_bytes": 3},
                      RuntimeError("RUNTIME_PURGE_FAILED: daemon busy")):
            with self.subTest(first=first), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)

                def partial(**kwargs):
                    if isinstance(first, Exception):
                        raise first
                    return dict(first)

                saved = self.run_batch(root, keep=False, purge=partial, statuses=("NOT_VERIFIED",))
                self.assertEqual(saved["candidates"][0]["runtime_artifact_purge"]["status"], "failed")
                calls = []
                state = self.run_batch(root, keep=False, statuses=(), resume=True, item_count=1,
                                       purge=lambda **kwargs: calls.append(kwargs) or
                                       {"deleted_requests": 1, "deleted_zend": 0, "failed": 0, "freed_bytes": 1})
                self.assertEqual(len(calls), 1)
                self.assertEqual(state["candidates"][0]["runtime_artifact_purge"]["status"], "done")

    def test_resume_purge_retries_stay_within_the_campaign_budget(self):
        """Retries run before the queue resumes: they must not spend time the campaign no longer has.
        A retry skipped for lack of budget keeps its status for the next resume."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first_run = iter([RuntimeError("busy"), RuntimeError("busy"), KeyboardInterrupt()])

            def failing(**kwargs):
                raise next(first_run)

            with self.assertRaises(KeyboardInterrupt):
                self.run_batch(root, keep=False, purge=failing, statuses=("NOT_VERIFIED",) * 3)
            before = [row["runtime_artifact_purge"]["status"]
                      for row in json.loads((root / "output/online-linked/run/batch-state.json").read_text())
                      ["candidates"]]
            self.assertEqual(before, ["failed", "failed", "pending"])

            now = [1000.0]
            calls = []

            def slow(**kwargs):
                calls.append(kwargs)
                now[0] += 10_000  # this retry alone uses up the whole remaining budget
                return {"deleted_requests": 1, "deleted_zend": 1, "failed": 0, "freed_bytes": 2}

            state = self.run_batch(root, keep=False, purge=slow, statuses=(), resume=True, item_count=3,
                                   clock=lambda: now[0])
            self.assertEqual(len(calls), 1)
            self.assertLessEqual(calls[0]["timeout"], 60)
            self.assertGreater(calls[0]["timeout"], 0)
            after = [row["runtime_artifact_purge"]["status"] for row in state["candidates"]]
            self.assertEqual(after, ["done", "failed", "pending"])

            # The checkpoint now has no campaign time left, so a plain resume can never retry them.
            # --purge-only is the way out: cleanup is not campaign work and gets its own 60 s per candidate.
            calls.clear()
            campaign_status = state["campaign_status"]
            state = self.run_batch(root, keep=False, purge=lambda **kw: calls.append(kw) or {
                "deleted_requests": 1, "deleted_zend": 0, "failed": 0, "freed_bytes": 1},
                statuses=(), resume=True, item_count=3, clock=lambda: now[0], purge_only=True)
            self.assertEqual([call["timeout"] for call in calls], [60.0, 60.0])
            self.assertEqual([row["runtime_artifact_purge"]["status"] for row in state["candidates"]],
                             ["done", "done", "done"])
            self.assertEqual(state["campaign_status"], campaign_status, "cleanup must not rewrite the verdict")
            self.assertEqual(self.exit_code, 0)

    def test_purge_only_reports_purges_it_could_not_finish(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first_run = iter([RuntimeError("busy"), KeyboardInterrupt()])

            def failing(**kwargs):
                raise next(first_run)

            with self.assertRaises(KeyboardInterrupt):
                self.run_batch(root, keep=False, purge=failing, statuses=("NOT_VERIFIED",) * 2)

            def still_busy(**kwargs):
                raise RuntimeError("RUNTIME_PURGE_FAILED: still busy")

            state = self.run_batch(root, keep=False, purge=still_busy, statuses=(), resume=True, item_count=2,
                                   purge_only=True)
            self.assertEqual([row["runtime_artifact_purge"]["status"] for row in state["candidates"]],
                             ["failed", "failed"])
            self.assertEqual(self.exit_code, 1, "a cleanup that left files behind must not report success")

    def test_purge_only_does_not_sync_the_callback_registry(self):
        """Cleanup must not write the registry into the web container; a sync failure must not block it."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first_run = iter([RuntimeError("busy"), KeyboardInterrupt()])

            def failing(**kwargs):
                raise next(first_run)

            with self.assertRaises(KeyboardInterrupt):
                self.run_batch(root, keep=False, purge=failing, statuses=("NOT_VERIFIED",) * 2, item_count=3)
            saved = json.loads((root / "output/online-linked/run/batch-state.json").read_text())
            self.assertTrue(saved["pending_candidates"], "fixture needs a queued candidate to trigger the sync")

            calls = []
            sync = MagicMock(side_effect=RuntimeError("CALLBACK_REGISTRY_REFRESH_FAILED: web container is unavailable"))
            with patch("online_linked.coordination.campaign._sync_callback_registry_to_web", sync):
                state = self.run_batch(root, keep=False, purge=lambda **kw: calls.append(kw) or {
                    "deleted_requests": 1, "deleted_zend": 0, "failed": 0, "freed_bytes": 1},
                    statuses=(), resume=True, item_count=3, purge_only=True)
            sync.assert_not_called()
            self.assertEqual(len(calls), 2)
            self.assertEqual([row["runtime_artifact_purge"]["status"] for row in state["candidates"]],
                             ["done", "done"])

    def test_purge_only_requires_resume_and_purging(self):
        with tempfile.TemporaryDirectory() as tmp:
            for keep, resume in ((False, False), (True, True)):
                with self.subTest(keep=keep, resume=resume):
                    calls = []
                    with self.assertRaises(SystemExit):
                        self.run_batch(Path(tmp), keep=keep, purge=lambda **kw: calls.append(kw),
                                       statuses=(), resume=resume, item_count=0, purge_only=True)
                    self.assertEqual(calls, [])

    def test_keep_flag_disables_purge(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls = []
            state = self.run_batch(Path(tmp), keep=True, purge=lambda **kwargs: calls.append(kwargs))
            self.assertEqual(calls, [])
            self.assertTrue(all("runtime_artifact_purge" not in row for row in state["candidates"]))

    def test_each_finished_candidate_keeps_its_workers_findings(self):
        """Without STOP_ON_VULN a worker never exits 1337; its findings must still reach the run folder."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prefixes = []

            def collect(**kwargs):
                prefixes.append(kwargs["run_prefix"])
                if len(prefixes) != 1:
                    return {"artifacts": [], "unreadable": 0}
                run_id = kwargs["run_prefix"] + "-v1-n9"
                return {"unreadable": 0, "artifacts": [{"run_id": run_id, "findings": [
                    {"vuln_type": "XSS", "payload": "<x>"}, {"vuln_type": "XSS"}, {"vuln_type": "SQLi"}]}]}

            state = self.run_batch(root, keep=True, purge=MagicMock(), collect=collect)
            rows = state["candidates"]
            # Every terminal status is collected: a PARTIAL or VULN_FOUND worker may have found more.
            self.assertEqual(prefixes, [row["run_id"] for row in rows])
            first = rows[0]["vulnerability_findings"]
            self.assertEqual((first["status"], first["count"], first["by_type"]), ("done", 3, {"SQLi": 1, "XSS": 2}))
            saved = json.loads(Path(first["artifacts"][0]).read_text(encoding="utf-8"))
            self.assertEqual(saved["run_id"], rows[0]["run_id"] + "-v1-n9")
            self.assertEqual(Path(first["artifacts"][0]).parent, root / "output/online-linked/run/findings")
            self.assertEqual([row["vulnerability_findings"]["count"] for row in rows[1:]], [0, 0, 0])

    def test_finding_collection_failure_is_recorded_without_stopping_the_batch(self):
        with tempfile.TemporaryDirectory() as tmp:
            def collect(**kwargs):
                raise RuntimeError("FINDING_COLLECT_FAILED: daemon busy")

            state = self.run_batch(Path(tmp), keep=True, purge=MagicMock(), collect=collect)
            self.assertEqual(len(state["candidates"]), len(self.STATUSES))
            record = state["candidates"][0]["vulnerability_findings"]
            self.assertEqual(record["status"], "failed")
            self.assertIn("daemon busy", record["error"])

    def test_unreadable_finding_artifact_marks_collection_failed(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = self.run_batch(Path(tmp), keep=True, purge=MagicMock(), statuses=("NOT_VERIFIED",),
                                   collect=lambda **kw: {"artifacts": [], "unreadable": 1})
            record = state["candidates"][0]["vulnerability_findings"]
            self.assertEqual((record["status"], record["unreadable"]), ("failed", 1))

    def test_finding_write_failure_is_recorded_without_stopping_the_batch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blocker = root / "output/online-linked/run/findings"
            blocker.parent.mkdir(parents=True)
            blocker.write_text("not a folder")
            collect = lambda **kw: {"unreadable": 0, "artifacts": [
                {"run_id": kw["run_prefix"] + "-v1", "findings": [{"vuln_type": "XSS"}]}]}
            state = self.run_batch(root, keep=True, purge=MagicMock(), statuses=("NOT_VERIFIED",) * 2,
                                   collect=collect)
            self.assertEqual([row["terminal_status"] for row in state["candidates"]], ["NOT_VERIFIED"] * 2)
            record = state["candidates"][0]["vulnerability_findings"]
            self.assertEqual(record["status"], "failed")
            self.assertIn("error", record)

    def test_resume_keeps_findings_saved_by_an_earlier_pass(self):
        """A resumed PARTIAL candidate may find an empty tmpfs; its saved findings must still count."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            collect = lambda **kw: {"unreadable": 0, "artifacts": [
                {"run_id": kw["run_prefix"] + "-v1", "findings": [{"vuln_type": "XSS"}]}]}
            first = self.run_batch(root, keep=True, purge=MagicMock(), statuses=("PARTIAL",), collect=collect)
            self.assertEqual(first["candidates"][0]["vulnerability_findings"]["count"], 1)

            state = self.run_batch(root, keep=True, purge=MagicMock(), statuses=("BOUNDED_ONLINE_COMPLETE",),
                                   resume=True, item_count=1,
                                   collect=lambda **kw: {"unreadable": 0, "artifacts": [
                                       {"run_id": kw["run_prefix"] + "-v2", "findings": [{"vuln_type": "SQLi"}]}]})
            record = state["candidates"][0]["vulnerability_findings"]
            self.assertEqual(state["candidates"][0]["terminal_status"], "BOUNDED_ONLINE_COMPLETE")
            self.assertEqual((record["count"], record["by_type"]), (2, {"SQLi": 1, "XSS": 1}))
            self.assertEqual(len(record["artifacts"]), 2)

    def _partial_then_resume(self, root, first, second, between=lambda run_id: None):
        state = self.run_batch(root, keep=True, purge=MagicMock(), statuses=("PARTIAL",), collect=first)
        between(state["candidates"][0]["run_id"])
        return self.run_batch(root, keep=True, purge=MagicMock(), statuses=("BOUNDED_ONLINE_COMPLETE",),
                              resume=True, item_count=1, collect=second)

    def test_bad_saved_artifacts_are_unreadable_not_silent_or_fatal(self):
        """Corrupt JSON read as 'done, 0'; findings: 42 crashed the batch with TypeError."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            findings = root / "output/online-linked/run/findings"

            def corrupt(run_id):
                findings.mkdir(parents=True, exist_ok=True)
                (findings / f"{run_id}-v1.json").write_text("{not json")
                (findings / f"{run_id}-v2.json").write_text(json.dumps({"run_id": run_id + "-v2", "findings": 42}))
                # Another candidate's broken file is not this candidate's problem (and is never opened).
                (findings / "run-candidate-009-wp_ajax_other-v1.json").write_text("{not json")

            empty = lambda **kw: {"artifacts": [], "unreadable": 0}
            state = self._partial_then_resume(root, empty, empty, between=corrupt)
            self.assertEqual(state["candidates"][0]["terminal_status"], "BOUNDED_ONLINE_COMPLETE")
            record = state["candidates"][0]["vulnerability_findings"]
            self.assertEqual((record["status"], record["count"], record["unreadable"]), ("failed", 0, 2))

    def test_failed_overwrite_keeps_reporting_the_saved_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            one = lambda **kw: {"unreadable": 0, "artifacts": [
                {"run_id": kw["run_prefix"] + "-v1", "findings": [{"vuln_type": "XSS"}]}]}
            two = lambda **kw: {"unreadable": 0, "artifacts": [
                {"run_id": kw["run_prefix"] + "-v1", "findings": [{"vuln_type": "XSS"}, {"vuln_type": "SQLi"}]}]}
            real_write = campaign_module._write_json

            def locked(path, payload):
                if "findings" in str(path):
                    raise PermissionError("locked")
                return real_write(path, payload)

            first = self.run_batch(root, keep=True, purge=MagicMock(), statuses=("PARTIAL",), collect=one)
            saved = first["candidates"][0]["vulnerability_findings"]["artifacts"]
            with patch("online_linked.coordination.campaign._write_json", locked):
                state = self.run_batch(root, keep=True, purge=MagicMock(), statuses=("BOUNDED_ONLINE_COMPLETE",),
                                       resume=True, item_count=1, collect=two)
            record = state["candidates"][0]["vulnerability_findings"]
            self.assertEqual(record["status"], "failed")
            self.assertIn("FINDING_WRITE_FAILED", record["error"])
            # The report must point at what is on disk, not at a copy that was never written.
            self.assertEqual((record["artifacts"], record["by_type"]), (saved, {"XSS": 1}))

    def test_fresh_run_refuses_a_run_id_that_already_has_findings(self):
        """Without --resume, findings left by an earlier batch would be reported as this batch's."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            one = lambda **kw: {"unreadable": 0, "artifacts": [
                {"run_id": kw["run_prefix"] + "-v1", "findings": [{"vuln_type": "XSS"}]}]}
            self.run_batch(root, keep=True, purge=MagicMock(), statuses=("NOT_VERIFIED",), collect=one)
            before = (root / "output/online-linked/run/batch-state.json").read_bytes()
            with self.assertRaises(SystemExit) as raised:
                self.run_batch(root, keep=True, purge=MagicMock(), statuses=("NOT_VERIFIED",),
                               collect=lambda **kw: {"artifacts": [], "unreadable": 0})
            self.assertIn("--resume", str(raised.exception))
            self.assertEqual((root / "output/online-linked/run/batch-state.json").read_bytes(), before)

    def test_fresh_run_refuses_a_checkpointed_run_id_even_without_saved_findings(self):
        """A batch that ran out of budget leaves its findings only in tmpfs; a fresh batch would collect them."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            empty = lambda **kw: {"artifacts": [], "unreadable": 0}
            self.run_batch(root, keep=True, purge=MagicMock(), statuses=("NOT_VERIFIED",), collect=empty)
            self.assertFalse(any((root / "output/online-linked/run/findings").glob("*.json")))
            with self.assertRaises(SystemExit) as raised:
                self.run_batch(root, keep=True, purge=MagicMock(), statuses=("NOT_VERIFIED",), collect=empty)
            self.assertIn("--resume", str(raised.exception))

    def test_tmpfs_findings_of_another_batch_with_the_same_run_id_are_not_counted(self):
        """tmpfs is shared by every --output-root: a batch reusing the run ID counted the other batch's finding,
        even one written after this batch started (a start-up snapshot cannot see it)."""
        cid = "run-candidate-001-wp_ajax_fixture_0"
        other_batch = {**_finding(f"{cid}-v1", "XSS", payload="other"), "run_token": "another-batch"}
        older_worker = {**_finding(f"{cid}-v2", "XSS", payload="old"), "run_token": None}  # written before tokens
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = self.run_batch(root, keep=True, purge=MagicMock(), statuses=("NOT_VERIFIED",),
                                   collect=tmpfs(other_batch, older_worker, _finding(f"{cid}-v3", "SQLi")))
            record = state["candidates"][0]["vulnerability_findings"]
            # Only what this batch's workers wrote: v3.
            self.assertEqual((record["status"], record["count"], record["by_type"]), ("done", 1, {"SQLi": 1}))
            self.assertEqual([Path(a).name for a in record["artifacts"]], [f"{cid}-v3.json"])

    def test_resume_handles_pre_namespace_and_pre_token_checkpoints(self):
        """Checkpoints written before token folders (token, flat files) or before tokens (no token at all)."""
        cid = "run-candidate-001-wp_ajax_fixture_0"
        state_file = lambda root: root / "output/online-linked/run/batch-state.json"
        findings = lambda root: root / "output/online-linked/run/findings"
        empty = lambda **kw: {"artifacts": [], "unreadable": 0}
        with tempfile.TemporaryDirectory() as tmp:
            # Checkpoint already has a token: its workers may have written flat files with that token.
            root, calls = Path(tmp), []
            first = self.run_batch(root, keep=True, purge=MagicMock(), statuses=("PARTIAL",), collect=empty)
            self.assertIs(self.coordinator_kwargs[0]["include_tokened_flat"], False)  # fresh: token folders only
            token = first["finding_run_token"]
            self.run_batch(root, keep=True, purge=MagicMock(), statuses=("BOUNDED_ONLINE_COMPLETE",), resume=True,
                           item_count=1, collect=lambda **kw: calls.append(kw) or empty())
            self.assertEqual([(c["run_token"], c["include_tokened_flat"]) for c in calls], [(token, True)])
            self.assertEqual([(k["finding_run_token"], k["include_tokened_flat"]) for k in self.coordinator_kwargs],
                             [(token, True)])
        with tempfile.TemporaryDirectory() as tmp:
            # Checkpoint from before tokens: earlier host copies have no token; tmpfs copies cannot be proven ours.
            root, calls = Path(tmp), []
            one = lambda **kw: {"unreadable": 0, "artifacts": [_finding(f"{cid}-v1", "XSS")]}
            self.run_batch(root, keep=True, purge=MagicMock(), statuses=("PARTIAL",), collect=one)
            saved = json.loads(state_file(root).read_text(encoding="utf-8"))
            del saved["finding_run_token"]
            state_file(root).write_text(json.dumps(saved), encoding="utf-8")
            host_v1 = findings(root) / f"{cid}-v1.json"
            host_v1.write_text(json.dumps(_finding(f"{cid}-v1", "XSS")), encoding="utf-8")  # pre-token host copy
            (findings(root) / f"{cid}-v2.json").write_text(json.dumps(
                {**_finding(f"{cid}-v2", "XSS"), "run_token": "f" * 32}), encoding="utf-8")  # another batch's

            def tmpfs_after_upgrade(**kw):
                calls.append(kw)
                return {"unreadable": 0, "artifacts": [
                    _finding(f"{cid}-v1", "XSS"),                              # same worker again: count once
                    {**_finding(f"{cid}-v3", "XSS"), "run_token": None},       # no token
                    {**_finding(f"{cid}-v4", "XSS"), "run_token": "e" * 32},   # wrong token
                    _finding(f"{cid}-v5", "SQLi")]}

            resumed = self.run_batch(root, keep=True, purge=MagicMock(), statuses=("PARTIAL",), resume=True,
                                     item_count=1, collect=tmpfs_after_upgrade)
            new_token = resumed["finding_run_token"]
            self.assertRegex(new_token, r"^[0-9a-f]{32}$")
            self.assertEqual([(c["run_token"], c["include_tokened_flat"]) for c in calls], [(new_token, False)])
            self.assertEqual([(k["finding_run_token"], k["include_tokened_flat"]) for k in self.coordinator_kwargs],
                             [(new_token, False)])
            record = resumed["candidates"][0]["vulnerability_findings"]
            self.assertEqual((record["count"], record["by_type"]), (2, {"SQLi": 1, "XSS": 1}))
            self.assertEqual(sorted(Path(a).name for a in record["artifacts"]), [f"{cid}-v1.json", f"{cid}-v5.json"])
            # The token is saved before any worker starts and stays the same on the next resume.
            again = self.run_batch(root, keep=True, purge=MagicMock(), statuses=("BOUNDED_ONLINE_COMPLETE",),
                                   resume=True, item_count=1, collect=empty)
            self.assertEqual(again["finding_run_token"], new_token)
            self.assertEqual(self.coordinator_kwargs[0]["finding_run_token"], new_token)
            self.assertEqual(again["candidates"][0]["vulnerability_findings"]["by_type"], {"SQLi": 1, "XSS": 1})

    def test_each_batch_hands_its_workers_its_own_finding_token_and_resume_keeps_it(self):
        """Two batches with one --legacy-run-id must never share a token; a resumed batch is the same batch."""
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as other:
            empty = lambda **kw: {"artifacts": [], "unreadable": 0}
            first = self.run_batch(Path(tmp), keep=True, purge=MagicMock(), statuses=("PARTIAL",), collect=empty)
            first_tokens = list(self.tokens)
            resumed = self.run_batch(Path(tmp), keep=True, purge=MagicMock(), statuses=("BOUNDED_ONLINE_COMPLETE",),
                                     resume=True, item_count=1, collect=empty)
            resumed_tokens = list(self.tokens)
            self.run_batch(Path(other), keep=True, purge=MagicMock(), statuses=("PARTIAL",), collect=empty)
            token = first["finding_run_token"]
            self.assertTrue(token)
            self.assertEqual((first_tokens, resumed_tokens, resumed["finding_run_token"]), ([token], [token], token))
            self.assertEqual(len(self.tokens), 1)
            self.assertTrue(self.tokens[0])
            self.assertNotEqual(self.tokens[0], token)

    def test_tmpfs_findings_of_other_batch_ids_never_block_a_fresh_batch(self):
        """Batch "run" was refused for leftovers of "run-alt" and of "run-candidate-001-alt"."""
        others = [_finding(r, "XSS") for r in ("run-alt-candidate-001-wp_ajax_fixture_0-v1",
                                                "run-candidate-001-alt-candidate-001-wp_ajax_x-v1")]
        with tempfile.TemporaryDirectory() as tmp:
            state = self.run_batch(Path(tmp), keep=True, purge=MagicMock(), statuses=("NOT_VERIFIED",),
                                   collect=tmpfs(*others))
            self.assertEqual(state["candidates"][0]["vulnerability_findings"]["count"], 0)

    def test_wrapper_run_id_of_a_plugin_slug_with_candidate_runs(self):
        """The wrapper builds "<plugin slug>-<timestamp>"; slug wp-candidate-jobs was refused by the CLI."""
        run_id = "wp-candidate-jobs-20261123T000000Z"
        cid = f"{run_id}-candidate-001-wp_ajax_fixture_0"
        with tempfile.TemporaryDirectory() as tmp:
            state = self.run_batch(Path(tmp), keep=True, purge=MagicMock(), statuses=("NOT_VERIFIED",),
                                   collect=tmpfs(_finding(f"{cid}-v1", "XSS")), run_id=run_id)
            self.assertEqual(state["candidates"][0]["vulnerability_findings"]["by_type"], {"XSS": 1})

    def test_console_reports_candidates_never_collected(self):
        """A candidate finished before collection existed must not read as 'collected, nothing found'."""
        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            with redirect_stdout(out):
                self.run_batch(Path(tmp), keep=True, purge=MagicMock(), statuses=("NOT_VERIFIED",) * 2)
            line = next(l for l in out.getvalue().splitlines() if l.startswith("Online-linked vulnerability findings"))
            self.assertIn("not collected for 2 candidate(s)", line)

    def test_console_reports_saved_artifacts_and_failed_collections(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blocker = root / "output/online-linked/run/findings"
            blocker.parent.mkdir(parents=True)
            blocker.write_text("not a folder")
            collect = lambda **kw: {"unreadable": 0, "artifacts": [
                {"run_id": kw["run_prefix"] + "-v1", "findings": [{"vuln_type": "XSS"}]}]}
            out = io.StringIO()
            with redirect_stdout(out):
                self.run_batch(root, keep=True, purge=MagicMock(), statuses=("NOT_VERIFIED",) * 2, collect=collect)
            line = next(l for l in out.getvalue().splitlines() if l.startswith("Online-linked vulnerability findings"))
            # Nothing reached disk: the line must not read as if the findings were saved.
            self.assertIn("; 0 artifact(s) saved", line)
            self.assertIn("collection failed for 2 candidate(s)", line)

    def test_finding_collection_stays_within_the_campaign_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            now = [1000.0]
            timeouts = []

            def collect(**kwargs):
                timeouts.append(kwargs["timeout"])
                now[0] += 40
                return {"artifacts": [], "unreadable": 0}

            self.run_batch(Path(tmp), keep=True, purge=MagicMock(), statuses=("NOT_VERIFIED",) * 3,
                           collect=collect, clock=lambda: now[0])
            self.assertEqual(timeouts, [60.0, 20.0])  # campaign_seconds=60

    def test_finding_collection_after_the_budget_is_recorded_as_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            now = [1000.0]
            calls = []

            def overrun():
                now[0] += 100

            state = self.run_batch(Path(tmp), keep=True, purge=MagicMock(), statuses=("NOT_VERIFIED",),
                                   collect=lambda **kw: calls.append(kw), clock=lambda: now[0], on_run=overrun)
            self.assertEqual(calls, [])
            record = state["candidates"][0]["vulnerability_findings"]
            self.assertEqual((record["status"], record["error"]), ("failed", "FINDING_COLLECT_BUDGET_EXPIRED"))

    def test_parser_collects_findings_by_default(self):
        required = ['--suggested-seeds', 's', '--config-root', 'c', '--output-root', 'o',
                    '--plugin-slug', 'p', '--legacy-run-id', 'r', '--callback-registry', 'g']
        self.assertIs(build_argument_parser().parse_args(required).collect_findings, True)

    def test_parser_purges_by_default(self):
        required = ['--suggested-seeds', 's', '--config-root', 'c', '--output-root', 'o',
                    '--plugin-slug', 'p', '--legacy-run-id', 'r', '--callback-registry', 'g']
        self.assertIs(build_argument_parser().parse_args(required).keep_runtime_artifacts, False)
        self.assertIs(build_argument_parser().parse_args(
            required + ['--keep-runtime-artifacts']).keep_runtime_artifacts, True)


if __name__ == "__main__":
    unittest.main()
