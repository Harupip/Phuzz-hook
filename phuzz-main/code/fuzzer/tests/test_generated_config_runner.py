import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

FUZZER_DIR = Path(__file__).resolve().parents[1]
if str(FUZZER_DIR) not in sys.path:
    sys.path.insert(0, str(FUZZER_DIR))

import hook_energy.seed_generation.generated_config_runner as generated_config_runner_module
from hook_energy.seed_generation.generated_config_runner import (
    STOP_ON_VULN_EXIT_CODE,
    classify_expected_auth_skips,
    format_recursive_summary,
    load_generated_configs,
    list_request_artifacts,
    list_zend_artifacts,
    load_request_artifact,
    main,
    run_generated_configs,
    _stop_reason_for_request_artifact,
)


class FakeRunner:
    def __init__(self, results):
        self.results = list(results)
        self.commands = []
        self.calls = []

    def __call__(self, command, **kwargs):
        self.commands.append(list(command))
        self.calls.append((list(command), kwargs))
        if command[:3] == ["docker", "rm", "-f"]:
            return subprocess.CompletedProcess(command, 0, "", "")
        result = self.results.pop(0)
        if isinstance(result, Exception):
            raise result
        return result


class FakeProcess:
    def __init__(self):
        self.returncode = None
        self.wait_calls = []

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.wait_calls.append(timeout)
        self.returncode = 0
        return self.returncode


class CleanupRunner(FakeRunner):
    """Docker answers for `rm -f` and `inspect`; a value that is an exception is raised."""

    def __init__(self, results=(), *, rm=(0, ""), inspect=(0, "")):
        super().__init__(list(results))
        self.rm, self.inspect = rm, inspect

    def __call__(self, command, **kwargs):
        if command[:3] in (["docker", "rm", "-f"], ["docker", "container", "inspect"]):
            self.commands.append(list(command))
            answer = self.rm if command[1] == "rm" else self.inspect
            if isinstance(answer, list):  # successive answers; the last one repeats
                answer = answer.pop(0) if len(answer) > 1 else answer[0]
            if callable(answer):  # answer depends on state at call time, e.g. whether the CLI exited
                answer = answer()
            if isinstance(answer, BaseException):
                raise answer
            # "{name}" in a stderr answer stands for the container the runner asked about.
            return subprocess.CompletedProcess(command, answer[0], "", answer[1].format(name=command[-1]))
        return super().__call__(command, **kwargs)


class StillRunningProcess(FakeProcess):
    """Keeps running until removed: a short wait times out the way Popen.wait does."""

    def wait(self, timeout=None):
        if timeout is not None and timeout < 30:
            self.wait_calls.append(timeout)
            raise subprocess.TimeoutExpired("docker", timeout)
        return super().wait(timeout)


class ExitsDuringGraceProcess(FakeProcess):
    """Still running at poll(), exits with `code` while the runner waits for it."""

    def __init__(self, code):
        super().__init__()
        self.code = code

    def wait(self, timeout=None):
        self.wait_calls.append(timeout)
        self.returncode = self.code
        return self.code


def completed(returncode):
    return subprocess.CompletedProcess(["docker"], returncode, "", "")


def generated_config(slug="generated-hooks/one", hook_name="wp_ajax_nopriv_demo", callback_id="cb-one", entrypoint_type=None):
    row = {"config_slug": slug, "hook_name": hook_name, "callback_id": callback_id}
    if entrypoint_type:
        row["entrypoint_type"] = entrypoint_type
    return row


class FakeArtifacts:
    def __init__(self, snapshots, payloads):
        self.snapshots = list(snapshots)
        self.payloads = payloads
        self.loaded = []

    def list(self):
        return set(self.snapshots.pop(0))

    def load(self, name):
        self.loaded.append(name)
        return self.payloads[name]


class GeneratedConfigRunnerTests(unittest.TestCase):
    def test_completed_response_without_target_callback_stops_only_when_enabled(self):
        """The gate replays a replay_only config: one request, redirects not followed
        (fuzzer.py sends allow_redirects=False), so a finished 3xx/4xx/5xx without the
        callback is final and waiting 30s adds nothing. The CLI may run configs that
        send several requests, so by default only HTTP 200 may stop the wait."""
        for status_code in (200, 302, 400, 403, 500):
            for enabled in (True, False):
                with self.subTest(status_code=status_code, enabled=enabled):
                    payload = {
                        "response": {"status_code": status_code},
                        "hook_coverage": {"registered_callbacks": {"cb-one": {"callback_id": "cb-one"}}},
                    }
                    kwargs = {"stop_on_error_response": True} if enabled else {}
                    self.assertEqual(_stop_reason_for_request_artifact(
                        generated_config(), "request-one.json", payload, lambda: {"request-one.json"}, **kwargs,
                    ), "request_completed" if enabled or status_code == 200 else None)

    def test_artifact_owned_by_run_requires_every_present_id_to_match(self):
        """Early stop on an error response needs proof the artifact is this run's:
        an empty run id accepts any artifact, and a run_id that disagrees with
        legacy_run_id is the conflict the runner reports as artifact_mismatch."""
        from hook_energy.seed_generation.generated_config_runner import _artifact_owned_by_run

        cases = (
            ({"legacy_run_id": "r"}, "r", True),
            ({"run_id": "r"}, "r", True),
            ({"legacy_run_id": "r", "run_id": "r"}, "r", True),
            ({"legacy_run_id": " r ", "run_id": "r"}, "r", True),
            ({"legacy_run_id": "r", "run_id": "other"}, "r", False),
            # A present key must match even when empty: a blank id proves nothing.
            ({"legacy_run_id": "r", "run_id": ""}, "r", False),
            ({"legacy_run_id": "r", "run_id": None}, "r", False),
            ({"legacy_run_id": "", "run_id": "r"}, "r", False),
            ({"legacy_run_id": "other"}, "r", False),
            ({}, "r", False),
            ({"legacy_run_id": "r"}, "", False),
            ("not-a-mapping", "r", False),
        )
        for payload, run_id, expected in cases:
            with self.subTest(payload=payload, run_id=run_id):
                self.assertIs(_artifact_owned_by_run(payload, run_id), expected)

    def _run_single_artifact(self, payload, *, run_id, process=None, timeout_seconds=0.001, on_artifact=None,
                             runner=None, **kwargs):
        process = process or StillRunningProcess()
        runner = runner or FakeRunner([])
        request_names = [set(), {"request-one.json"}]

        def list_requests():
            if not request_names:
                return {"request-one.json"}
            names = request_names.pop(0)
            if names and on_artifact is not None:
                on_artifact()  # the moment the runner first sees the artifact
            return names

        report = run_generated_configs(
            [generated_config()], timeout_seconds=timeout_seconds, legacy_run_id=run_id, stop_on_callback=True,
            process_factory=lambda *args, **kw: process, list_artifacts=list_requests,
            load_artifact=lambda name: payload, list_zend_artifacts=lambda: set(),
            poll_interval_seconds=0, run_command=runner, **kwargs,
        )
        return report["runs"][0], runner

    @staticmethod
    def _error_payload(status_code=400, **ids):
        # Shape of the astra-sites gate replays: callback neither registered nor executed.
        return {**ids, "response": {"status_code": status_code},
                "hook_coverage": {"registered_callbacks": {}, "executed_callbacks": {}, "blindspot_callbacks": {}}}

    def test_stop_on_error_response_stops_after_completed_400_without_expected_callback(self):
        row, _ = self._run_single_artifact(
            self._error_payload(legacy_run_id="current-run", run_id="current-run"),
            run_id="current-run", stop_on_error_response=True,
        )
        self.assertEqual(row["process_status"], "stopped_on_request")
        self.assertEqual(row["stop_reason"], "request_completed")
        self.assertEqual(row["validation_status"], "not_observed")
        self.assertFalse(row["callback_reached"])
        self.assertEqual(row["requests_created"], 1)

    def test_completed_response_keeps_process_exit_verdict(self):
        """A finished response must not hide a replay process that already exited:
        the gate reads `failed` as V0_REPLAY_PROCESS_FAILED, not a plugin result."""
        for status_code, code, expected in (
            (400, 1, "failed"), (400, STOP_ON_VULN_EXIT_CODE, "vuln_found"), (400, 0, "exited"),
            (200, 1, "failed"), (200, 0, "exited"),
        ):
            with self.subTest(status_code=status_code, code=code):
                process = FakeProcess()
                process.returncode = code
                row, runner = self._run_single_artifact(
                    self._error_payload(status_code, legacy_run_id="current-run", run_id="current-run"),
                    run_id="current-run", process=process, stop_on_error_response=True,
                    finding_artifact_loader=lambda name: {},
                )
                self.assertEqual(row["process_status"], expected)
                self.assertEqual(row["exit_code"], code)
                self.assertIsNone(row["stop_reason"])
                self.assertFalse(any(command[:3] == ["docker", "rm", "-f"] for command in runner.commands))
                if expected == "vuln_found":
                    # The finding is only read for vuln_found, so the early stop must not skip it.
                    self.assertEqual(row["finding_artifact"], {})

    def test_exit_grace_wait_never_exceeds_replay_deadline(self):
        """The grace wait is part of the replay budget, so the gate's own timeout
        still bounds the replay: full 0.5 s with room, capped to what is left,
        skipped once the deadline has passed. A fake clock pins each case."""
        for case, elapsed_at_artifact, expected_waits in (
            ("full grace", 0.0, [0.5]),
            ("capped by deadline", 4.8, [0.2]),
            ("deadline passed", 6.0, []),
        ):
            with self.subTest(case=case):
                clock = {"now": 100.0}
                process = StillRunningProcess()

                def reach_artifact(elapsed=elapsed_at_artifact):
                    clock["now"] = 100.0 + elapsed

                with patch.object(generated_config_runner_module.time, "monotonic", lambda: clock["now"]):
                    row, _ = self._run_single_artifact(
                        self._error_payload(legacy_run_id="current-run", run_id="current-run"),
                        run_id="current-run", process=process, stop_on_error_response=True,
                        timeout_seconds=5, on_artifact=reach_artifact,
                    )
                self.assertEqual(row["process_status"], "stopped_on_request")
                grace_waits = [timeout for timeout in process.wait_calls if timeout is not None and timeout < 30]
                self.assertEqual(len(grace_waits), len(expected_waits), grace_waits)
                for actual, expected in zip(grace_waits, expected_waits):
                    self.assertAlmostEqual(actual, expected, places=6)

    def test_stop_reports_runner_error_when_container_cleanup_fails(self):
        """A stop is only a stop once the container is gone. If `docker rm -f` fails
        and the container may still run, the replay keeps hitting WordPress, so the
        row must read as an infrastructure failure (gate: V0_REPLAY_PROCESS_FAILED)."""
        daemon_down = (1, "error during connect: dockerDesktopLinuxEngine")
        for stop, cleanup in (
            ("request_completed", {"rm": (1, "cannot remove container"), "inspect": (0, "")}),
            ("request_completed", {"rm": (1, "cannot remove container"), "inspect": daemon_down}),
            ("request_completed", {"rm": subprocess.TimeoutExpired("docker", 30), "inspect": (0, "")}),
            # Absence of some other container proves nothing about this one.
            ("request_completed", {"rm": (1, "removal of container {name} is already in progress"),
                                   "inspect": (1, "Error: No such container: {name}-other")}),
            ("window_elapsed", {"rm": (1, "cannot remove container"), "inspect": (0, "")}),
        ):
            with self.subTest(stop=stop, cleanup=cleanup):
                kwargs = {"stop_on_error_response": True} if stop == "request_completed" else {}
                row, _ = self._run_single_artifact(
                    self._error_payload(legacy_run_id="current-run", run_id="current-run"),
                    run_id="current-run", runner=CleanupRunner(**cleanup), **kwargs,
                )
                self.assertEqual(row["process_status"], "runner_error")
                self.assertTrue(row["validation_reason"].startswith("CONTAINER_CLEANUP_FAILED"),
                                row["validation_reason"])

    def test_stop_keeps_verdict_when_failed_rm_finds_container_gone(self):
        """`docker rm -f` also fails when the container already exited and was removed;
        that is a clean stop, so the verdict must not turn into an infrastructure error.
        Docker still has to confirm the absence after the CLI exits (inspect)."""
        gone = {"rm": (1, "Error response from daemon: No such container: {name}"),
                "inspect": (1, "Error: No such container: {name}")}
        for stop, expected, cleanup in (
            ("request_completed", "stopped_on_request", gone),
            ("window_elapsed", "window_elapsed", gone),
            ("request_completed", "stopped_on_request",
             {"rm": (1, "Error response from daemon: removal of container {name} is already in progress"),
              "inspect": (1, "Error: No such container: {name}")}),
        ):
            with self.subTest(stop=stop, cleanup=cleanup):
                kwargs = {"stop_on_error_response": True} if stop == "request_completed" else {}
                row, _ = self._run_single_artifact(
                    self._error_payload(legacy_run_id="current-run", run_id="current-run"),
                    run_id="current-run", runner=CleanupRunner(**cleanup), **kwargs,
                )
                self.assertEqual(row["process_status"], expected)

    def test_stop_keeps_verdict_when_container_removal_finishes_while_cli_exits(self):
        """Docker can still be `removing` the container while the CLI runs and finish
        while the runner waits for the CLI. Absence confirmed after that wait is a clean
        stop; only a container still present after the CLI exit is a cleanup failure."""
        process = StillRunningProcess()
        row, _ = self._run_single_artifact(
            self._error_payload(legacy_run_id="current-run", run_id="current-run"),
            run_id="current-run", process=process, stop_on_error_response=True,
            runner=CleanupRunner(
                rm=(1, "Error response from daemon: removal of container {name} is already in progress"),
                inspect=lambda: (1, "Error: No such container: {name}") if process.returncode is not None
                else (0, "removing"),
            ),
        )
        self.assertEqual(row["process_status"], "stopped_on_request")

    def test_container_appearing_after_rm_is_removed_once_cli_exits(self):
        """`docker rm -f` can answer "No such container" while the CLI is still creating
        the container; the container then runs on after the stop. Absence only proves
        cleanup once the CLI has exited, and a container that showed up is removed then.
        Only if that removal fails too does the row read CONTAINER_CLEANUP_FAILED."""
        absent = (1, "Error response from daemon: No such container: {name}")
        for case, rm_after_exit, expected in (
            ("late container removed", (0, ""), "window_elapsed"),
            ("late container survives", (1, "cannot remove container"), "runner_error"),
        ):
            with self.subTest(case=case):
                process = StillRunningProcess()

                def exited(after, before, process=process):
                    return lambda: after if process.returncode is not None else before

                runner = CleanupRunner(rm=exited(rm_after_exit, absent), inspect=exited((0, "running"), absent))
                row, _ = self._run_single_artifact(
                    self._error_payload(legacy_run_id="current-run", run_id="current-run"),
                    run_id="current-run", process=process, runner=runner,
                )
                self.assertEqual(row["process_status"], expected)
                self.assertEqual(sum(command[:3] == ["docker", "rm", "-f"] for command in runner.commands), 2)
                if expected == "runner_error":
                    self.assertTrue(row["validation_reason"].startswith("CONTAINER_CLEANUP_FAILED"),
                                    row["validation_reason"])

    def _run_with_failing_artifact_poll(self, error, runner):
        listings = [set(), error, set()]

        def list_requests():
            answer = listings.pop(0) if len(listings) > 1 else listings[0]
            if isinstance(answer, BaseException):
                raise answer
            return answer

        report = run_generated_configs(
            [generated_config()], timeout_seconds=5, legacy_run_id="current-run", stop_on_callback=True,
            process_factory=lambda *args, **kw: StillRunningProcess(), list_artifacts=list_requests,
            load_artifact=lambda name: {}, list_zend_artifacts=lambda: set(),
            poll_interval_seconds=0, run_command=runner,
        )
        return report["runs"][0]

    def test_artifact_poll_error_keeps_cleanup_failure_and_original_error(self):
        """A polling error must not hide a container that may still be running: the row
        has to read CONTAINER_CLEANUP_FAILED (gate: V0_REPLAY_PROCESS_FAILED) and still
        name the polling error that started the stop."""
        row = self._run_with_failing_artifact_poll(
            RuntimeError("Could not list hook coverage request artifacts"),
            CleanupRunner(rm=(1, "cannot remove container"), inspect=(0, "running")),
        )
        self.assertEqual(row["process_status"], "runner_error")
        self.assertTrue(row["validation_reason"].startswith("CONTAINER_CLEANUP_FAILED"), row["validation_reason"])
        self.assertIn("Could not list hook coverage request artifacts", row["validation_reason"])

    def test_artifact_poll_timeout_is_runner_error_not_replay_budget(self):
        """A `docker compose exec` timeout while reading artifacts is an I/O failure, not
        the replay budget running out. Read as window_elapsed, the gate would report
        V0_REPLAY_NO_ARTIFACT for a replay it never observed."""
        runner = CleanupRunner()
        row = self._run_with_failing_artifact_poll(subprocess.TimeoutExpired("docker", 30), runner)
        self.assertEqual(row["process_status"], "runner_error")
        self.assertEqual(sum(command[:3] == ["docker", "rm", "-f"] for command in runner.commands), 1)

    def test_blocking_run_timeout_reports_runner_error_when_container_cleanup_fails(self):
        """The non-callback path removes the container after subprocess timeout too."""
        runner = CleanupRunner([subprocess.TimeoutExpired("docker", 1)],
                               rm=(1, "cannot remove container"), inspect=(0, ""))
        report = run_generated_configs(
            [generated_config()], timeout_seconds=1, run_command=runner,
            list_artifacts=lambda: set(), list_zend_artifacts=lambda: set(),
        )
        row = report["runs"][0]
        self.assertEqual(row["process_status"], "runner_error")
        self.assertTrue(row["validation_reason"].startswith("CONTAINER_CLEANUP_FAILED"), row["validation_reason"])

    def test_completed_response_keeps_exit_during_grace_verdict(self):
        """PHP can write the request artifact before the fuzzer finishes the response.
        A crash right after that must still read as a process failure, not as
        V0_CALLBACK_NOT_REACHED, so the stop waits briefly for an exit first."""
        process = ExitsDuringGraceProcess(1)
        row, runner = self._run_single_artifact(
            self._error_payload(legacy_run_id="current-run", run_id="current-run"),
            # Budget left for the grace wait; the fake exits at once, so the test stays fast.
            run_id="current-run", process=process, stop_on_error_response=True, timeout_seconds=5,
        )
        self.assertEqual(row["process_status"], "failed")
        self.assertEqual(row["exit_code"], 1)
        self.assertIsNone(row["stop_reason"])
        self.assertFalse(any(command[:3] == ["docker", "rm", "-f"] for command in runner.commands))

    def test_completed_200_without_flag_keeps_legacy_stop(self):
        """The CLI leaves the flag off and keeps its existing 200 stop unchanged."""
        process = FakeProcess()
        process.returncode = 1
        row, _ = self._run_single_artifact(
            self._error_payload(200, legacy_run_id="current-run", run_id="current-run"),
            run_id="current-run", process=process,
        )
        self.assertEqual(row["process_status"], "stopped_on_request")
        self.assertEqual(row["stop_reason"], "request_completed")

    def test_error_response_keeps_waiting_without_enabled_owned_run(self):
        for case, ids, run_id, kwargs in (
            # Dropped earlier by _artifact_matches_run; guards the base run filter, not ownership.
            ("foreign run (base filter)", {"legacy_run_id": "other-run"}, "current-run",
             {"stop_on_error_response": True}),
            # The next two pass _artifact_matches_run and are stopped only by _artifact_owned_by_run.
            ("empty run id (ownership)", {"legacy_run_id": "current-run"}, "", {"stop_on_error_response": True}),
            ("id conflict (ownership)", {"legacy_run_id": "current-run", "run_id": "other-run"}, "current-run",
             {"stop_on_error_response": True}),
            ("flag off (CLI default)", {"legacy_run_id": "current-run", "run_id": "current-run"}, "current-run", {}),
        ):
            with self.subTest(case=case):
                row, _ = self._run_single_artifact(self._error_payload(**ids), run_id=run_id, **kwargs)
                self.assertEqual(row["process_status"], "window_elapsed")

    def test_error_response_stops_reached_callback_only_with_matching_zend(self):
        for status_code in (400, 403):
            for zend_names in ({"request-one.json"}, {"other-request.json"}):
                with self.subTest(status_code=status_code, zend_names=zend_names):
                    process = FakeProcess()
                    process.returncode = 0
                    payload = {
                        "legacy_run_id": "current-run",
                        "response": {"status_code": status_code},
                        "hook_coverage": {
                            "registered_callbacks": {"cb-one": {"callback_id": "cb-one"}},
                            "executed_callbacks": {"cb-one": {"callback_id": "cb-one"}},
                        },
                    }
                    snapshots = [set(), {"request-one.json"}]

                    def list_requests():
                        return snapshots.pop(0) if snapshots else {"request-one.json"}

                    report = run_generated_configs(
                        [generated_config()], timeout_seconds=1, legacy_run_id="current-run",
                        stop_on_callback=True, process_factory=lambda *args, **kwargs: process,
                        list_artifacts=list_requests, load_artifact=lambda name: payload,
                        list_zend_artifacts=lambda: zend_names,
                        poll_interval_seconds=0, run_command=FakeRunner([]),
                    )
                    row = report["runs"][0]
                    self.assertEqual(
                        row["process_status"],
                        "stopped_on_callback" if "request-one.json" in zend_names else "exited",
                    )
                    self.assertTrue(row["callback_reached"])
                    self.assertEqual(row["matched_artifact"], "request-one.json")

    def test_callback_stop_waits_for_final_response_status(self):
        for response in (None, {}, {"status_code": None}, {"status_code": "invalid"},
                         {"status_code": 0}, {"status_code": 100}, {"status_code": 600}):
            with self.subTest(response=response):
                payload = {
                    "response": response,
                    "hook_coverage": {"executed_callbacks": {"cb-one": {"callback_id": "cb-one"}}},
                }
                self.assertIsNone(_stop_reason_for_request_artifact(
                    generated_config(), "request-one.json", payload, lambda: {"request-one.json"},
                ))

    def test_callback_poll_ignores_foreign_run_before_current_request(self):
        for identity in ({"legacy_run_id": "old-run"}, {"run_id": "old-run"}, {}):
            for reached in (False, True):
                with self.subTest(identity=identity, foreign_callback_reached=reached):
                    coverage = {
                        "registered_callbacks": {"cb-one": {"callback_id": "cb-one"}},
                        "executed_callbacks": {"cb-one": {"callback_id": "cb-one"}},
                    }
                    foreign = {**identity, "response": {"status_code": 200},
                               "hook_coverage": {**coverage, "executed_callbacks": coverage["executed_callbacks"] if reached else {}}}
                    current = {"run_id": "current-run", "response": {"status_code": 200},
                               "hook_coverage": coverage}
                    artifacts = FakeArtifacts(
                        [set(), {"a-old.json"}, {"a-old.json", "b-current.json"}, {"a-old.json", "b-current.json"}],
                        {"a-old.json": foreign, "b-current.json": current},
                    )
                    report = run_generated_configs(
                        [generated_config()], timeout_seconds=1, legacy_run_id="current-run",
                        stop_on_callback=True, process_factory=lambda *args, **kwargs: FakeProcess(),
                        list_artifacts=artifacts.list, load_artifact=artifacts.load,
                        list_zend_artifacts=lambda: {"a-old.json", "b-current.json"},
                        poll_interval_seconds=0, run_command=FakeRunner([]),
                    )
                    row = report["runs"][0]
                    self.assertEqual(row["process_status"], "stopped_on_callback")
                    self.assertTrue(row["callback_reached"])
                    self.assertEqual(row["matched_artifact"], "b-current.json")
                    self.assertEqual(row["request_artifacts"], ["b-current.json"])
                    self.assertEqual(row["requests_created"], 1)

    def test_final_validation_ignores_foreign_run_with_same_callback(self):
        coverage = {"registered_callbacks": {"cb-one": {"callback_id": "cb-one"}},
                    "executed_callbacks": {"cb-one": {"callback_id": "cb-one"}}}
        foreign = {"legacy_run_id": "old-run", "hook_coverage": coverage}
        current = {"legacy_run_id": "current-run", "hook_coverage": {**coverage, "executed_callbacks": {}}}
        artifacts = FakeArtifacts(
            [set(), {"a-old.json", "b-current.json"}],
            {"a-old.json": foreign, "b-current.json": current},
        )
        report = run_generated_configs(
            [generated_config()], timeout_seconds=1, legacy_run_id="current-run",
            run_command=FakeRunner([completed(0)]), list_artifacts=artifacts.list, load_artifact=artifacts.load,
        )
        row = report["runs"][0]
        self.assertFalse(row["callback_reached"])
        self.assertEqual(row["validation_status"], "registered_not_executed")
        self.assertIsNone(row["matched_artifact"])
        self.assertEqual(row["request_artifacts"], ["b-current.json"])
        self.assertEqual(row["requests_created"], 1)

    def test_optional_fuzzer_node_id_is_forwarded_to_worker(self):
        runner = FakeRunner([completed(0)])
        artifacts = FakeArtifacts([set(), set()], {})

        run_generated_configs(
            [generated_config()],
            timeout_seconds=1,
            fuzzer_node_id=101,
            run_command=runner,
            list_artifacts=artifacts.list,
            load_artifact=artifacts.load,
        )

        self.assertIn("FUZZER_NODE_ID=101", runner.commands[0])

    def test_zend_callback_mode_stops_when_callback_and_zend_artifact_match(self):
        process = FakeProcess()
        runner = FakeRunner([])
        request_payload = {
            "response": {"status_code": 200},
            "hook_coverage": {
                "registered_callbacks": {"cb-one": {"callback_id": "cb-one"}},
                "executed_callbacks": {"cb-one": {"callback_id": "cb-one"}},
                "blindspot_callbacks": {},
            },
        }
        request_artifacts = FakeArtifacts(
            [set(), {"request-one.json"}, {"request-one.json"}, {"request-one.json"}],
            {"request-one.json": request_payload},
        )
        zend_artifacts = FakeArtifacts(
            [set(), {"request-one.json"}],
            {},
        )

        report = run_generated_configs(
            [generated_config()],
            timeout_seconds=30,
            stop_on_callback=True,
            process_factory=lambda *args, **kwargs: process,
            list_artifacts=request_artifacts.list,
            load_artifact=request_artifacts.load,
            list_zend_artifacts=zend_artifacts.list,
            poll_interval_seconds=0,
            run_command=runner,
        )

        row = report["runs"][0]
        self.assertEqual(row["process_status"], "stopped_on_callback")
        self.assertEqual(row["validation_status"], "callback_reached")
        self.assertEqual(row["matched_artifact"], "request-one.json")
        self.assertEqual(runner.commands[0][:3], ["docker", "rm", "-f"])
        self.assertEqual(process.wait_calls, [30])

    def test_zend_callback_mode_does_not_stop_without_matching_zend_artifact(self):
        process = FakeProcess()
        process.returncode = 0
        runner = FakeRunner([])
        request_payload = {
            "response": {"status_code": 200},
            "hook_coverage": {
                "registered_callbacks": {"cb-one": {"callback_id": "cb-one"}},
                "executed_callbacks": {"cb-one": {"callback_id": "cb-one"}},
                "blindspot_callbacks": {},
            },
        }
        request_artifacts = FakeArtifacts(
            [set(), {"request-one.json"}, {"request-one.json"}],
            {"request-one.json": request_payload},
        )
        zend_artifacts = FakeArtifacts([set(), set()], {})

        report = run_generated_configs(
            [generated_config()],
            timeout_seconds=30,
            stop_on_callback=True,
            process_factory=lambda *args, **kwargs: process,
            list_artifacts=request_artifacts.list,
            load_artifact=request_artifacts.load,
            list_zend_artifacts=zend_artifacts.list,
            poll_interval_seconds=0,
            run_command=runner,
        )

        self.assertEqual(report["runs"][0]["process_status"], "exited")
        self.assertEqual(process.wait_calls, [])

    def test_final_replay_uses_default_full_length_runner(self):
        runner = FakeRunner([completed(0)])
        request_payload = {
            "response": {"status_code": 200},
            "hook_coverage": {
                "registered_callbacks": {"cb-one": {"callback_id": "cb-one"}},
                "executed_callbacks": {"cb-one": {"callback_id": "cb-one"}},
                "blindspot_callbacks": {},
            },
        }
        request_artifacts = FakeArtifacts(
            [set(), {"request-one.json"}],
            {"request-one.json": request_payload},
        )

        report = run_generated_configs(
            [generated_config()],
            timeout_seconds=30,
            process_factory=lambda *args, **kwargs: self.fail("final replay must not poll for callbacks"),
            list_artifacts=request_artifacts.list,
            load_artifact=request_artifacts.load,
            run_command=runner,
        )

        row = report["runs"][0]
        self.assertFalse(report["stop_on_callback"])
        self.assertEqual(row["process_status"], "exited")
        self.assertIsNone(row["stop_reason"])
        self.assertEqual(row["validation_status"], "callback_reached")
        self.assertFalse(any(command[:3] == ["docker", "rm", "-f"] for command in runner.commands))

    def test_stop_on_callback_stops_after_completed_200_without_expected_callback(self):
        process = FakeProcess()
        runner = FakeRunner([])
        request_payload = {
            "response": {"status_code": 200},
            "hook_coverage": {
                "registered_callbacks": {"cb-one": {"callback_id": "cb-one"}},
                "executed_callbacks": {},
                "blindspot_callbacks": {},
            },
        }
        request_names = [set(), {"request-one.json"}]

        def list_requests():
            return request_names.pop(0) if request_names else {"request-one.json"}

        report = run_generated_configs(
            [generated_config()],
            timeout_seconds=0.001,
            stop_on_callback=True,
            process_factory=lambda *args, **kwargs: process,
            list_artifacts=list_requests,
            load_artifact=lambda name: request_payload,
            list_zend_artifacts=lambda: set(),
            poll_interval_seconds=0,
            run_command=runner,
        )

        row = report["runs"][0]
        self.assertEqual(row["process_status"], "stopped_on_request")
        self.assertEqual(row["stop_reason"], "request_completed")
        self.assertEqual(row["validation_status"], "registered_not_executed")
        self.assertEqual(row["requests_created"], 1)

    def test_expected_auth_skip_requires_reached_authenticated_counterpart(self):
        runs = [
            {
                "hook_name": "wp_ajax_nopriv_demo",
                "entrypoint_type": "ajax_unauthenticated",
                "process_status": "window_elapsed",
                "validation_status": "registered_not_executed",
                "callback_reached": False,
                "failure_category": "E. callback registered but not HTTP reachable",
            },
            {
                "hook_name": "wp_ajax_demo",
                "entrypoint_type": "ajax_authenticated",
                "process_status": "window_elapsed",
                "validation_status": "callback_reached",
                "callback_reached": True,
            },
        ]

        self.assertEqual(classify_expected_auth_skips(runs), 1)
        self.assertTrue(runs[0]["expected_auth_skip"])
        self.assertEqual(runs[0]["expected_auth_reason"], "authenticated_counterpart_reached")
        self.assertIsNone(runs[0]["failure_category"])

    def test_expected_auth_skip_does_not_mask_unpaired_or_failed_auth(self):
        runs = [
            {
                "hook_name": "wp_ajax_nopriv_unpaired",
                "entrypoint_type": "ajax_unauthenticated",
                "process_status": "window_elapsed",
                "validation_status": "registered_not_executed",
                "callback_reached": False,
            },
            {
                "hook_name": "wp_ajax_nopriv_failed",
                "entrypoint_type": "ajax_unauthenticated",
                "process_status": "window_elapsed",
                "validation_status": "registered_not_executed",
                "callback_reached": False,
            },
            {
                "hook_name": "wp_ajax_failed",
                "entrypoint_type": "ajax_authenticated",
                "process_status": "failed",
                "validation_status": "no_artifact",
                "callback_reached": False,
            },
        ]

        self.assertEqual(classify_expected_auth_skips(runs), 0)
        self.assertFalse(runs[0].get("expected_auth_skip", False))
        self.assertFalse(runs[1].get("expected_auth_skip", False))

    def test_expected_auth_skip_makes_generated_batch_success(self):
        runner = FakeRunner([completed(0), completed(0)])
        nopriv_artifact = {
            "hook_coverage": {
                "registered_callbacks": {"cb-nopriv": {"callback_id": "cb-nopriv"}},
                "executed_callbacks": {},
                "blindspot_callbacks": {},
            }
        }
        auth_artifact = {
            "hook_coverage": {
                "registered_callbacks": {"cb-auth": {"callback_id": "cb-auth"}},
                "executed_callbacks": {"cb-auth": {"callback_id": "cb-auth"}},
                "blindspot_callbacks": {},
            }
        }
        artifacts = FakeArtifacts(
            [set(), {"nopriv.json"}, {"nopriv.json"}, {"nopriv.json", "auth.json"}],
            {"nopriv.json": nopriv_artifact, "auth.json": auth_artifact},
        )

        report = run_generated_configs(
            [
                generated_config(
                    "generated-hooks/nopriv",
                    "wp_ajax_nopriv_demo",
                    "cb-nopriv",
                    "ajax_unauthenticated",
                ),
                generated_config(
                    "generated-hooks/auth",
                    "wp_ajax_demo",
                    "cb-auth",
                    "ajax_authenticated",
                ),
            ],
            timeout_seconds=5,
            run_command=runner,
            list_artifacts=artifacts.list,
            load_artifact=artifacts.load,
        )

        self.assertEqual(report["counts"]["callback_reached"], 1)
        self.assertEqual(report["counts"]["expected_auth_skip"], 1)
        self.assertEqual(report["runs"][0]["validation_status"], "registered_not_executed")
        self.assertTrue(report["runs"][0]["expected_auth_skip"])

    @patch("hook_energy.seed_generation.generated_config_runner.run_generated_configs")
    def test_main_returns_success_for_expected_auth_skip(self, run_configs):
        run_configs.return_value = {
            "runs": [{"callback_reached": False, "expected_auth_skip": True}],
            "counts": {
                "total": 1,
                "callback_reached": 0,
                "expected_auth_skip": 1,
                "process_failed": 0,
                "runner_error": 0,
                "vuln_found": 0,
            },
        }
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            source = root / "generated_config_summary.json"
            output = root / "generated_config_run_summary.json"
            source.write_text(json.dumps({"generated": []}), encoding="utf-8")

            with contextlib.redirect_stdout(io.StringIO()):
                result = main(
                    [
                        "--generated-config-summary",
                        str(source),
                        "--output-file",
                        str(output),
                    ]
                )

        self.assertEqual(result, 0)

    @patch("hook_energy.seed_generation.generated_config_runner.subprocess.run")
    def test_list_request_artifacts_uses_web_shared_tmpfs(self, run_command):
        run_command.return_value = subprocess.CompletedProcess(
            [],
            0,
            "b.json\na.json\n1789917600-request.json.tmp.715a3213\nnotes.txt\n",
            "",
        )

        self.assertEqual(list_request_artifacts(), {"a.json", "b.json"})
        command = run_command.call_args.args[0]
        self.assertEqual(command[:6], ["docker", "compose", "exec", "-T", "web", "sh"])
        self.assertIn("/shared-tmpfs/hook-coverage/requests", command[-1])
        self.assertEqual(run_command.call_args.kwargs["timeout"], 30)

    @patch("hook_energy.seed_generation.generated_config_runner.subprocess.run")
    def test_list_zend_artifacts_uses_web_shared_tmpfs(self, run_command):
        run_command.return_value = subprocess.CompletedProcess(
            [],
            0,
            "b.json\na.json\n.1789917600.123.tmp\nnotes.txt\n",
            "",
        )

        self.assertEqual(list_zend_artifacts(), {"a.json", "b.json"})
        command = run_command.call_args.args[0]
        self.assertEqual(command[:6], ["docker", "compose", "exec", "-T", "web", "sh"])
        self.assertIn("/shared/opcode-events", command[-1])

    @patch("hook_energy.seed_generation.generated_config_runner.subprocess.run")
    def test_load_request_artifact_reads_json_from_web(self, run_command):
        run_command.return_value = subprocess.CompletedProcess([], 0, '{"request_id":"one"}', "")

        self.assertEqual(load_request_artifact("one.json"), {"request_id": "one"})
        command = run_command.call_args.args[0]
        self.assertEqual(command[:6], ["docker", "compose", "exec", "-T", "web", "php"])
        self.assertEqual(command[-2:], ["--", "/shared-tmpfs/hook-coverage/requests/one.json"])

    @patch("hook_energy.seed_generation.generated_config_runner.time.sleep")
    def test_runner_retries_transient_artifact_read(self, sleep):
        runner = FakeRunner([completed(0)])
        artifacts = FakeArtifacts([set(), {"request-one.json"}], {})
        payload = {
            "response": {"status_code": 200},
            "hook_coverage": {
                "registered_callbacks": {"cb-one": {"callback_id": "cb-one"}},
                "executed_callbacks": {"cb-one": {"callback_id": "cb-one"}},
                "blindspot_callbacks": {},
            },
        }
        attempts = {"count": 0}

        def load_artifact(name):
            attempts["count"] += 1
            if attempts["count"] == 1:
                raise RuntimeError(f"artifact not ready: {name}.tmp.123")
            return payload

        report = run_generated_configs(
            [generated_config()],
            timeout_seconds=5,
            run_command=runner,
            list_artifacts=artifacts.list,
            load_artifact=load_artifact,
        )

        self.assertEqual(report["runs"][0]["validation_status"], "callback_reached")
        self.assertEqual(attempts["count"], 2)
        sleep.assert_called_once()

    def test_load_generated_configs_preserves_entries_and_order(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            summary_path = Path(tmp_dir) / "generated_config_summary.json"
            summary_path.write_text(
                json.dumps(
                    {
                        "generated": [
                            {"config_slug": "generated-hooks/one", "hook_name": "hook-one", "callback_id": "cb-one"},
                            {
                                "config_slug": "generated-hooks/two",
                                "hook_name": "hook-two",
                                "callback_id": "cb-two",
                                "entrypoint_type": "rest_route",
                                "resolved_method": "PATCH",
                                "candidate_methods": ["PATCH"],
                                "method_status": "resolved",
                                "method_confidence": "route_declared",
                                "route_declared_methods": ["PATCH"],
                                "seed_variant_id": "rest-patch",
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )

            self.assertEqual(
                load_generated_configs(summary_path),
                [
                    {"config_slug": "generated-hooks/one", "hook_name": "hook-one", "callback_id": "cb-one"},
                    {
                        "config_slug": "generated-hooks/two",
                        "hook_name": "hook-two",
                        "callback_id": "cb-two",
                        "entrypoint_type": "rest_route",
                        "resolved_method": "PATCH",
                        "candidate_methods": ["PATCH"],
                        "method_status": "resolved",
                        "method_confidence": "route_declared",
                        "route_declared_methods": ["PATCH"],
                        "seed_variant_id": "rest-patch",
                    },
                ],
            )

    def test_config_path_runs_relative_to_fuzzer_configs_dir(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            config_path = Path(tmp_dir) / "fuzzer" / "output" / "recursive-child-hooks" / "configs" / "child.json"
            config_path.parent.mkdir(parents=True)
            runner = FakeRunner([completed(0)])
            artifacts = FakeArtifacts([set(), set()], {})

            run_generated_configs(
                [{**generated_config(), "config_path": str(config_path)}],
                timeout_seconds=5,
                run_command=runner,
                list_artifacts=artifacts.list,
                load_artifact=artifacts.load,
            )

        self.assertIn("FUZZER_CONFIG=../output/recursive-child-hooks/configs/child", runner.commands[0])

    def test_load_config_slugs_rejects_malformed_generated_item(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            summary_path = Path(tmp_dir) / "generated_config_summary.json"
            summary_path.write_text(json.dumps({"generated": [{"config_slug": "one"}]}), encoding="utf-8")

            with self.assertRaisesRegex(ValueError, r"generated\[0\].hook_name"):
                load_generated_configs(summary_path)

    def test_nonzero_exit_is_recorded_and_later_config_still_runs(self):
        runner = FakeRunner([completed(3), completed(0)])
        artifacts = FakeArtifacts([set(), set(), set(), set()], {})

        report = run_generated_configs(
            [generated_config(), generated_config("generated-hooks/two", "hook-two", "cb-two")],
            timeout_seconds=5,
            run_command=runner,
            list_artifacts=artifacts.list,
            load_artifact=artifacts.load,
        )

        self.assertEqual([row["process_status"] for row in report["runs"]], ["failed", "exited"])
        self.assertEqual([row["validation_status"] for row in report["runs"]], ["no_artifact", "no_artifact"])
        self.assertEqual(report['runs'][0]['failure_category'], 'C. request mapping wrong')
        self.assertEqual(report["counts"]["process_failed"], 1)
        self.assertEqual(report["runs"][0]["exit_code"], 3)
        self.assertIn("FUZZER_CONFIG=generated-hooks/two", runner.commands[1])
        self.assertNotIn("capture_output", runner.calls[0][1])
        self.assertNotIn("text", runner.calls[0][1])

    def test_legacy_run_id_is_passed_to_each_generated_request(self):
        runner = FakeRunner([completed(0), completed(0)])
        artifacts = FakeArtifacts([set(), set(), set(), set()], {})

        report = run_generated_configs(
            [generated_config(), generated_config("generated-hooks/two", "hook-two", "cb-two")],
            timeout_seconds=5,
            legacy_run_id="legacy-123",
            run_command=runner,
            list_artifacts=artifacts.list,
            load_artifact=artifacts.load,
        )

        self.assertEqual(report["legacy_run_id"], "legacy-123")
        for command in runner.commands:
            self.assertIn("-e", command)
            self.assertIn("HOOKPHUZZ_LEGACY_RUN_ID=legacy-123", command)

    def test_stop_on_vuln_exit_is_recorded_as_vuln_found_not_failed(self):
        runner = FakeRunner([completed(57)])
        artifact = {
            "hook_coverage": {
                "registered_callbacks": {"cb-one": {"callback_id": "cb-one"}},
                "executed_callbacks": {"cb-one": {"callback_id": "cb-one", "fired_hook": "wp_ajax_nopriv_demo"}},
                "blindspot_callbacks": {},
            }
        }
        artifacts = FakeArtifacts([set(), {"request-one.json"}], {"request-one.json": artifact})

        report = run_generated_configs(
            [generated_config()],
            timeout_seconds=5,
            run_command=runner,
            list_artifacts=artifacts.list,
            load_artifact=artifacts.load,
            finding_artifact_loader=lambda name: None,
        )

        self.assertEqual(report["runs"][0]["process_status"], "vuln_found")
        self.assertEqual(report["runs"][0]["exit_code"], 57)
        self.assertEqual(report["runs"][0]["validation_status"], "callback_reached")
        self.assertEqual(report["counts"]["vuln_found"], 1)
        self.assertEqual(report["counts"]["process_failed"], 0)

    def test_vulnerability_artifact_is_attached_to_vuln_found_run(self):
        runner = FakeRunner([completed(57)])
        artifacts = FakeArtifacts([set(), {"request-one.json"}], {
            "request-one.json": {
                "hook_coverage": {
                    "registered_callbacks": {"cb-one": {"callback_id": "cb-one"}},
                    "executed_callbacks": {"cb-one": {"callback_id": "cb-one", "fired_hook": "wp_ajax_nopriv_demo"}},
                    "blindspot_callbacks": {},
                }
            }
        })
        finding = {
            "run_id": "legacy-123",
            "findings": [{
                "vuln_type": "SQLi",
                "mutated_param_name": "album_id",
                "payload": "PAYLOAD",
                "coverage_id": "coverage-123",
            }],
        }

        report = run_generated_configs(
            [generated_config()],
            timeout_seconds=5,
            legacy_run_id="legacy-123",
            run_command=runner,
            list_artifacts=artifacts.list,
            load_artifact=artifacts.load,
            finding_artifact_loader=lambda name: finding,
        )

        self.assertEqual(report["runs"][0]["finding_artifact"], finding)
        self.assertTrue(any("HOOKPHUZZ_FINDING_ARTIFACT=" in item for item in runner.commands[0]))

    def test_timeout_cleans_named_container_and_continues(self):
        runner = FakeRunner([subprocess.TimeoutExpired(["docker"], 5), completed(0)])
        artifact = {
            "hook_coverage": {
                "registered_callbacks": {"cb-one": {"callback_id": "cb-one"}},
                "executed_callbacks": {"cb-one": {"callback_id": "cb-one", "fired_hook": "wp_ajax_nopriv_demo"}},
                "blindspot_callbacks": {},
            }
        }
        artifacts = FakeArtifacts([set(), {"request-one.json"}, {"request-one.json"}, {"request-one.json"}], {"request-one.json": artifact})

        report = run_generated_configs(
            [generated_config(), generated_config("generated-hooks/two", "hook-two", "cb-two")],
            timeout_seconds=5,
            run_command=runner,
            list_artifacts=artifacts.list,
            load_artifact=artifacts.load,
        )

        self.assertEqual(report["runs"][0]["process_status"], "window_elapsed")
        self.assertEqual(report["runs"][0]["validation_status"], "callback_reached")
        self.assertEqual(report["runs"][0]["requests_created"], 1)
        self.assertEqual(report["runs"][1]["validation_status"], "no_artifact")
        self.assertEqual(report["runs"][0]["matched_artifact"], "request-one.json")
        self.assertEqual(artifacts.loaded, ["request-one.json"])
        container_name = report["runs"][0]["container_name"]
        cleanup_command = ["docker", "rm", "-f", container_name]
        self.assertIn(cleanup_command, runner.commands)
        cleanup_call = runner.calls[runner.commands.index(cleanup_command)]
        self.assertEqual(cleanup_call[1]["timeout"], 30)
        self.assertEqual(report["counts"]["callback_reached"], 1)
        self.assertEqual(report["counts"]["no_artifact"], 1)

    def test_rest_config_preserves_entrypoint_type_and_validates_callback_id(self):
        runner = FakeRunner([completed(0)])
        artifact = {
            "hook_coverage": {
                "registered_callbacks": {"cb-rest": {"callback_id": "cb-rest"}},
                "executed_callbacks": {
                    "cb-rest": {
                        "callback_id": "cb-rest",
                        "hook_name": "rest_route:demo/v1/items",
                        "entrypoint_type": "rest_route",
                    }
                },
                "blindspot_callbacks": {},
            }
        }
        artifacts = FakeArtifacts([set(), {"request-rest.json"}], {"request-rest.json": artifact})

        report = run_generated_configs(
            [generated_config("generated-hooks/rest", "rest_route:demo/v1/items", "cb-rest", "rest_route")],
            timeout_seconds=5,
            run_command=runner,
            list_artifacts=artifacts.list,
            load_artifact=artifacts.load,
        )

        self.assertEqual(report["runs"][0]["entrypoint_type"], "rest_route")
        self.assertEqual(report["runs"][0]["validation_status"], "callback_reached")

    def test_runner_error_is_recorded_and_later_config_still_runs(self):
        runner = FakeRunner([RuntimeError("boom"), completed(0)])
        artifacts = FakeArtifacts([set(), set(), set()], {})

        report = run_generated_configs(
            [generated_config(), generated_config("generated-hooks/two", "hook-two", "cb-two")],
            timeout_seconds=5,
            run_command=runner,
            list_artifacts=artifacts.list,
            load_artifact=artifacts.load,
        )

        self.assertEqual([row["process_status"] for row in report["runs"]], ["runner_error", "exited"])
        self.assertEqual(report["runs"][0]["validation_reason"], "boom")
        self.assertEqual(report["counts"]["runner_error"], 1)

    def test_recursive_summary_statuses_and_matched_artifact(self):
        reached = {
            "config_slug": "generated-hooks/one",
            "config_path": "fuzzer/output/recursive-child-hooks/configs/one.json",
            "hook_name": "hook-one",
            "callback_id": "cb-one",
            "process_status": "window_elapsed",
            "validation_status": "callback_reached",
            "validation_reason": "hit",
            "callback_reached": True,
            "request_artifacts": ["hit.json"],
            "matched_artifact": "hit.json",
            "duration_seconds": 1.2,
        }
        timed_out = {
            **reached,
            "config_slug": "generated-hooks/two",
            "hook_name": "hook-two",
            "callback_id": "cb-two",
            "process_status": "window_elapsed",
            "validation_status": "no_artifact",
            "validation_reason": "none",
            "callback_reached": False,
            "request_artifacts": [],
            "matched_artifact": None,
            "duration_seconds": 5.0,
        }
        failed = {**timed_out, "config_slug": "generated-hooks/three", "process_status": "failed"}
        errored = {**timed_out, "config_slug": "generated-hooks/four", "process_status": "runner_error"}

        summary = format_recursive_summary({"runs": [reached, timed_out, failed, errored]})

        self.assertEqual(summary["total_configs"], 4)
        self.assertEqual(summary["passed"], 1)
        self.assertEqual(summary["timed_out"], 1)
        self.assertEqual(summary["failed"], 2)
        self.assertEqual(
            [row["status"] for row in summary["results"]],
            ["callback_reached", "timed_out", "failed", "runner_error"],
        )
        self.assertEqual(summary["results"][0]["matched_artifact"], "hit.json")
        self.assertEqual(summary["results"][0]["config"], "fuzzer/output/recursive-child-hooks/configs/one.json")

    def test_main_writes_empty_success_summary(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            source = root / "generated_config_summary.json"
            output = root / "generated_config_run_summary.json"
            source.write_text(json.dumps({"generated": []}), encoding="utf-8")

            with contextlib.redirect_stdout(io.StringIO()):
                result = main(
                    [
                        "--generated-config-summary",
                        str(source),
                        "--output-file",
                        str(output),
                        "--timeout-seconds",
                        "5",
                    ]
                )

            self.assertEqual(result, 0)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(report["generated_config_summary"], str(source))
            self.assertEqual(report["counts"]["total"], 0)
            validation_result = root / 'validation_result.json'
            self.assertTrue(validation_result.exists())
            validation = json.loads(validation_result.read_text(encoding='utf-8'))
            self.assertEqual(validation['summary']['total'], 0)
            self.assertEqual(validation['validations'], [])

    def test_main_returns_two_for_malformed_summary(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            source = Path(tmp_dir) / "generated_config_summary.json"
            source.write_text(json.dumps({"generated": [{}]}), encoding="utf-8")

            with contextlib.redirect_stderr(io.StringIO()):
                result = main(
                    [
                        "--generated-config-summary",
                        str(source),
                        "--output-file",
                        str(Path(tmp_dir) / "run-summary.json"),
                    ]
                )

            self.assertEqual(result, 2)


class FindingArtifactLoaderTests(unittest.TestCase):
    """The loader reads a worker finding from the web container; a batch token adds one folder level."""

    TOKEN = "0123456789abcdef0123456789abcdef"

    def load(self, name, stdout='{"run_id": "run-v1"}'):
        calls = []

        def run(command, **kwargs):
            calls.append((command, kwargs))
            return subprocess.CompletedProcess(command, 0, stdout, "")

        from hook_energy.seed_generation import generated_config_runner as runner
        with patch.object(runner.subprocess, "run", run):
            return runner.load_finding_artifact(name), calls

    def test_flat_and_token_keys_read_one_file_in_the_finding_folder(self):
        for name in ("run-v1.json", f"{self.TOKEN}/run-v1.json"):
            with self.subTest(name=name):
                payload, calls = self.load(name)
                self.assertEqual(payload, {"run_id": "run-v1"})
                command, kwargs = calls[0]
                self.assertEqual(command[-1], f"/shared-tmpfs/fuzzer-findings/{name}")
                self.assertEqual((kwargs["timeout"], kwargs["encoding"]), (30, "utf-8"))

    def test_unicode_payload_is_decoded_as_utf8(self):
        payload, calls = self.load(f"{self.TOKEN}/run-v1.json", stdout='{"payload": "<svg onload=é ẁ>"}')
        self.assertEqual(payload["payload"], "<svg onload=é ẁ>")
        self.assertEqual(calls[0][1]["encoding"], "utf-8")

    def test_unsafe_keys_are_refused_before_docker_runs(self):
        bad = ["", "/etc/passwd", "../run-v1.json", f"{self.TOKEN}/../run-v1.json", f"{self.TOKEN}/a/run-v1.json",
               self.TOKEN + "\\run-v1.json", "not-a-token/run-v1.json", f"{self.TOKEN.upper()}/run-v1.json",
               f"{self.TOKEN}/run-v1.txt", f"{self.TOKEN}/", "..", f"{self.TOKEN}/.json"]
        for name in bad:
            with self.subTest(name=name):
                from hook_energy.seed_generation import generated_config_runner as runner
                with patch.object(runner.subprocess, "run", side_effect=AssertionError("docker ran")),                         self.assertRaises(ValueError):
                    runner.load_finding_artifact(name)


class GeneratedConfigPowerShellContractTests(unittest.TestCase):
    def test_wordpress_bootstrap_installs_country_state_city_dependency_before_target(self):
        script_path = FUZZER_DIR.parent / "web" / "applications" / "wordpress" / "init.sh"
        script = script_path.read_text(encoding="utf-8-sig")

        # Plugin ZIPs are resolved via resolve_plugin_zip since 66d67fdd; the dependency
        # must still be resolved and installed before the target plugin.
        self.assertIn("${WP_TARGET_PLUGIN} == 'country-state-city-auto-dropdown'", script)
        self.assertIn("contact_form_zip=$(resolve_plugin_zip contact-form-7)", script)
        dependency = './wp-cli.phar plugin install "${contact_form_zip}" --activate'
        target = './wp-cli.phar plugin install "${target_plugin_zip}" --activate'
        self.assertIn(dependency, script)
        self.assertLess(script.index(dependency), script.index(target))




    def test_zend_discovery_bootstraps_rest_routes_before_seed_export(self):
        script_path = FUZZER_DIR.parent / "scripts" / "wordpress" / "run-wordpress-phuzz.ps1"
        script = script_path.read_text(encoding="utf-8-sig")

        # The gateway step (REST bootstrap, or AGT with ONLINE_AGT_ALL_GATEWAYS=1) lives in invoke-online-linked.ps1.
        bootstrap = (script_path.parent / "invoke-online-linked.ps1").read_text(encoding="utf-8-sig")
        self.assertIn('Invoke-ZendRestRouteBootstrap -Url "http://localhost:8080/?rest_route=/"', bootstrap)
        self.assertLess(
            script.index("Invoke-PhuzzGatewayBootstrap -AgtAllGateways"),
            script.index("Export-LiveSeedSuggestions -ScriptRoot"),
        )

    def test_zend_runner_resets_shared_runtime_artifacts_before_starting_fuzzer(self):
        script_path = FUZZER_DIR.parent / "scripts" / "wordpress" / "run-wordpress-phuzz.ps1"
        script = script_path.read_text(encoding="utf-8-sig")

        self.assertIn("function Reset-ZendRuntimeArtifacts", script)
        self.assertIn("/shared-tmpfs/hook-coverage", script)
        self.assertIn("/shared/opcode-events", script)
        self.assertIn("/shared/hookphuzz-callback-registry.json", script)
        self.assertIn("Reset-ZendRuntimeArtifacts -ComposeArgs $composeArgs", script)
        self.assertLess(
            script.index("Reset-ZendRuntimeArtifacts -ComposeArgs $composeArgs"),
            script.index('Write-Host "Starting fuzzer container"'),
        )

    def test_zend_fixture_sends_exact_admin_post_action_request_before_seed_export(self):
        script_path = FUZZER_DIR.parent / "scripts" / "wordpress" / "run-wordpress-phuzz.ps1"
        script = script_path.read_text(encoding="utf-8-sig")

        self.assertIn("Invoke-ZendAdminPostFixtureProbe", script)
        self.assertIn('$PluginSlug -eq "hp-ap"', script)
        self.assertIn('action = "hookphuzz_admin_post_test"', script)
        self.assertIn('probe = "fixture_value"', script)
        self.assertIn('/wp-admin/admin-post.php', script)
        self.assertLess(
            script.index("Invoke-ZendAdminPostFixtureProbe"),
            script.index("Export-LiveSeedSuggestions"),
        )






    def test_wordpress_runner_uses_shared_bootstrap_config_for_linked_mode(self):
        runner_path = FUZZER_DIR.parent / "scripts" / "wordpress" / "run-wordpress-phuzz.ps1"
        runner = runner_path.read_text(encoding="utf-8-sig")
        config_path = FUZZER_DIR / "configs" / "wordpress" / "bootstrap-generated.json"
        self.assertTrue(config_path.exists())
        config = json.loads(config_path.read_text(encoding="utf-8-sig"))

        self.assertIn('"wordpress/bootstrap-generated"', runner)
        self.assertIn("$BootstrapConfigSlug", runner)
        self.assertIn("fuzzer\\configs\\{0}.json", runner)
        self.assertIn('$BootstrapConfigSlug.Replace("/", [System.IO.Path]::DirectorySeparatorChar)', runner)
        self.assertEqual(config["target"], "http://web/")
        self.assertEqual(config["methods"], ["GET"])
        self.assertEqual(config["query_params"]["fuzz"], ["hookphuzz_probe"])





if __name__ == "__main__":
    unittest.main()
