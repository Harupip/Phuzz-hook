"""Per-candidate vulnerability finding collection.

2026-11-23: online-linked never reported a vulnerability. Workers run with
HOOKPHUZZ_STOP_ON_VULN=0, so they never exit 1337, and the coordinator only read a
worker's finding artifact on that exit. The worker's own output folder is removed by
the next worker that reuses its node ID, so XSS findings from the older experiments
(Popup Builder, ProfilePress, WPvivid, Max Mega Menu, Shortcodes Ultimate) could not
show up. Each finished candidate must keep its workers' findings in the run folder.
"""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

FUZZER_DIR = Path(__file__).resolve().parents[1]
if str(FUZZER_DIR) not in sys.path:
    sys.path.insert(0, str(FUZZER_DIR))

from core.finding_artifact import write_finding_artifact
from online_linked.coordination.worker import worker_start_command
from online_linked.coordinator import OnlineLinkedCoordinator
from online_linked.evidence import FINDING_COLLECT_SCRIPT, collect_finding_artifacts

PREFIX = "run-candidate-001-wp_ajax_x"
TMPFS = "/shared-tmpfs/fuzzer-findings"
TOKEN_A = "0123456789abcdef0123456789abcdef"
TOKEN_B = "fedcba9876543210fedcba9876543210"


def _worker_artifact_path(worker_run_id, token):
    """HOOKPHUZZ_FINDING_ARTIFACT exactly as the worker start command (node 1 and parallel nodes) passes it."""
    command = worker_start_command({"version": "v1", "worker_run_id": worker_run_id, "handoff_key": "k"},
                                   container_name="c", runtime_slug="s", service="svc", priority_seed=None,
                                   finding_run_token=token)
    env = dict(command[i + 1].split("=", 1) for i, part in enumerate(command) if part == "-e")
    return env["HOOKPHUZZ_FINDING_ARTIFACT"]


def _write_like_worker(root, worker_run_id, token, *types):
    """Run the real writer at the worker's path, mapped from the tmpfs into root."""
    path = _worker_artifact_path(worker_run_id, token)
    assert path.startswith(TMPFS + "/"), path
    write_finding_artifact(root / path[len(TMPFS) + 1:], run_id=worker_run_id, fuzzer_id=101,
                           findings=[{"vuln_type": t, "payload": token} for t in types], run_token=token)
    return path


def _finding_artifact(run_id, *types):
    return {"schema_version": 1, "run_id": run_id, "fuzzer_id": 101,
            "findings": [{"vuln_type": t, "run_id": run_id, "payload": "<x>"} for t in types]}


def _local_php(root):
    """collect_finding_artifacts' command run by the host PHP, with the tmpfs folder mapped to root."""
    def run(command, **kwargs):
        args = command[command.index("--") + 1:]
        args[1] = str(root)
        return subprocess.run([shutil.which("php"), "-n", "-r", FINDING_COLLECT_SCRIPT, "--", *args], **kwargs)
    return run


def _attach(token, loader, *, flat=False, run_id=f"{PREFIX}-v1"):
    """The coordinator's own attach step on a minimal host: one version and its worker record."""
    host = SimpleNamespace(load_finding_artifact=loader, finding_run_token=token, include_tokened_flat=flat,
                           state={"workers": [{"run_id": run_id}]})
    version = {"worker_run_id": run_id}
    OnlineLinkedCoordinator._attach_finding_artifact(host, version)
    return version, host.state["workers"][0]


@unittest.skipUnless(shutil.which("php"), "php is required to run the in-container script")
class FindingCollectScriptTests(unittest.TestCase):
    def run_script(self, root, prefix=PREFIX):
        result = subprocess.run([shutil.which("php"), "-n", "-r", FINDING_COLLECT_SCRIPT, "--", prefix, str(root)],
                                capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return json.loads(result.stdout)

    def test_returns_only_this_candidates_workers_with_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = {
                f"{PREFIX}-v1": _finding_artifact(f"{PREFIX}-v1", "XSS"),
                f"{PREFIX}-v1-n9": _finding_artifact(f"{PREFIX}-v1-n9", "XSS", "SQLi"),
                f"{PREFIX}-v0": _finding_artifact(f"{PREFIX}-v0"),  # ran, found nothing
                # Same index without the "-" boundary is another candidate.
                f"{PREFIX}_other-v0": _finding_artifact(f"{PREFIX}_other-v0", "XSS"),
                "run-candidate-002-wp_ajax_y-v1": _finding_artifact("run-candidate-002-wp_ajax_y-v1", "XSS"),
                # Name looks like ours, but the file says another run wrote it.
                f"{PREFIX}-v2": _finding_artifact("older-run-candidate-001-wp_ajax_x-v2", "XSS"),
            }
            for name, payload in files.items():
                (root / f"{name}.json").write_text(json.dumps(payload))
            (root / f"{PREFIX}-v3.json.42.tmp").write_text("partial write")

            result = self.run_script(root)

            self.assertEqual(sorted(a["run_id"] for a in result["artifacts"]), [f"{PREFIX}-v1", f"{PREFIX}-v1-n9"])
            self.assertEqual(result["unreadable"], 0)

    def test_unreadable_owned_artifact_is_counted_not_hidden(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / f"{PREFIX}-v1.json").write_text("{not json")
            result = self.run_script(root)
            self.assertEqual(result["artifacts"], [])
            self.assertEqual(result["unreadable"], 1)


    def test_non_string_run_id_is_unreadable_and_spares_the_other_workers(self):
        """A run_id object made PHP exit 255, losing every valid artifact of the candidate."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / f"{PREFIX}-v1.json").write_text(json.dumps(_finding_artifact(f"{PREFIX}-v1", "XSS")))
            bad = _finding_artifact(f"{PREFIX}-v2", "XSS")
            bad["run_id"] = {}
            (root / f"{PREFIX}-v2.json").write_text(json.dumps(bad))
            result = self.run_script(root)
            self.assertEqual([a["run_id"] for a in result["artifacts"]], [f"{PREFIX}-v1"])
            self.assertEqual(result["unreadable"], 1)

    def test_copy_keeps_json_object_types(self):
        """Decoding to PHP arrays turned {} into [] and {"0": ..} into a list."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifact = _finding_artifact(f"{PREFIX}-v1", "XSS")
            artifact["findings"][0].update(fixed_params={}, fuzz_params={"0": "a", "1": "b"})
            (root / f"{PREFIX}-v1.json").write_text(json.dumps(artifact))
            finding = self.run_script(root)["artifacts"][0]["findings"][0]
            self.assertEqual(finding["fixed_params"], {})
            self.assertEqual(finding["fuzz_params"], {"0": "a", "1": "b"})

    def test_copy_keeps_large_integers_exact(self):
        """PHP re-encoding turned 18446744073709551615 into 1.8446744073709552e+19."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = json.dumps(_finding_artifact(f"{PREFIX}-v1", "XSS")).replace(
                '"payload": "<x>"', '"payload": 18446744073709551615')
            (root / f"{PREFIX}-v1.json").write_text(raw)

            def local_php(command, **kwargs):
                return subprocess.run([shutil.which("php"), "-n", "-r", FINDING_COLLECT_SCRIPT, "--", PREFIX,
                                       str(root)], **kwargs)

            collected = collect_finding_artifacts(run_prefix=PREFIX, timeout=20, run_command=local_php)
            self.assertEqual(collected["artifacts"][0]["findings"][0]["payload"], 18446744073709551615)

    def test_unicode_payload_survives_the_transport(self):
        """Windows decoded PHP's UTF-8 with the host code page: 'é' broke and 'ẁ' failed the whole read."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifact = _finding_artifact(f"{PREFIX}-v1", "XSS")
            artifact["findings"][0]["payload"] = "<svg onload=é ẁ>"
            (root / f"{PREFIX}-v1.json").write_text(json.dumps(artifact, ensure_ascii=False), encoding="utf-8")

            def local_php(command, **kwargs):
                return subprocess.run([shutil.which("php"), "-n", "-r", FINDING_COLLECT_SCRIPT, "--", PREFIX,
                                       str(root)], **kwargs)

            collected = collect_finding_artifacts(run_prefix=PREFIX, timeout=20, run_command=local_php)
            self.assertEqual(collected["artifacts"][0]["findings"][0]["payload"], "<svg onload=é ẁ>")


class FindingArtifactPathTests(unittest.TestCase):
    def test_same_worker_id_with_two_batch_tokens_writes_distinct_files(self):
        """Two batches with one --legacy-run-id start workers with one worker_run_id: the second
        batch's worker overwrote the first batch's finding file in the shared tmpfs."""
        worker = f"{PREFIX}-v1-n3"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path_a = _write_like_worker(root, worker, TOKEN_A, "XSS")
            path_b = _write_like_worker(root, worker, TOKEN_B, "SQLi")
            self.assertNotEqual(path_a, path_b)
            for path, token, vuln in ((path_a, TOKEN_A, "XSS"), (path_b, TOKEN_B, "SQLi")):
                saved = json.loads((root / path[len(TMPFS) + 1:]).read_text(encoding="utf-8"))
                self.assertEqual((saved["run_token"], saved["run_id"], saved["findings"][0]["vuln_type"]),
                                 (token, worker, vuln))
        # The token is a folder, so a worker file name is as long as before: a 250-character worker ID
        # (255-byte name, the Linux limit) still fits.
        long_worker = "run-candidate-001-" + "h" * 232
        self.assertEqual(len(long_worker), 250)
        self.assertEqual(Path(_worker_artifact_path(long_worker, TOKEN_A)).name, f"{long_worker}.json")

    def test_without_a_token_the_flat_path_is_kept(self):
        self.assertEqual(_worker_artifact_path(f"{PREFIX}-v1", None), f"{TMPFS}/{PREFIX}-v1.json")


@unittest.skipUnless(shutil.which("php"), "php is required to run the in-container script")
class TokenScopedFindingCollectionTests(unittest.TestCase):
    def collect(self, root, token, flat=False):
        return collect_finding_artifacts(run_prefix=PREFIX, timeout=20, run_command=_local_php(root),
                                         run_token=token, include_tokened_flat=flat)

    def test_finding_collection_ignores_late_foreign_write(self):
        """Another batch (same run ID) wrote its worker file after this batch started: it was counted here."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_like_worker(root, f"{PREFIX}-v1", TOKEN_A, "XSS")
            _write_like_worker(root, f"{PREFIX}-v1", TOKEN_B, "SQLi")  # late write, same worker ID
            _write_like_worker(root, f"{PREFIX}-v2", TOKEN_B, "SQLi")
            (root / TOKEN_B / f"{PREFIX}-v3.json").write_text("{not json")  # the other batch's broken file
            collected = self.collect(root, TOKEN_A)
            self.assertEqual([(a["run_id"], a["run_token"], a["findings"][0]["vuln_type"])
                              for a in collected["artifacts"]], [(f"{PREFIX}-v1", TOKEN_A, "XSS")])
            self.assertEqual(collected["unreadable"], 0)

    def test_two_batches_with_one_worker_id_each_read_their_own_file(self):
        """Worker command -> real writer -> PHP collector and coordinator attach, for two batch tokens."""
        worker = f"{PREFIX}-v1"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for token, vuln in ((TOKEN_A, "XSS"), (TOKEN_B, "SQLi")):
                _write_like_worker(root, worker, token, vuln)
            loader = lambda key: json.loads((root / key).read_text(encoding="utf-8"))
            for token, vuln in ((TOKEN_A, "XSS"), (TOKEN_B, "SQLi")):
                with self.subTest(token=token):
                    collected = self.collect(root, token)
                    self.assertEqual([a["findings"][0]["vuln_type"] for a in collected["artifacts"]], [vuln])
                    version, worker_row = _attach(token, loader, run_id=worker)
                    self.assertEqual(version["finding_artifact"]["findings"][0]["vuln_type"], vuln)
                    self.assertEqual(version["finding_artifact_path"], f"{TMPFS}/{token}/{worker}.json")
                    self.assertEqual(worker_row["finding_artifact"], version["finding_artifact"])

    def test_own_broken_file_is_unreadable_and_missing_folder_is_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(self.collect(root, TOKEN_A), {"artifacts": [], "scanned": 0, "unreadable": 0})
            (root / TOKEN_A).mkdir()
            (root / TOKEN_A / f"{PREFIX}-v1.json").write_text("{not json")
            self.assertEqual(self.collect(root, TOKEN_A)["unreadable"], 1)

    def test_flat_copies_from_before_token_folders_count_only_when_enabled_and_matching(self):
        """A checkpoint that already had a token ran workers that wrote flat files with that token."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            flat = lambda run_id, token, vuln: (root / f"{run_id}.json").write_text(json.dumps(
                {**_finding_artifact(run_id, vuln), **({"run_token": token} if token else {})}))
            flat(f"{PREFIX}-v1", TOKEN_A, "XSS")       # this batch, before token folders
            flat(f"{PREFIX}-v2", TOKEN_B, "XSS")       # another batch
            flat(f"{PREFIX}-v3", None, "XSS")          # no token: cannot be proven ours
            flat(f"older-{PREFIX}-v4", TOKEN_A, "XSS")  # not this candidate
            (root / f"{PREFIX}-v5.json").write_text("{not json")  # flat files may be anyone's: not counted
            _write_like_worker(root, f"{PREFIX}-v6", TOKEN_A, "SQLi")
            with_flat = self.collect(root, TOKEN_A, flat=True)
            self.assertEqual(sorted(a["run_id"] for a in with_flat["artifacts"]), [f"{PREFIX}-v1", f"{PREFIX}-v6"])
            self.assertEqual(with_flat["unreadable"], 0)
            self.assertEqual([a["run_id"] for a in self.collect(root, TOKEN_A)["artifacts"]], [f"{PREFIX}-v6"])

    def test_token_folder_copy_wins_over_the_flat_copy_of_one_worker(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for worker, scoped_types in ((f"{PREFIX}-v1", ("SQLi",)), (f"{PREFIX}-v2", ())):
                (root / f"{worker}.json").write_text(json.dumps({**_finding_artifact(worker, "XSS"),
                                                                 "run_token": TOKEN_A}))
                _write_like_worker(root, worker, TOKEN_A, *scoped_types)
            collected = self.collect(root, TOKEN_A, flat=True)
            # v2's token-folder copy found nothing; its older flat copy must not stand in for it.
            self.assertEqual([(a["run_id"], [f["vuln_type"] for f in a["findings"]]) for a in collected["artifacts"]],
                             [(f"{PREFIX}-v1", ["SQLi"])])


class CoordinatorFindingAttachTests(unittest.TestCase):
    def test_coordinator_does_not_attach_foreign_or_mismatched_finding(self):
        good = {**_finding_artifact(f"{PREFIX}-v1", "XSS"), "run_token": TOKEN_A}
        wrong = [{**good, "run_token": TOKEN_B}, {**good, "run_id": f"{PREFIX}-v2"},
                 {k: v for k, v in good.items() if k != "run_token"}, ["not", "an", "object"]]
        for payload in wrong:
            with self.subTest(payload=payload):
                keys = []
                version, worker = _attach(TOKEN_A, lambda key: keys.append(key) or payload)
                self.assertEqual(keys, [f"{TOKEN_A}/{PREFIX}-v1.json"])
                self.assertNotIn("finding_artifact", version)
                self.assertNotIn("finding_artifact", worker)
                self.assertIn("FINDING_ARTIFACT_IDENTITY_MISMATCH", version["finding_artifact_error"])
        version, worker = _attach(TOKEN_A, lambda key: good)
        self.assertEqual((version["finding_artifact"], worker["finding_artifact"]), (good, good))
        self.assertEqual(version["finding_artifact_path"], f"{TMPFS}/{TOKEN_A}/{PREFIX}-v1.json")
        self.assertNotIn("finding_artifact_error", version)

    def test_flat_fallback_needs_the_flag_and_both_identity_fields(self):
        def loader(flat_payload):
            def load(key):
                if "/" in key:
                    raise RuntimeError("cat: No such file or directory")
                return flat_payload
            return load
        good = {**_finding_artifact(f"{PREFIX}-v1", "XSS"), "run_token": TOKEN_A}
        version, _ = _attach(TOKEN_A, loader(good), flat=True)
        self.assertEqual((version["finding_artifact"], version["finding_artifact_path"]),
                         (good, f"{TMPFS}/{PREFIX}-v1.json"))
        for flat, payload in ((False, good), (True, {**good, "run_token": TOKEN_B})):
            with self.subTest(flat=flat, payload=payload):
                version, worker = _attach(TOKEN_A, loader(payload), flat=flat)
                self.assertNotIn("finding_artifact", version)
                self.assertNotIn("finding_artifact", worker)
                self.assertIn("No such file", version["finding_artifact_error"])

    def test_coordinator_rejects_a_broken_own_file_like_the_collector(self):
        """The collector counts a file whose findings is not a list as unreadable; attach must not accept it."""
        good = {**_finding_artifact(f"{PREFIX}-v1", "XSS"), "run_token": TOKEN_A}
        for broken in ({**good, "findings": {}}, {**good, "findings": None},
                       {k: v for k, v in good.items() if k != "findings"}):
            load = lambda key, broken=broken: broken if "/" in key else good
            with self.subTest(broken=broken):
                version, worker = _attach(TOKEN_A, load)
                self.assertNotIn("finding_artifact", version)
                self.assertNotIn("finding_artifact", worker)
                self.assertIn("FINDING_ARTIFACT_INVALID", version["finding_artifact_error"])
                # On resume the valid flat copy stands in, as the collector's flat read does.
                version, worker = _attach(TOKEN_A, load, flat=True)
                self.assertEqual((version["finding_artifact"], version["finding_artifact_path"]),
                                 (good, f"{TMPFS}/{PREFIX}-v1.json"))
                self.assertNotIn("finding_artifact_error", version)

    def test_a_failed_read_of_another_node_keeps_the_verified_finding_with_its_path(self):
        node1, node2 = f"{PREFIX}-v1", f"{PREFIX}-v1-n2"
        good = {**_finding_artifact(node1, "XSS"), "run_token": TOKEN_A}

        def load(key):
            if key.endswith(f"/{node1}.json"):
                return good
            raise RuntimeError("cat: No such file or directory")

        for order in ((node1, node2), (node2, node1)):
            with self.subTest(order=order):
                host = SimpleNamespace(load_finding_artifact=load, finding_run_token=TOKEN_A,
                                       include_tokened_flat=False, state={"workers": [{"run_id": node1}]})
                version = {"worker_run_id": node1}
                for run_id in order:
                    OnlineLinkedCoordinator._attach_finding_artifact(host, version, run_id=run_id)
                # The payload and its path describe the same verified file.
                self.assertEqual((version["finding_artifact"], version["finding_artifact_path"]),
                                 (good, f"{TMPFS}/{TOKEN_A}/{node1}.json"))
                self.assertNotIn("finding_artifact_error", version)
                # Node 2's failed read is kept apart, under its own path.
                self.assertEqual(list(version["finding_artifact_errors"]), [f"{TMPFS}/{TOKEN_A}/{node2}.json"])
                self.assertIn("No such file", version["finding_artifact_errors"][f"{TMPFS}/{TOKEN_A}/{node2}.json"])

    def test_without_a_token_the_flat_artifact_is_attached_as_before(self):
        keys = []
        payload = _finding_artifact(f"{PREFIX}-v1", "XSS")
        version, worker = _attach(None, lambda key: keys.append(key) or payload)
        self.assertEqual(keys, [f"{PREFIX}-v1.json"])
        self.assertEqual((version["finding_artifact"], worker["finding_artifact"]), (payload, payload))


class FindingCollectTransportTests(unittest.TestCase):
    def test_reads_the_shared_finding_folder_inside_web(self):
        calls = []

        def run(command, **kwargs):
            calls.append((command, kwargs))
            return SimpleNamespace(returncode=0, stdout=json.dumps({"artifacts": [], "unreadable": 0}), stderr="")

        self.assertEqual(collect_finding_artifacts(run_prefix=PREFIX, timeout=7, run_command=run),
                         {"artifacts": [], "unreadable": 0})
        command, kwargs = calls[0]
        self.assertEqual(command[:5], ["docker", "compose", "exec", "-T", "web"])
        self.assertEqual(command[-2:], [PREFIX, "/shared-tmpfs/fuzzer-findings"])
        self.assertEqual(kwargs["timeout"], 7)

    def test_failures_are_reported_as_collection_errors(self):
        for stdout, code, error in (("", 1, "FINDING_COLLECT_FAILED"), ("nope", 0, "FINDING_COLLECT_INVALID_OUTPUT"),
                                    ('{"artifacts": {}}', 0, "FINDING_COLLECT_INVALID_OUTPUT")):
            with self.subTest(error=error, stdout=stdout):
                run = lambda command, **kwargs: SimpleNamespace(returncode=code, stdout=stdout, stderr="boom")
                with self.assertRaisesRegex(RuntimeError, error):
                    collect_finding_artifacts(run_prefix=PREFIX, timeout=5, run_command=run)
        with self.assertRaisesRegex(ValueError, "FINDING_COLLECT_SCOPE_MISSING"):
            collect_finding_artifacts(run_prefix="", timeout=5)


if __name__ == "__main__":
    unittest.main()
