"""Offline tests for the standalone database backup helper (no Docker calls)."""

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


CODE_DIR = Path(__file__).resolve().parents[2]
REPO_DIR = CODE_DIR.parents[1]
SCRIPT = CODE_DIR / "scripts" / "wordpress" / "wordpress-database-backup.ps1"
SOURCE = SCRIPT.with_name("wordpress-database-backup-source.py")
POWERSHELL = shutil.which("powershell")
GOOD_DUMP = "-- Host: localhost    Database: db\nCREATE TABLE `wp_options` (id int);\n-- Dump completed on 2026-12-18 10:00:00\n"


@unittest.skipUnless(POWERSHELL and os.name == "nt", "Windows PowerShell required")
class DatabaseBackupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.backups = self.root / "backups"

    def invoke(self, *, run="one", keep=3, dump=GOOD_DUMP, dump_exit=0, directory=None):
        probe = self.root / "probe.ps1"
        fixture = self.root / "fixture.sql"
        fixture.write_bytes(dump.encode("utf-8"))
        probe.write_text(
            "param($Script, $Directory, $RunId, $Keep, $Fixture, $DumpExit, $ComposeFile)\n"
            "$ErrorActionPreference = 'Stop'\n"
            ". $Script\n"
            "function Get-PhuzzDatabaseIdentity {\n"
            "  @{ compose_project='fixture'; compose_file=$ComposeFile; database='db'; table_prefix='wp_'; siteurl='https://example.invalid' }\n"
            "}\n"
            "function Invoke-PhuzzDatabaseDump { param($Path, $ComposeArgs)\n"
            "  [IO.File]::Copy($Fixture, $Path, $true)\n"
            "  return [int]$DumpExit\n"
            "}\n"
            "try {\n"
            "  $name = Backup-PhuzzDatabase -BackupDir $Directory -LegacyRunId $RunId -Keep ([int]$Keep) -ComposeArgs @('docker','compose')\n"
            "  @{ok=$true; name=$name} | ConvertTo-Json -Compress\n"
            "} catch { @{ok=$false; error=$_.Exception.Message} | ConvertTo-Json -Compress }\n",
            encoding="utf-8",
        )
        result = subprocess.run(
            [POWERSHELL, "-NoProfile", "-NonInteractive", "-File", str(probe),
             str(SCRIPT), str(directory or self.backups), run, str(keep), str(fixture), str(dump_exit),
             str(CODE_DIR / "docker-compose.yml")],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout.strip().splitlines()[-1])

    @property
    def project(self):
        return self.backups / "fixture"

    def successful(self, **kwargs):
        result = self.invoke(**kwargs)
        self.assertTrue(result["ok"], result)
        return self.project / result["name"]

    def test_backup_refuses_dir_inside_repo(self):
        directory = REPO_DIR / "unused-db-backup-test"
        result = self.invoke(directory=directory)
        self.assertFalse(result["ok"])
        self.assertIn("repository", result["error"])
        self.assertFalse(directory.exists())

    def test_inherited_acl_on_existing_directory_is_rejected(self):
        self.backups.mkdir()
        result = self.invoke()
        self.assertFalse(result["ok"])
        self.assertIn("permissions", result["error"])
        self.assertEqual(list(self.backups.iterdir()), [])

    def test_backup_keeps_latest_n(self):
        baseline = self.successful()
        for run in ("two", "three", "four", "five"):
            self.successful(run=run)
        self.assertEqual({p.name for p in self.project.glob("*.sql")},
                         {baseline.name, "run-three.sql", "run-four.sql", "run-five.sql"})
        self.assertEqual({p.stem for p in self.project.glob("*.sql")},
                         {p.stem for p in self.project.glob("*.json")})

    def test_baseline_is_first_backup_and_never_rotated(self):
        baseline = self.successful(keep=1)
        original = baseline.read_bytes()
        original_metadata = baseline.with_suffix(".json").read_bytes()
        for run in ("two", "three", "four", "five"):
            self.successful(run=run, keep=1, dump=GOOD_DUMP.replace("id int", "id bigint"))
        self.assertEqual(baseline.read_bytes(), original)
        self.assertEqual(baseline.with_suffix(".json").read_bytes(), original_metadata)
        self.assertEqual([p.name for p in self.project.glob("run-*.sql")], ["run-five.sql"])

    def test_existing_baseline_is_not_replaced(self):
        baseline = self.successful()
        second = self.successful(run="two")
        self.assertEqual(second.name, "run-two.sql")
        self.assertEqual(list(self.project.glob("baseline-*.sql")), [baseline])

    def test_metadata_records_hash_size_and_identity(self):
        baseline = self.successful()
        metadata = json.loads(baseline.with_suffix(".json").read_text(encoding="utf-8-sig"))
        self.assertEqual(metadata["sha256"], hashlib.sha256(baseline.read_bytes()).hexdigest())
        self.assertEqual(metadata["size"], baseline.stat().st_size)
        self.assertEqual(metadata["compose_project"], "fixture")
        self.assertEqual(Path(metadata["compose_file"]), CODE_DIR / "docker-compose.yml")
        self.assertEqual(metadata["database"], "db")
        self.assertEqual(metadata["table_prefix"], "wp_")
        self.assertEqual(metadata["siteurl"], "https://example.invalid")
        self.assertTrue(metadata["created_at"])

    def test_missing_baseline_metadata_is_rejected(self):
        baseline = self.successful()
        baseline.with_suffix(".json").unlink()
        result = self.invoke(run="two")
        self.assertFalse(result["ok"])
        self.assertIn("Baseline", result["error"])
        self.assertTrue(baseline.exists())
        self.assertFalse(list(self.project.glob("run-*.sql")))

    def test_baseline_with_broad_file_acl_is_rejected(self):
        baseline = self.successful()
        metadata = baseline.with_suffix(".json")
        process = subprocess.run(["icacls", str(metadata), "/grant:r", "*S-1-1-0:R"],
                                 capture_output=True, timeout=30)
        self.assertEqual(process.returncode, 0, process.stderr)
        result = self.invoke(run="two")
        self.assertFalse(result["ok"])
        self.assertIn("permissions", result["error"])
        self.assertFalse(list(self.project.glob("run-*.sql")))

    def assert_rejected_dump(self, dump, message):
        result = self.invoke(dump=dump)
        self.assertFalse(result["ok"], result)
        self.assertIn(message, result["error"])
        self.assertFalse(list(self.project.glob("*.sql")))
        self.assertFalse(list(self.project.glob("*.json")))

    def test_empty_dump_is_rejected(self):
        self.assert_rejected_dump("", "empty")

    def test_truncated_dump_is_not_a_backup(self):
        self.assert_rejected_dump(GOOD_DUMP.split("-- Dump completed")[0], "incomplete")
        self.assertEqual(len(list(self.project.glob("*.sql.partial"))), 1)

    def test_failed_first_backup_does_not_count_as_baseline(self):
        result = self.invoke(dump_exit=1)
        self.assertFalse(result["ok"])
        self.assertIn("exit code", result["error"])
        self.assertFalse(list(self.project.glob("*.sql")))
        self.assertEqual(len(list(self.project.glob("*.sql.partial"))), 1)
        self.assertTrue(self.successful(run="two").name.startswith("baseline-"))
        self.assertFalse(list(self.project.glob("*.partial")))

    def test_baseline_of_other_project_is_rejected(self):
        baseline = self.successful()
        metadata = baseline.with_suffix(".json")
        value = json.loads(metadata.read_text(encoding="utf-8-sig"))
        value["compose_project"] = "other"
        metadata.write_text(json.dumps(value), encoding="utf-8")
        before = metadata.read_bytes()
        result = self.invoke(run="two")
        self.assertFalse(result["ok"])
        self.assertIn("compose_project", result["error"])
        self.assertEqual(metadata.read_bytes(), before)
        self.assertFalse(list(self.project.glob("run-*.sql")))

    def test_baseline_hash_mismatch_is_rejected(self):
        baseline = self.successful()
        baseline.write_bytes(baseline.read_bytes().replace(b"id int", b"iD int"))
        before = baseline.read_bytes()
        result = self.invoke(run="two")
        self.assertFalse(result["ok"])
        self.assertIn("sha256", result["error"])
        self.assertEqual(baseline.read_bytes(), before)

    def test_wrong_database_dump_is_rejected(self):
        self.assert_rejected_dump(GOOD_DUMP.replace("Database: db", "Database: other"), "database")

    def test_missing_wordpress_options_table_is_rejected(self):
        self.assert_rejected_dump(GOOD_DUMP.replace("wp_options", "other_options"), "options table")

    def test_backup_returns_name_only(self):
        marker = "synthetic-sensitive-payload"
        result = self.invoke(dump=GOOD_DUMP.replace("CREATE TABLE", "-- " + marker + "\nCREATE TABLE"))
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["name"], Path(result["name"]).name)
        self.assertNotIn(marker, json.dumps(result))


class DatabaseSourceTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("backup_source", SOURCE)
        self.source = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.source)

    def test_compose_rejects_commands_other_than_options(self):
        args = ["docker", "compose", "-f", str(CODE_DIR / "docker-compose.yml"), "down"]
        with self.assertRaises(ValueError):
            self.source.local_compose(args)

    def test_verified_compose_file_is_explicit(self):
        with patch("os.getcwd", return_value=str(CODE_DIR)):
            args = self.source.local_compose(["docker", "compose"])
        self.assertEqual(args, ["docker", "compose", "-f", str(CODE_DIR / "docker-compose.yml")])

    def test_export_preserves_exact_bytes(self):
        content = GOOD_DUMP.encode("utf-8") + "\u00e9\n".encode("utf-8")
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "dump.sql.partial"
            with patch.object(self.source, "run_compose", side_effect=lambda *args, **kwargs: kwargs["output"].write(content)):
                self.source.export_database(["docker", "compose"], destination)
            self.assertEqual(destination.read_bytes(), content)


if __name__ == "__main__":
    unittest.main()
