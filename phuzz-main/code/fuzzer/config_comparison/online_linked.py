from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

from .cli import _build_report, _exit_code, _load_json
from .comparator import compare_configs
from .models import Status
from .policy import ComparisonPolicy


COMPARISON_POLICY = ComparisonPolicy(
    mode="semantic",
    ignored_metadata_paths={"/metadata"},
)

_VALID_CAMPAIGN_STATUSES = frozenset({
    "complete",
    "complete_with_skips",
    "CANDIDATE_BUDGET_EXPIRED",
    "CAMPAIGN_BUDGET_EXPIRED",
})


def _is_inside(path: Path, directory: Path) -> bool:
    try:
        path.relative_to(directory)
    except ValueError:
        return False
    return True


def _same_path(left: Path, right: Path) -> bool:
    left_resolved = left.resolve()
    right_resolved = right.resolve()
    if left_resolved == right_resolved or os.path.normcase(str(left_resolved)) == os.path.normcase(str(right_resolved)):
        return True
    try:
        return left.exists() and right.exists() and left.samefile(right)
    except OSError:
        return False


def _output_conflicts(output: Path, inputs: list[Path]) -> bool:
    output_resolved = output.resolve()
    for input_path in inputs:
        input_resolved = input_path.resolve()
        if _same_path(output, input_path):
            return True
        if input_path.is_dir() and _is_inside(output_resolved, input_resolved):
            return True
    return False


def _safe_batch_path(path: Path, batch_dir: Path) -> bool:
    return path.resolve().parent == batch_dir


def _write_json_atomic(path: Path, payload: dict) -> None:
    _write_text_atomic(path, json.dumps(payload, indent=2, ensure_ascii=False) + "\n")


def _write_text_atomic(path: Path, text: str) -> None:
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary = Path(stream.name)
            stream.write(text)
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _input_failure(path: Path, message: str) -> int:
    print(f"Config comparison input error: {path}: {message}", file=sys.stderr)
    return 2


def _resolve_run_paths(final_path: Path, reference_path: Path) -> tuple[Path, Path, Path, Path] | None:
    try:
        requested_final_dir = final_path.parent.resolve()
        actual_path = final_path.resolve()
        if requested_final_dir.name != "final-configs" or actual_path.parent != requested_final_dir:
            raise ValueError("final config must be a direct child of final-configs")
        expected_path = reference_path.resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        _input_failure(final_path, str(exc))
        return None

    batch_dir = requested_final_dir.parent
    return actual_path, expected_path, batch_dir / "batch-state.json", batch_dir / "config-comparison.json"


def _validate_batch(batch: Any, batch_dir: Path, allow_partial: bool = False) -> str | None:
    if not isinstance(batch, dict):
        return "batch state must be a JSON object"
    if batch.get("mode") != "online-linked-batch":
        return "batch state mode is not online-linked-batch"
    if batch.get("legacy_run_id") != batch_dir.name:
        return "batch state legacy_run_id does not match the run directory"
    if allow_partial and batch.get("campaign_status") == "PARTIAL":
        return None
    if batch.get("campaign_status") not in _VALID_CAMPAIGN_STATUSES:
        return "batch campaign_status is not a completed comparison state"
    return None


def run_comparison(final_path: Path, reference_path: Path) -> int:
    final_path = Path(final_path)
    reference_path = Path(reference_path)
    resolved = _resolve_run_paths(final_path, reference_path)
    if resolved is None:
        return 2
    actual_path, expected_path, batch_state_path, report_path = resolved
    batch_dir = batch_state_path.parent

    if not _safe_batch_path(batch_state_path, batch_dir):
        return _input_failure(batch_state_path, "batch state path resolves outside the batch directory")
    batch, batch_error = _load_json(batch_state_path)
    if batch_error is not None:
        return _input_failure(batch_state_path, batch_error["message"])
    validation_error = _validate_batch(batch, batch_dir)
    if validation_error is not None:
        return _input_failure(batch_state_path, validation_error)

    if not _safe_batch_path(report_path, batch_dir):
        return _input_failure(report_path, "report path resolves outside the batch directory")
    if _same_path(report_path, batch_state_path):
        return _input_failure(report_path, "report path aliases batch state")
    if _output_conflicts(report_path, [actual_path, expected_path, batch_state_path]):
        return _input_failure(report_path, "report or batch state would overwrite an input")
    if _output_conflicts(batch_state_path, [actual_path, expected_path]):
        return _input_failure(batch_state_path, "batch state would overwrite an input")

    expected, expected_error = _load_json(expected_path)
    actual, actual_error = _load_json(actual_path)
    input_errors = [error for error in (expected_error, actual_error) if error is not None]
    results = [] if input_errors else [compare_configs(expected, actual, COMPARISON_POLICY)]
    report = _build_report(
        policy=COMPARISON_POLICY,
        expected_path=expected_path,
        actual_path=actual_path,
        results=results,
        actual_paths=[actual_path],
        reference_paths=[expected_path],
        reference_errors=[],
        input_errors=input_errors,
    )
    comparison_exit_code = _exit_code(report)

    try:
        _write_json_atomic(report_path, report)
    except (OSError, TypeError, ValueError) as exc:
        print(f"Config comparison report write failed at {report_path}: {exc}", file=sys.stderr)
        return 2

    batch["config_comparison"] = {
        "status": report["results"][0]["status"] if report["results"] else "INPUT_ERROR",
        "exit_code": comparison_exit_code,
        "report_path": str(report_path),
        "expected": str(expected_path),
        "actual": str(actual_path),
        "counts": report["counts"],
    }
    try:
        _write_json_atomic(batch_state_path, batch)
    except (OSError, TypeError, ValueError) as exc:
        print(
            f"Config comparison report written to {report_path}, but batch state "
            f"was not updated at {batch_state_path}: {exc}",
            file=sys.stderr,
        )
        return 2

    counts = " ".join(f"{status.value}={report['counts'][status.value]}" for status in Status)
    print(f"Config comparison: expected={expected_path} actual={actual_path}")
    print(f"Config comparison counts: {counts}")
    print(f"Config comparison report: {report_path}")
    return comparison_exit_code


# PHUZZ old configs: experiment/02-0day-vulns/configs is the output of PHUZZ's 01-analyze-plugin.py.
DEFAULT_REFERENCES_ROOT = Path(__file__).resolve().parents[4] / "experiment" / "02-0day-vulns" / "configs"
PARAM_DIFF_JSON = "config-param-diff.json"
PARAM_DIFF_MARKDOWN = "config-param-diff.md"


def run_param_diff(batch_dir: Path, references_root: Path | None = None, reference_dir: Path | None = None) -> int:
    """Write where this run's final configs and the PHUZZ old configs of its plugin differ.

    reference_dir names the PHUZZ old folder directly; without it the folder is found by plugin slug.
    Only adds report files to the run: batch-state.json holds the run's verdict, a diff is not one.
    """
    from . import benchmark  # benchmark imports this module

    batch_dir = Path(batch_dir).resolve()
    state_path = batch_dir / "batch-state.json"
    batch, batch_error = _load_json(state_path)
    if batch_error is not None:
        return _input_failure(state_path, batch_error["message"])
    validation_error = _validate_batch(batch, batch_dir, allow_partial=reference_dir is not None)
    if validation_error is not None:
        return _input_failure(state_path, validation_error)
    slug = batch.get("plugin_slug")
    if not isinstance(slug, str) or not slug:
        return _input_failure(state_path, "batch state has no plugin_slug")

    if reference_dir is None:
        if references_root is not None and not Path(references_root).is_dir():
            # Set in phuzz.env (ONLINE_COMPARE_REFERENCES_DIR): a wrong path is a setup error, not a prompt.
            return _input_failure(Path(references_root), "PHUZZ old config root is not a directory")
        root = DEFAULT_REFERENCES_ROOT if references_root is None else Path(references_root)
        matches = sorted(
            path for path in root.iterdir() if path.is_dir() and benchmark.reference_slug(path.name) == slug
        ) if root.is_dir() else []
        if len(matches) > 1:
            return _input_failure(root, f"AMBIGUOUS_REFERENCE for {slug}: " + ", ".join(path.name for path in matches))
        if matches:
            reference_dir = matches[0]
        else:
            typed = input(f"PHUZZ old config folder for {slug} (Enter to cancel): ").strip().strip('"').strip("'")
            if not typed:
                return 0
            reference_dir = Path(typed)
            if not reference_dir.is_dir():
                return _input_failure(reference_dir, "not a directory")

    json_path, markdown_path = batch_dir / PARAM_DIFF_JSON, batch_dir / PARAM_DIFF_MARKDOWN
    if any(_output_conflicts(path, [reference_dir]) for path in (json_path, markdown_path)):
        return _input_failure(reference_dir, "report would be written inside the PHUZZ old config folder")
    report = benchmark.build_run_report(batch_dir, reference_dir)
    _write_json_atomic(json_path, report)
    _write_text_atomic(markdown_path, benchmark.render_markdown(report))

    plugin = report["plugins"][slug]
    print(f"PHUZZ old configs: {reference_dir}")
    if batch["campaign_status"] == "PARTIAL":
        print("This run is PARTIAL: a hook it did not finish shows as only PHUZZ old.")
    if plugin["status"] == "SCORED":
        counts = plugin["counts"]
        shared, only_old, only_new, class_diff = benchmark._param_counts(counts)
        print(f"{slug}: hooks both={counts.get('paired_reference_hooks', 0)} only_old={len(plugin['missing_hooks'])} "
              f"kept_from_old={len(plugin.get('fallback_hooks', []))} "
              f"only_hookphuzz={len(plugin['unreferenced_exports'])}; params both={shared} only_old={only_old} "
              f"only_hookphuzz={only_new}; fixed/fuzz diff={class_diff}")
    else:
        print(f"{slug}: {plugin['status']}: " + "; ".join(plugin.get("errors", [])), file=sys.stderr)
    print(f"Param diff report: {markdown_path}")
    return 0 if plugin["status"] == "SCORED" else 2


def _accepts_generated_configs(generated_dir: Path) -> bool:
    """Offer the PHUZZ old configs phuzz_generate.py made from this run's ZIP; say why when there are none."""
    if not generated_dir.is_dir():
        print("PHUZZ old configs from this zip: generation failed, see the message at the start of this run.")
        return False
    count = sum(1 for _ in generated_dir.glob("fuzzer-config.*.json"))
    if not count:
        print("PHUZZ old configs from this zip: none, PHUZZ found no wp_ajax hook with parameters.")
        return False
    print(f"PHUZZ old configs generated from this zip: {count} configs ({generated_dir})")
    return input("Compare this run with them now? [Y/n]: ").strip().lower() in {"", "y", "yes"}


def prompt_comparison(batch_dir: Path, references_root: Path | None = None, generated_dir: Path | None = None) -> int:
    if not sys.stdin.isatty():
        print("Config comparison prompt skipped: no interactive terminal.")
        return 0
    final_configs = sorted(path for path in (batch_dir / "final-configs").glob("*.json") if path.is_file())
    if not final_configs:
        print("Config comparison skipped: no final configs exported.")
        return 0
    try:
        if generated_dir is not None and _accepts_generated_configs(generated_dir):
            return run_param_diff(batch_dir, reference_dir=generated_dir)
        if input("Compare an online-linked final config? [y/N]: ").strip().lower() not in {"y", "yes"}:
            return 0
        print("  1) One final config with one experiment config")
        print("  2) Param diff of this run against PHUZZ old (experiment) configs")
        mode = input("Select comparison mode [1-2] (Enter to cancel): ").strip()
        if not mode:
            return 0
        if mode not in {"1", "2"}:
            return _input_failure(batch_dir, "invalid comparison mode")
        if mode == "2":
            return run_param_diff(batch_dir, references_root)
        for index, path in enumerate(final_configs, 1):
            print(f"  {index}) {path.name}")
        selection = input("Select final config number (Enter to cancel): ").strip()
        if not selection:
            return 0
        if not selection.isdecimal() or not 1 <= int(selection) <= len(final_configs):
            return _input_failure(batch_dir, "invalid final config selection")
        reference = input("Experiment reference config path (Enter to cancel): ").strip().strip('\"').strip("'")
        if not reference:
            return 0
        return run_comparison(final_configs[int(selection) - 1], Path(reference))
    except (EOFError, KeyboardInterrupt):
        print("\nConfig comparison cancelled.")
        return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Compare one online-linked final config with one experiment config")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--compare-final-config")
    source.add_argument("--prompt-batch", type=Path)
    parser.add_argument("--compare-with")
    parser.add_argument("--references-root", type=Path,
                        help="PHUZZ old config root for prompt mode 2 (phuzz.env ONLINE_COMPARE_REFERENCES_DIR)")
    parser.add_argument("--generated-configs", type=Path,
                        help="PHUZZ old configs generated from this run's ZIP; offered before the other modes")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.prompt_batch is not None and args.compare_with:
        parser.error("--compare-with cannot be combined with --prompt-batch")
    if args.prompt_batch is None and not args.compare_with:
        parser.error("--compare-with is required with --compare-final-config")
    if args.prompt_batch is None and args.references_root is not None:
        parser.error("--references-root is only used with --prompt-batch")
    if args.prompt_batch is None and args.generated_configs is not None:
        parser.error("--generated-configs is only used with --prompt-batch")
    try:
        if args.prompt_batch is not None:
            return prompt_comparison(args.prompt_batch, args.references_root, args.generated_configs)
        return run_comparison(Path(args.compare_final_config), Path(args.compare_with))
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        print(f"Config comparison failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
