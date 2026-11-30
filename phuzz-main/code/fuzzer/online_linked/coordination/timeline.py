"""Per-candidate step timeline: notes for people, never a verdict, budget or export input.

Each finished step appends one JSON line; the campaign renders a Markdown table per candidate.
`result` is `ok` (a step that seeks no result), `useful`, `no_result` or `error`.
"""

from __future__ import annotations

import json
import sys
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from filesystem_paths import filesystem_path

_WASTED = {"no_result", "error"}
# Probes and replays run while the worker fuzzes: their time is already inside the fuzz row.
_INSIDE_FUZZ = ("probe ", "replay handoff")
# Workers keep fuzzing after a finding, so the verdict alone cannot tell whether fuzz time was useful;
# the collect row carries the findings split by worker. Findings have no timestamp, and the base worker
# is also parallel node 1, so its findings go to the fuzz row with that caveat.
_FINDING_KEYS = {"fuzz (1 worker)": "findings_fuzz", "parallel": "findings_parallel"}
_FINDING_LABELS = {"fuzz (1 worker)": "from base worker (also parallel node 1)", "parallel": "from extra nodes"}


def append_timeline_row(path: Path, row: Mapping[str, Any]) -> None:
    try:
        filesystem_path(path.parent).mkdir(parents=True, exist_ok=True)
        with filesystem_path(path).open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(dict(row), ensure_ascii=False) + "\n")
    except OSError as exc:
        print(f"TIMELINE_WRITE_FAILED: {path}: {exc}", file=sys.stderr)


def _cell(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def render_timeline_markdown(jsonl_path: Path, md_path: Path, *, titles: Mapping[str, str]) -> None:
    try:
        lines = filesystem_path(jsonl_path).read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        lines = []
    except (OSError, UnicodeError) as exc:
        print(f"TIMELINE_READ_FAILED: {jsonl_path}: {exc}", file=sys.stderr)
        return
    groups: dict[str, list[dict[str, Any]]] = {}
    unreadable = 0
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            unreadable += 1
            continue
        if isinstance(row, dict):
            groups.setdefault(str(row.get("run_id") or ""), []).append(row)
    out = ["# Candidate timeline", ""]
    if unreadable:
        out += [f"{unreadable} unreadable line(s) in {jsonl_path.name}", ""]
    for run_id, rows in groups.items():
        out += [f"## {_cell(titles.get(run_id) or run_id)}", "",
                "| # | Step | Start | Seconds | Result | Reason / note |",
                "|---|------|-------|---------|--------|---------------|"]
        # Legacy rows have no worker IDs: match their cumulative collection snapshots
        # in append order before sorting, and credit only the increase for each invocation.
        previous: dict[str, int] = {}
        by_run_counts: dict[str, int] | None = None
        pending = []
        found_by_row: dict[int, int] = {}
        for item in rows:
            pending.append(item)
            if not any(key in item for key in _FINDING_KEYS.values()):
                continue
            by_run = item.get("findings_by_run")
            if isinstance(by_run, Mapping):
                if by_run_counts is None:
                    by_run_counts = {}
                by_run_counts.update({key: int(value or 0) for key, value in by_run.items()})
            snapshot = {key: item.get(key, 0) for key in _FINDING_KEYS.values()}
            delta = {key: max(0, int(value or 0) - previous.get(key, 0)) for key, value in snapshot.items()}
            for phase in pending:
                found_by_row[id(phase)] = delta.get(_FINDING_KEYS.get(str(phase.get("step")), ""), 0)
            previous.update({key: int(value or 0) for key, value in snapshot.items()})
            pending = []
        # A failed collection may only recover an old worker's artifact after resume.
        # Worker run IDs have one owning phase, so that finding still belongs there.
        if by_run_counts is not None:
            for phase in rows:
                if isinstance(phase.get("worker_run_ids"), list):
                    found_by_row[id(phase)] = sum(by_run_counts.get(run_id, 0) for run_id in phase["worker_run_ids"])
        # Rows are written when a step ends; show them in the order the steps started.
        rows = sorted(rows, key=lambda item: float(item.get("started_at") or 0))
        total = wasted = inside_wasted = 0.0
        for number, row in enumerate(rows, start=1):
            step = str(row.get("step") or "")
            result = str(row.get("result") or "")
            reason = str(row.get("reason") or "")
            found = found_by_row.get(id(row), 0)
            if found:
                result = "useful"
            if result in _WASTED and not reason:
                reason = "MISSING_REASON"
            note = "; ".join(part for part in (
                str(row.get("note") or ""), f"{found} finding(s) {_FINDING_LABELS[step]}" if found else "") if part)
            text = "; ".join(part for part in (reason, note) if part)
            seconds = float(row.get("seconds") or 0)
            inside = step.startswith(_INSIDE_FUZZ)
            if inside:
                inside_wasted += seconds if result in _WASTED else 0.0
            else:
                total += seconds
                wasted += seconds if result in _WASTED else 0.0
            started = row.get("started_at")
            start = time.strftime("%H:%M:%S", time.localtime(started)) if isinstance(started, (int, float)) else ""
            out.append(f"| {number} | {'↳ ' if inside else ''}{_cell(step)} | {start} | {seconds:.1f} "
                       f"| {_cell(result)} | {_cell(text)} |")
        footer = f"Total {total:.1f}s; no_result/error {wasted:.1f}s"
        if any(str(row.get("step") or "").startswith(_INSIDE_FUZZ) for row in rows):
            footer += f"; inside fuzz: no_result/error {inside_wasted:.1f}s"
        out += ["", footer, ""]
    try:
        filesystem_path(md_path).write_text("\n".join(out), encoding="utf-8")
    except OSError as exc:
        print(f"TIMELINE_WRITE_FAILED: {md_path}: {exc}", file=sys.stderr)
