"""summary.md: one short page per run, built from the JSON reports beside it.

Rebuild it for an older run with: python -m online_linked.summary output/online-linked/<run-id>
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Iterable, Mapping

from filesystem_paths import filesystem_path
from online_linked.export import config_fields
from online_linked.static_params import _LOCATION_SECTION, _read_json, STATIC_SOURCES

_REASONS = {
    "NO_FUZZABLE_INPUTS": "không có param để fuzz",
    "PENDING_RUNTIME_VERIFICATION": "còn param chưa xử lý",
    "GUARD_SATISFACTION_UNKNOWN": "plugin không chấp nhận request thử",
    "STATIC_HOOK_NOT_REGISTERED": "plugin không bật hook này",
    "V0_CALLBACK_NOT_REACHED": "request thử không tới được hook",
    "V0_REPLAY_PROCESS_FAILED": "gửi request thử bị lỗi",
    "V0_REPLAY_NO_ARTIFACT": "request thử không ghi lại được kết quả",
    "V0_PREREQUISITE_GATE_FAILED": "không tạo được config ban đầu",
    "EMPTY_FUZZ_EVIDENCE_INCOMPLETE": "chưa tìm ra param để fuzz",
    "BUDGET_EXPIRED": "hết thời gian",
    "HARD_CANDIDATE_TIME_CAP": "hết thời gian tối đa cho một hook",
    "VERSION_BUDGET_EXPIRED": "hết số version cho phép",
    "CANDIDATE_INTERRUPTED": "bị dừng giữa chừng",
    # Why a whole run is invalid (evaluation.py).
    "STATIC_PRIMARY_UNAVAILABLE": "không có config PHUZZ cũ để dùng",
    "CANDIDATE_CAP_EXCEEDED": "số hook vượt giới hạn",
    "DISK_FULL": "đầy bộ nhớ tạm",
    "REPLAY_INFRA_FAILURE": "quá nhiều request thử bị lỗi",
    "WORKER_START_FAILURE": "không khởi động được fuzzer",
    "PARALLEL_CLEANUP_FAILURE": "không dọn được fuzzer chạy song song",
    "AGT_GATEWAY_FAILURE": "bước AGT bị lỗi",
    "ENVIRONMENT_NOT_RESET": "chưa reset môi trường trước khi chạy",
}


def _hook(name: Any) -> str:
    return str(name or "").removeprefix("wp_ajax_").replace("|", "\\|")


def _link(label: str, path: Any) -> str:
    return f"[{label}]({Path(path).parent.name}/{Path(path).name})"


def _names(names: Iterable[str]) -> str:
    return ", ".join(f"`{name}`" for name in names).replace("|", "\\|") or "—"


def _table(header: list[str], rows: list[list[Any]]) -> list[str]:
    lines = [header, ["---"] * len(header), *rows]
    return [f"| {' | '.join(str(cell) for cell in line)} |" for line in lines] + [""]


def write_run_summary(batch_dir: Path) -> Path:
    """Write summary.md: how each hook ended, static against Zend, and what needs attention."""
    batch_dir = Path(batch_dir)
    batch = _read_json(batch_dir / "batch-state.json")
    export = _read_json(batch_dir / "final-config-summary.json") or {}
    report = _read_json(batch_dir / "static-params.json") or {}
    candidates = batch.get("candidates") or []
    entries = {entry.get("identity"): entry for entry in export.get("candidates") or []}
    compare = report.get("schema_version") == 2
    # static-params.json has one row per static candidate, in batch order; a hook name can repeat.
    static_rows = iter(report.get("candidates") or [] if compare else [])

    # Hooks without a final config keep their PHUZZ old configs; the ones the run never reached stay in here.
    kept = {row.get("hook_name"): [Path(config["config_path"]) for config in row.get("configs") or []]
            for row in export.get("static_fallback") or []}
    kept_count, unreached = sum(map(len, kept.values())), dict(kept)

    results, sides, attention = [], [], []
    final_count = found = 0
    for candidate in candidates:
        hook = _hook(candidate.get("hook_name"))
        entry = entries.get(candidate.get("identity")) or {}
        final = Path(entry["config_path"]) if entry.get("selected_version") and entry.get("config_path") else None
        static_configs = [] if final else kept.get(candidate.get("hook_name"), [])
        unreached.pop(candidate.get("hook_name"), None)
        path = final or next(iter(static_configs), None)
        # selected_version is the newest verified one; older versions stay in final-configs/.
        links = ([_link(entry["selected_version"], final)] if final
                 else [_link("static", config) for config in static_configs])
        final_count += final is not None
        fields = config_fields(path, fuzzable_only=False) - {
            ("query_params", "action"), ("body_params", "action")} if path else set()
        fuzzed = config_fields(path) & fields if path else set()
        status, reason = candidate.get("terminal_status"), str(candidate.get("terminal_reason") or "")
        ended = "OK" if status == "BOUNDED_ONLINE_COMPLETE" else "Chưa xong"
        if reason not in ("", "BUDGET_EXPIRED", "NO_NEW_PROGRESS"):
            ended += f": {_REASONS.get(reason, reason)}"
        if reason == "NO_FUZZABLE_INPUTS":
            ended = "Không tìm thấy param"
        state = _read_json(candidate.get("state_path")) or {}
        # Params of a child the plugin rejected: remembered so they are not retried, but no config has them.
        sent = {name for _, name in config_fields(path, fuzzable_only=False)} if path else set()
        rejected_params = [param for version in state.get("versions") or [] if path
                           for param in version.get("duplicate_parameters") or [] if param.get("name") not in sent]
        # The coordinator turns a completed hook into PARTIAL when params Zend reported are left unprocessed.
        ran_out = (status == "PARTIAL" and reason == "NO_NEW_PROGRESS"
                   or status == "BOUNDED_ONLINE_COMPLETE" and bool(rejected_params))
        if ran_out:
            ended = "Đủ thời gian, còn param chưa xử lý"
        first = next(iter(state.get("versions") or []), {})
        rejected = (final is None and bool(state.get("workers"))
                    and (first.get("readiness") or {}).get("reason") == "GUARD_SATISFACTION_UNKNOWN")
        if rejected:
            # A static config is fuzzed although its first request got a 3xx/4xx/5xx; it is never exported as final.
            fuzzed = config_fields(Path(first["config_path"]))
            redirected = 300 <= (first["readiness"].get("response_status") or 0) < 400
            attention.append(f"`{hook}` vẫn được fuzz, nhưng plugin {'chuyển hướng' if redirected else 'trả lỗi cho'} "
                             "request thử nên chỉ có config static.")
        if candidate.get("registration") == "registered_during_run":
            # AGT+DHRM missed the hook at start; only the static config's own requests made it register.
            ended += " (chỉ static tìm ra)"
            attention.append(f"`{hook}` chỉ static tìm ra: HookPhuzz không thấy hook này lúc đầu, "
                             "chỉ thấy khi chạy config static.")
        findings: Mapping[str, Any] = candidate.get("vulnerability_findings") or {}
        count = findings.get("count") if findings.get("status") == "done" else None
        found += count or 0
        results.append([hook, ended, ", ".join(links) or "không có", len(fuzzed),
                        "chưa thu thập" if count is None else count])
        if ran_out:
            pending = [*(state.get("pending_runtime_candidates") or []),
                       *(row.get("candidate") or {} for row in state.get("pending_probe_queue") or []), *rejected_params]
            tried = {name for _, name in fuzzed} if rejected else set()
            attention.append(f"`{hook}` đã fuzz đủ thời gian, nhưng còn param chưa xử lý: "
                             f"{_names(dict.fromkeys(param.get('name') for param in pending if param.get('name') not in tried))}.")
        elif status != "BOUNDED_ONLINE_COMPLETE":
            attention.append(f"`{hook}` chưa chạy xong: {_REASONS.get(reason, reason)}.")
        if not compare:
            continue
        row = next(static_rows, {}) if candidate.get("discovery_source") in STATIC_SOURCES else {}
        static = {(_LOCATION_SECTION[param["location"]], param["name"]): param["reach"] == "reached"
                  for param in row.get("static_params") or []}
        added = sorted(fields - set(static))
        sides.append([hook, _names(name for (_, name), reached in static.items() if reached),
                      _names(name for (_, name), reached in static.items() if not reached),
                      _names(name for _, name in added),
                      _names(name for key in [*static, *added] if key in fields - fuzzed for name in [key[1]])])
        lost = [name for bucket, name in static if path and (bucket, name) not in fields]
        if lost:
            attention.append(f"`{hook}`: param static không còn trong config: {_names(lost)}.")

    experiment = batch.get("experiment") or {}
    validity = {"valid": "**Hợp lệ**", "invalid": "**Không hợp lệ**"}.get(
        experiment.get("validity"), "Chưa đánh giá hợp lệ")
    if experiment.get("invalid_reasons"):
        attention.insert(0, f"Run không hợp lệ: {', '.join(_REASONS.get(reason, reason) for reason in experiment['invalid_reasons'])}.")
    for name, configs in unreached.items():
        fuzzed = set().union(*(config_fields(path) for path in configs)) - {
            ("query_params", "action"), ("body_params", "action")}
        results.append([_hook(name), "Chưa chạy", ", ".join(_link("static", path) for path in configs), len(fuzzed), "—"])
    if kept_count:
        folder = next(path.parent.name for paths in kept.values() for path in paths)
        attention.append(f"Config ghi `static` là config PHUZZ cũ (`{folder}/`), run này chưa kiểm chứng.")

    drafts = [Path(draft["config_path"]) for entry in entries.values() for draft in entry.get("partial_configs") or []]
    partial = f" · {len(drafts)} config nháp runtime (`{drafts[0].parent.name}/`)" if drafts else ""
    lines = [f"# Tóm tắt run {batch_dir.name}", "",
             f"{validity} · {len(candidates)} hook đã chạy · {final_count} final config · "
             f"{kept_count} config static{partial} · {found} phát hiện", "",
             "## Kết quả từng hook", "",
             *_table(["Hook", "Kết thúc", "Config", "Số param fuzz", "Phát hiện"], results)]
    if compare:
        lines += ["## Static so với Zend", "",
                  *_table(["Hook", "Cả hai cùng thấy", "Chỉ static (Zend không thấy PHP đọc)",
                           "Thêm ngoài static", "Cố định, không fuzz"], sides)]
    lines += ["## Cần chú ý", "", *([f"- {line}" for line in attention] or ["Không có gì."]), ""]
    path = batch_dir / "summary.md"
    filesystem_path(path).write_text("\n".join(lines), encoding="utf-8")
    return path


if __name__ == "__main__":
    for folder in sys.argv[1:]:
        print(write_run_summary(Path(folder)))
