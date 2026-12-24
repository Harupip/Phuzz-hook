"""Score existing online-linked runs against experiment reference configs.

Offline only: reads ``output/online-linked/*`` and the experiment reference
directories, and scores name-level param match, recall/precision and fixed/fuzz
agreement so changes can be compared against a saved baseline report.
"""
from __future__ import annotations

import argparse
import re
import sys
from collections import Counter
from pathlib import Path, PureWindowsPath
from typing import Any
from urllib.parse import urlsplit

from .cli import _load_json
from .identity import request_identity
from .models import NormalizedConfig
from .normalizer import normalize_config
from .online_linked import (
    COMPARISON_POLICY, _VALID_CAMPAIGN_STATUSES, _output_conflicts, _same_path, _write_json_atomic, _write_text_atomic,
)


SECTIONS = ("query_params", "body_params", "headers", "cookies")
METRICS = (
    "hook_recall", "param_recall", "param_precision", "classification_agreement",
    "request_param_recall", "request_param_precision", "param_match_count",
)
_REFERENCE_DIR = re.compile(r"^\d+-(?P<slug>.+?)(?:\.\d[\w.]*)?\.zip$")


def reference_slug(dirname: str) -> str | None:
    match = _REFERENCE_DIR.match(dirname)
    return match.group("slug") if match else None


# Nonce names WordPress plugins verify. check_ajax_referer($action, 'security') reads security, then
# falls back to _ajax_nonce and _wpnonce, so discovery reports all three. Only ~15% of experiment
# references list any nonce, even for the auth and nopriv copy of one callback, so they are not scored;
# per-pair nonce_differences keeps them visible.
_NONCE_NAMES = frozenset({"nonce", "security", "_ajax_nonce", "_wpnonce"})


def _is_ignored(source: str, name: str) -> bool:
    # Generated configs always declare Content-Type; references never do. Not a discovery signal.
    return source == "headers" and name.lower() == "content-type"


def _nonce_params(config: NormalizedConfig) -> set[tuple[str, str]]:
    return {p for p in _declared_params(config) if p[1] in _NONCE_NAMES}


def _counted_params(config: NormalizedConfig) -> set[tuple[str, str]]:
    params = {p for p in _declared_params(config) if not _is_ignored(*p)} - _nonce_params(config)
    # admin-ajax/admin-post dispatch on $_REQUEST['action']: a body copy beside the query action
    # names the same hook. References add it inconsistently, so it is not a discovery signal.
    if ("query_params", "action") in params:
        params.discard(("body_params", "action"))
    return params


def _literal_name(pattern: str) -> str | None:
    """Selector that names exactly one parameter (e.g. ``option_id``, ``Content\\-Type``)."""
    if not pattern or set(re.sub(r"\\.", "", pattern)) & set(".^$*+?{}[]|()\\"):
        return None
    return re.sub(r"\\(.)", r"\1", pattern)


def _declared_params(config: NormalizedConfig) -> set[tuple[str, str]]:
    names = set()
    for source in SECTIONS:
        names.update((source, name) for name in config.parameters.get(source, {}))
        selectors = config.selectors.get(source, {})
        for pattern in selectors.get("fixed", frozenset()) | selectors.get("fuzz", frozenset()):
            literal = _literal_name(pattern)
            if literal:
                names.add((source, literal))
    return names


def _classify(config: NormalizedConfig, source: str, name: str) -> str:
    selectors = config.selectors.get(source, {})
    for kind in ("fixed", "fuzz"):
        if any(re.fullmatch(pattern, name) for pattern in selectors.get(kind, frozenset())):
            return kind
    return "unclassified"


def _hook_key(config: NormalizedConfig) -> str:
    path = urlsplit(config.target).path
    family = "ajax" if path.endswith("/wp-admin/admin-ajax.php") else "admin_post" if path.endswith("/wp-admin/admin-post.php") else None
    if family is None:
        identity = request_identity(config)
        return f"{identity.family}:{identity.endpoint}"
    # Query action first: when POST `action` is fuzzed it appears in both sections, and the query value names the hook.
    for source in ("query_params", "body_params"):
        value = config.parameters.get(source, {}).get("action", {}).get("value")
        if isinstance(value, str) and value:
            return f"{family}:{value}"
    raise ValueError("missing_action")


def _reference_auth(path: Path) -> str:
    # Experiment configs mark the unauthenticated variant only by filename: fuzzer-config.nopriv_<action>.json
    return "nopriv" if path.name.startswith("fuzzer-config.nopriv_") else "priv"


def _export_auth(hook: str) -> str:
    return "nopriv" if hook.startswith(("wp_ajax_nopriv_", "admin_post_nopriv_")) else "priv"


_HOOK_PREFIXES = {"ajax": "wp_ajax_", "admin_post": "admin_post_"}


def _hook_label(key: tuple[str, str]) -> str:
    """WordPress hook name, as HookPhuzz exports are named: ajax:x + nopriv -> wp_ajax_nopriv_x."""
    family, _, action = key[0].partition(":")
    prefix = _HOOK_PREFIXES.get(family)
    if prefix is None:
        return key[0] if key[1] == "priv" else f"{key[0]} (nopriv)"
    return f"{prefix}{'nopriv_' if key[1] == 'nopriv' else ''}{action}"


def _request_view(params: set[tuple[str, str]]) -> set[tuple[str, str]]:
    # $_REQUEST merges GET and POST (cookies excluded by PHP's default request_order "GP").
    return {("request" if source in ("query_params", "body_params") else source, name) for source, name in params}


def _label(param: tuple[str, str]) -> str:
    return f"{param[0]}:{param[1]}"


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def _metrics(counts: Counter) -> dict[str, Any]:
    return {
        "hook_recall": _ratio(counts["paired_reference_hooks"], counts["reference_hooks"]),
        "param_recall": _ratio(counts["hit_params"], counts["reference_params"]),
        "param_precision": _ratio(counts["hit_params"], counts["actual_params"]),
        "classification_agreement": _ratio(counts["agreed_params"], counts["shared_params"]),
        "request_param_recall": _ratio(counts["request_hit_params"], counts["request_reference_params"]),
        "request_param_precision": _ratio(counts["request_hit_params"], counts["request_actual_params"]),
        # Same callback (pairing) and same (section, name) set; values, weight, fixed/fuzz ignored.
        "param_match_count": counts["param_match_count"],
    }


def _collapse_placeholder_action(raw: Any) -> bool:
    """Drop "fuzz" placeholder copies of the query action when exactly one real value remains.

    Some experiment references list query `action` twice (hook name + "fuzz") with `action` in both
    fixed and fuzz. PHUZZ applies fixed before fuzz, so action is never mutated: the placeholder row
    only adds a request to `wp_ajax_fuzz`. Anything else stays a duplicate_parameter error.
    """
    section = raw.get("query_params") if isinstance(raw, dict) else None
    data = section.get("data") if isinstance(section, dict) else None
    if not isinstance(data, list):
        return False
    actions = [row for row in data if isinstance(row, dict) and row.get("name") == "action"]
    real = [row for row in actions if row.get("value") != "fuzz"]
    if len(actions) < 2 or len(real) != 1:
        return False
    section["data"] = [row for row in data if not (isinstance(row, dict) and row.get("name") == "action") or row is real[0]]
    return True


def _load_config(path: Path, adjustments: list[str] | None = None) -> tuple[dict | None, NormalizedConfig | None, str | None]:
    raw, error = _load_json(path)
    if error is not None:
        return None, None, error["message"]
    if adjustments is not None and _collapse_placeholder_action(raw):
        adjustments.append(f"{path}: dropped duplicate query_params:action \"fuzz\" row")
    result = normalize_config(raw, COMPARISON_POLICY)
    if result.errors:
        return None, None, "; ".join(f"{e.path} {e.message}" for e in result.errors)
    return raw, result.config, None


def _load_references(directory: Path, errors: list[str], adjustments: list[str] | None = None) -> dict[tuple[str, str], tuple[Path, dict, NormalizedConfig]]:
    references: dict[tuple[str, str], tuple[Path, dict, NormalizedConfig]] = {}
    duplicates: set[tuple[str, str]] = set()
    adjustments = [] if adjustments is None else adjustments
    for path in sorted(directory.rglob("fuzzer-config*.json")):
        raw, config, error = _load_config(path, adjustments)
        if error is None:
            try:
                key = (_hook_key(config), _reference_auth(path))
            except ValueError as exc:
                error = str(exc)
        if error is not None:
            errors.append(f"reference {path}: {error}")
            continue
        if key in references:
            duplicates.add(key)
        references[key] = (path, raw, config)
    for key in sorted(duplicates):
        errors.append(f"reference hook {_hook_label(key)} is declared by more than one config; excluded")
        references.pop(key)
    return references


def _load_exports(run_dir: Path, errors: list[str], counts: Counter) -> list[tuple[str, Path, dict, NormalizedConfig]] | None:
    """Return None when the summary cannot be read: then nothing was scored."""
    summary, error = _load_json(run_dir / "final-config-summary.json")
    if error is not None:
        errors.append(f"final-config-summary: {error['message']}")
        return None
    if not isinstance(summary, dict) or not isinstance(summary.get("candidates"), list):
        errors.append("final-config-summary: expected an object with a candidates list")
        return None
    if not all(isinstance(candidate, dict) for candidate in summary["candidates"]):
        errors.append("final-config-summary: every candidate must be an object")
        return None
    exports = []
    for candidate in summary["candidates"]:
        hook = candidate.get("hook_name")
        selected = candidate.get("selected_version")
        if selected is None:
            counts["unexported_candidates"] += 1
            continue
        exported = candidate.get("exported_configs", [])
        if not isinstance(exported, list) or not all(isinstance(e, dict) for e in exported):
            errors.append(f"{hook}: exported_configs must be a list of objects")
            continue
        if not isinstance(hook, str) or not hook:
            errors.append(f"candidate with selected_version {selected!r}: hook_name must be a non-empty string")
            continue
        entry = next((e for e in exported if e.get("version") == selected), None)
        # Older summaries (before exported_configs) carry the selected path on the candidate itself.
        config_path = (entry or candidate).get("config_path")
        if not isinstance(config_path, str) or not config_path:
            errors.append(f"{hook}: selected_version {selected!r} has no exported config path")
            continue
        path = run_dir / "final-configs" / PureWindowsPath(config_path).name
        raw, config, error = _load_config(path)
        if error is not None:
            errors.append(f"{hook}: {path}: {error}")
            continue
        exports.append((hook, path, raw, config))
    return exports


def _load_fallbacks(run_dir: Path, errors: list[str], adjustments: list[str]) -> list[tuple[str, NormalizedConfig]]:
    """PHUZZ old configs static primary copied for hooks the run exported nothing for (static-fallback-configs/)."""
    summary, error = _load_json(run_dir / "final-config-summary.json")
    rows = summary.get("static_fallback") if error is None and isinstance(summary, dict) else None
    fallbacks = []
    for row in rows if isinstance(rows, list) else []:
        for entry in (row.get("configs") or []) if isinstance(row, dict) else []:
            config_path = entry.get("config_path") if isinstance(entry, dict) else None
            if not isinstance(config_path, str) or not config_path:
                continue
            # The recorded folder name, not a constant: runs before 2026-12-24 used fallback-configs/.
            recorded = PureWindowsPath(config_path)
            path = run_dir / recorded.parent.name / recorded.name
            _, config, load_error = _load_config(path, adjustments)
            if load_error is not None:
                errors.append(f"{row.get('hook_name')}: {path}: {load_error}")
                continue
            fallbacks.append((str(row.get("hook_name") or ""), config))
    return fallbacks


def _score_pair(reference: tuple[Path, dict, NormalizedConfig], export: tuple[str, Path, dict, NormalizedConfig], counts: Counter) -> dict:
    ref_path, _, ref_config = reference
    hook, path, _, config = export
    ref_params = _counted_params(ref_config)
    all_actual = _declared_params(config)
    actual_params = _counted_params(config)
    shared = ref_params & actual_params
    mismatched = sorted(p for p in shared if _classify(ref_config, *p) != _classify(config, *p))
    ref_request, actual_request = _request_view(ref_params), _request_view(actual_params)
    ref_nonces, actual_nonces = _nonce_params(ref_config), _nonce_params(config)

    counts.update({
        "request_reference_params": len(ref_request),
        "request_actual_params": len(actual_request),
        "request_hit_params": len(ref_request & actual_request),
        "reference_params": len(ref_params),
        "actual_params": len(actual_params),
        "hit_params": len(shared),
        "shared_params": len(shared),
        "agreed_params": len(shared) - len(mismatched),
        "param_match_count": int(ref_params == actual_params),
    })
    return {
        "hook": hook,
        "config": str(path),
        "reference": str(ref_path),
        "param_match": ref_params == actual_params,
        "missing_params": sorted(map(_label, ref_params - actual_params)),
        "extra_params": sorted(map(_label, actual_params - ref_params)),
        "ignored_params": sorted(map(_label, all_actual - actual_params)),
        "classification_mismatches": [_label(p) for p in mismatched],
        "shared_params": sorted(map(_label, shared)),
        # fixed/fuzz of every counted param on each side, for the side-by-side Markdown view.
        "param_classes": {
            "reference": {_label(p): _classify(ref_config, *p) for p in sorted(ref_params)},
            "actual": {_label(p): _classify(config, *p) for p in sorted(actual_params)},
        },
        "classification_differences": [
            {"param": _label(p), "reference": _classify(ref_config, *p), "actual": _classify(config, *p)}
            for p in mismatched
        ],
        "nonce_differences": {
            "only_reference": sorted(map(_label, ref_nonces - actual_nonces)),
            "only_actual": sorted(map(_label, actual_nonces - ref_nonces)),
        },
    }


def _score_plugin(run_dir: Path, batch: dict, reference_dir: Path) -> dict:
    errors: list[str] = []
    adjustments: list[str] = []
    references = _load_references(reference_dir, errors, adjustments)
    counts: Counter = Counter({"reference_hooks": len(references), "unexported_candidates": 0})
    errors_before_exports = len(errors)
    exports = _load_exports(run_dir, errors, counts)
    if exports is None:
        return {"status": "INVALID_EXPORT_SUMMARY", "run": run_dir.name, "reference_dir": str(reference_dir),
                "errors": errors}
    pairs, unreferenced, paired_keys = [], [], set()
    for export in exports:
        try:
            action_key = _hook_key(export[3])
        except ValueError as exc:
            errors.append(f"{export[0]}: {export[1]}: {exc}")
            continue
        key = (action_key, _export_auth(export[0]))
        if key not in references:
            # Reference declares one variant only: it covers every export of that action.
            variants = [k for k in references if k[0] == action_key]
            key = variants[0] if len(variants) == 1 else None
        if key is None:
            unreferenced.append(export[0])
            continue
        paired_keys.add(key)
        pairs.append(_score_pair(references[key], export, counts))
    if not pairs and not unreferenced and len(errors) > errors_before_exports:
        # Every selected export failed to load: nothing was scored, so 0 coverage would be a lie.
        return {"status": "INVALID_EXPORTS", "run": run_dir.name, "reference_dir": str(reference_dir),
                "errors": errors}
    counts["paired_reference_hooks"] = len(paired_keys)
    # A fallback is PHUZZ old itself, not a result of the run: it covers the hook but adds no pair or recall.
    fallback_keys = set()
    for hook, config in _load_fallbacks(run_dir, errors, adjustments):
        try:
            action_key = _hook_key(config)
        except ValueError as exc:
            errors.append(f"{hook}: fallback: {exc}")
            continue
        key = (action_key, _export_auth(hook))
        if key not in references:
            variants = [k for k in references if k[0] == action_key]
            key = variants[0] if len(variants) == 1 else None
        if key is not None and key not in paired_keys:
            fallback_keys.add(key)
    counts["fallback_reference_hooks"] = len(fallback_keys)
    reasons = Counter(c.get("terminal_reason") for c in batch.get("candidates", []) if c.get("terminal_reason"))
    return {
        "status": "SCORED",
        "run": run_dir.name,
        "campaign_status": batch.get("campaign_status"),
        "reference_dir": str(reference_dir),
        "counts": dict(counts),
        "metrics": _metrics(counts),
        "terminal_reasons": dict(sorted(reasons.items())),
        "pairs": sorted(pairs, key=lambda p: p["hook"]),
        "reference_adjustments": adjustments,
        "missing_hooks": sorted(map(_hook_label, set(references) - paired_keys - fallback_keys)),
        "fallback_hooks": sorted(map(_hook_label, fallback_keys)),
        "unreferenced_exports": sorted(unreferenced),
        "errors": errors,
    }


def _select_runs(runs_dir: Path, skipped: list[dict]) -> dict[str, tuple[Path, dict] | None]:
    by_slug: dict[str, list[tuple[Path, dict]]] = {}
    for run_dir in sorted(p for p in runs_dir.iterdir() if p.is_dir()):
        batch, error = _load_json(run_dir / "batch-state.json")
        if error is not None or not isinstance(batch, dict) or not batch.get("plugin_slug"):
            skipped.append({"run": run_dir.name, "reason": "unreadable batch-state.json"})
            continue
        by_slug.setdefault(batch["plugin_slug"], []).append((run_dir, batch))
    selected: dict[str, tuple[Path, dict] | None] = {}
    for slug, runs in by_slug.items():
        selected[slug] = None
        for run_dir, batch in sorted(runs, key=lambda r: r[0].name, reverse=True):
            if batch.get("campaign_status") in _VALID_CAMPAIGN_STATUSES:
                selected[slug] = (run_dir, batch)
                break
            skipped.append({"run": run_dir.name, "reason": f"campaign_status={batch.get('campaign_status')}"})
    return selected


def build_report(runs_dir: Path, references_dir: Path) -> dict:
    runs_dir, references_dir = Path(runs_dir), Path(references_dir)
    for directory in (runs_dir, references_dir):
        if not directory.is_dir():
            raise ValueError(f"not a directory: {directory}")
    skipped: list[dict] = []
    selected = _select_runs(runs_dir, skipped)
    reference_dirs: dict[str, list[Path]] = {}
    for path in sorted(p for p in references_dir.iterdir() if p.is_dir()):
        slug = reference_slug(path.name)
        if slug:
            reference_dirs.setdefault(slug, []).append(path)

    plugins: dict[str, dict] = {}
    for slug in sorted(set(selected) | set(reference_dirs)):
        refs = reference_dirs.get(slug, [])
        run = selected.get(slug)
        if len(refs) > 1:
            plugins[slug] = {"status": "AMBIGUOUS_REFERENCE", "reference_dirs": [str(p) for p in refs]}
        elif not refs:
            plugins[slug] = {"status": "NO_REFERENCE"}
        elif slug not in selected:
            plugins[slug] = {"status": "NO_RUN"}
        elif run is None:
            plugins[slug] = {"status": "NO_COMPLETED_RUN"}
        else:
            plugins[slug] = _score_plugin(run[0], run[1], refs[0])
    return _report(runs_dir, references_dir, plugins, skipped)


def build_run_report(run_dir: Path, reference_dir: Path) -> dict:
    """Score one run (the one that just finished, not the latest per plugin) against one experiment dir."""
    run_dir, reference_dir = Path(run_dir), Path(reference_dir)
    batch, error = _load_json(run_dir / "batch-state.json")
    if error is not None or not isinstance(batch, dict) or not batch.get("plugin_slug"):
        raise ValueError(f"unreadable batch-state.json in {run_dir}")
    if not reference_dir.is_dir():
        raise ValueError(f"not a directory: {reference_dir}")
    plugins = {batch["plugin_slug"]: _score_plugin(run_dir, batch, reference_dir)}
    return _report(run_dir.parent, reference_dir, plugins, [])


_POLICY = ("semantic; params by (section, name), request_* merge query+body; "
           "headers:Content-Type, nonce params and body action beside query action ignored")


def _report(runs_dir: Path, references_dir: Path, plugins: dict[str, dict], skipped: list[dict]) -> dict:
    scored = [p for p in plugins.values() if p["status"] == "SCORED"]
    totals: Counter = Counter()
    reasons: Counter = Counter()
    for plugin in scored:
        totals.update(plugin["counts"])
        reasons.update(plugin["terminal_reasons"])
    return {
        "runs_dir": str(runs_dir),
        "references_dir": str(references_dir),
        "policy": _POLICY,
        "aggregate": {
            "status_counts": dict(sorted(Counter(p["status"] for p in plugins.values()).items())),
            "counts": dict(totals),
            "metrics": _metrics(totals),
            "terminal_reasons": dict(sorted(reasons.items())),
        },
        "plugins": plugins,
        "skipped_runs": skipped,
    }


# Markdown view of a report: where PHUZZ old (experiment configs, the output of PHUZZ's
# 01-analyze-plugin.py) and HookPhuzz final configs differ. Neither side is treated as correct.
# One entry per line: one param per table row, nested bullets in lists.
OLD, NEW = "PHUZZ old", "HookPhuzz"


def _cell(text: str) -> str:
    return text.replace("|", "\\|")


def _code(item: str) -> str:
    return f"`{_cell(item)}`"


def _bullets(label: str, items: list[str]) -> list[str]:
    return [f"- {label}:", *(f"  - {item}" for item in items)] if items else [f"- {label}: —"]


def _param_counts(counts: dict) -> tuple[int, int, int, int]:
    shared = counts.get("hit_params", 0)
    return (shared, counts.get("reference_params", 0) - shared, counts.get("actual_params", 0) - shared,
            counts.get("shared_params", 0) - counts.get("agreed_params", 0))


def _pair_is_identical(pair: dict) -> bool:
    nonces = pair["nonce_differences"]
    return not (pair["missing_params"] or pair["extra_params"] or pair["classification_mismatches"]
                or nonces["only_reference"] or nonces["only_actual"])


def _pair_markdown(pair: dict) -> list[str]:
    """Two columns, one param per row: shared params, then only PHUZZ old, only HookPhuzz, nonces, configs."""
    old, new = pair["param_classes"]["reference"], pair["param_classes"]["actual"]

    def side(param: str, classes: dict[str, str]) -> str:
        return f"{_code(param)} ({classes[param]})" if param in classes else "—"

    nonces = pair["nonce_differences"]
    rows = [(side(p, old), side(p, new)) for p in pair["shared_params"]]
    rows += [(side(p, old), "—") for p in pair["missing_params"]]
    rows += [("—", side(p, new)) for p in pair["extra_params"]]
    rows += [(f"nonce {_code(p)}", "—") for p in nonces["only_reference"]]
    rows += [("—", f"nonce {_code(p)}") for p in nonces["only_actual"]]
    rows.append((f"Config: {_code(pair['reference'])}", f"Config: {_code(pair['config'])}"))
    return [f"### {_cell(pair['hook'])}", "", f"| {OLD} | {NEW} |", "|---|---|",
            *(f"| {left} | {right} |" for left, right in rows), ""]


def render_markdown(report: dict) -> str:
    plugins = report["plugins"]
    scored = {slug: p for slug, p in plugins.items() if p["status"] == "SCORED"}
    lines = [
        f"# {OLD} vs {NEW}: config differences", "",
        f"- Runs: `{report['runs_dir']}`",
        f"- {OLD}: `{report['references_dir']}`",
        "- Rules:",
        "  - params are compared by (section, name)",
        "  - `headers:Content-Type` and a body `action` next to the query `action` are not counted",
        "  - nonces are listed in their own rows", "",
        "## Summary", "",
        f"| Plugin | Run | Hooks both | Hooks only {OLD} | Hooks only {NEW} | Params both | Params only {OLD} "
        f"| Params only {NEW} | Fixed/fuzz differences |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    totals = [0] * 7
    for slug, plugin in scored.items():
        row = [plugin["counts"].get("paired_reference_hooks", 0), len(plugin["missing_hooks"]),
               len(plugin["unreferenced_exports"]), *_param_counts(plugin["counts"])]
        totals = [a + b for a, b in zip(totals, row)]
        lines.append(f"| {_cell(slug)} | {_cell(plugin['run'])} | " + " | ".join(map(str, row)) + " |")
    lines.append("| **Total** | | " + " | ".join(f"**{value}**" for value in totals) + " |")

    for slug, plugin in scored.items():
        pairs = plugin["pairs"]
        identical = [f"{_code(p['hook'])} ({len(p.get('shared_params', []))} params)"
                     for p in pairs if _pair_is_identical(p)]
        lines += ["", f"## {_cell(slug)} — run {_cell(plugin['run'])}", ""]
        lines += _bullets(f"Hooks only {OLD}", [_code(h) for h in plugin["missing_hooks"]])
        lines += _bullets(f"Hooks kept from {OLD} (static fallback, no verified config from this run)",
                          [_code(h) for h in plugin.get("fallback_hooks", [])])
        lines += _bullets(f"Hooks only {NEW}", [_code(h) for h in plugin["unreferenced_exports"]])
        lines.append(f"- {NEW} candidates not exported: {plugin['counts'].get('unexported_candidates', 0)}")
        lines += _bullets("Errors", [_cell(error) for error in plugin["errors"]]) if plugin["errors"] else []
        lines += _bullets("Identical hooks", identical)
        lines.append("")
        for pair in pairs:
            if not _pair_is_identical(pair):
                lines += _pair_markdown(pair)

    unscored: dict[str, list[str]] = {}
    for slug, plugin in plugins.items():
        if plugin["status"] != "SCORED":
            unscored.setdefault(plugin["status"], []).append(slug)
    if unscored:
        lines += ["", "## Not compared", ""]
        for status, slugs in sorted(unscored.items()):
            lines.append(f"- {status} ({len(slugs)}):")
            for slug in slugs:
                lines.append(f"  - {_cell(slug)}")
                lines += [f"    - {_cell(error)}" for error in plugins[slug].get("errors", [])]
    return "\n".join(lines).rstrip() + "\n"


def diff_baseline(baseline: dict, current: dict) -> dict:
    regressions, improvements = [], []
    for slug, before in sorted(baseline.get("plugins", {}).items()):
        if before.get("status") != "SCORED":
            continue
        after = current.get("plugins", {}).get(slug)
        if after is None or after.get("status") != "SCORED":
            regressions.append({"plugin": slug, "metric": "status", "baseline": "SCORED",
                                "current": after.get("status") if after else "MISSING"})
            continue
        for metric in METRICS:
            old, new = before["metrics"].get(metric), after["metrics"].get(metric)
            if old is None:
                continue
            entry = {"plugin": slug, "metric": metric, "baseline": old, "current": new}
            if new is None or new < old - 1e-9:
                regressions.append(entry)
            elif new > old + 1e-9:
                improvements.append(entry)
    return {"regressions": regressions, "improvements": improvements}


def _fmt(value: Any) -> str:
    return "-" if value is None else (f"{value:.2f}" if isinstance(value, float) else str(value))


def _print_summary(report: dict, output: Path) -> None:
    for slug, plugin in report["plugins"].items():
        if plugin["status"] == "SCORED":
            m = plugin["metrics"]
            print(f"{slug}: hooks={_fmt(m['hook_recall'])} recall={_fmt(m['param_recall'])} "
                  f"precision={_fmt(m['param_precision'])} class={_fmt(m['classification_agreement'])} "
                  f"param_match={m['param_match_count']} req_recall={_fmt(m['request_param_recall'])} "
                  f"req_precision={_fmt(m['request_param_precision'])} errors={len(plugin['errors'])} run={plugin['run']}")
    agg = report["aggregate"]
    print(f"Status: {agg['status_counts']}")
    print("Aggregate: " + " ".join(f"{k}={_fmt(v)}" for k, v in agg["metrics"].items()))
    print(f"Terminal reasons: {agg['terminal_reasons']}")
    print(f"Skipped runs: {len(report['skipped_runs'])}")
    diff = report.get("baseline_diff")
    if diff is not None:
        print(f"Baseline: {len(diff['regressions'])} regressions, {len(diff['improvements'])} improvements")
        for entry in diff["regressions"]:
            print(f"  REGRESSION {entry['plugin']} {entry['metric']}: {_fmt(entry['baseline'])} -> {_fmt(entry['current'])}")
    print(f"Report: {output}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Score online-linked runs against experiment reference configs")
    parser.add_argument("--runs", required=True, type=Path)
    parser.add_argument("--references", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--markdown", type=Path, help="Also write a PHUZZ old vs HookPhuzz diff as Markdown")
    args = parser.parse_args(argv)

    baseline = None
    # The report must never replace a run, a reference config or the baseline it compares against.
    if _output_conflicts(args.output, [args.runs, args.references]):
        print("Benchmark error: --output must be outside --runs and --references", file=sys.stderr)
        return 2
    if args.markdown is not None and (
        _output_conflicts(args.markdown, [args.runs, args.references, *([args.baseline] if args.baseline else [])])
        or _same_path(args.markdown, args.output)
    ):
        print("Benchmark error: --markdown must be outside --runs/--references and differ from --output/--baseline",
              file=sys.stderr)
        return 2
    if args.baseline is not None:
        if _output_conflicts(args.output, [args.baseline]):
            print("Benchmark error: --output would overwrite --baseline", file=sys.stderr)
            return 2
        baseline, error = _load_json(args.baseline)
        if error is not None or not isinstance(baseline, dict):
            print(f"Benchmark error: baseline {args.baseline}: {error['message'] if error else 'not an object'}", file=sys.stderr)
            return 2
    try:
        report = build_report(args.runs, args.references)
    except (OSError, ValueError) as exc:
        print(f"Benchmark error: {exc}", file=sys.stderr)
        return 2
    if baseline is not None:
        report["baseline_diff"] = diff_baseline(baseline, report)
    try:
        _write_json_atomic(args.output, report)
    except (OSError, TypeError, ValueError) as exc:
        print(f"Benchmark error: cannot write {args.output}: {exc}", file=sys.stderr)
        return 2
    if args.markdown is not None:
        try:
            _write_text_atomic(args.markdown, render_markdown(report))
        except OSError as exc:
            print(f"Benchmark error: cannot write {args.markdown}: {exc}", file=sys.stderr)
            return 2
        print(f"Markdown: {args.markdown}")
    _print_summary(report, args.output)
    statuses = report["aggregate"]["status_counts"]
    if not statuses.get("SCORED") and (statuses.get("INVALID_EXPORT_SUMMARY") or statuses.get("INVALID_EXPORTS")):
        # Bad input left nothing scored: the report is written, but the run is not a success.
        print("Benchmark error: no run could be scored; see INVALID_EXPORT_SUMMARY/INVALID_EXPORTS errors",
              file=sys.stderr)
        return 2
    return 1 if baseline is not None and report["baseline_diff"]["regressions"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
