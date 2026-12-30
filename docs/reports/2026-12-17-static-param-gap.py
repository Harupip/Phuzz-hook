"""Recount the parameters in a callback's own body that are in no final config of the sampled runs.

Run from the repository root: python docs/reports/2026-12-17-static-param-gap.py
Reads the saved final configs and Zend traces (git-ignored, local only) and the plugin ZIPs; writes only to a temp folder.
See 2026-12-17-static-param-gap.md for the result and what blocks each parameter.
"""
import hashlib
import json
import os
import re
import sys
import tempfile
import zipfile
from pathlib import Path

CODE = Path(__file__).resolve().parents[2] / "phuzz-main" / "code"
sys.path.insert(0, str(CODE / "fuzzer"))
from config_comparison.phuzz_generate import generate  # noqa: E402
from filesystem_paths import filesystem_path  # noqa: E402
from online_linked.coordination.candidate_identity import _canonical_callback_name  # noqa: E402
from seed_generation.source_assisted.input_extractor import InputSignatureExtractor  # noqa: E402

RUNS = """cookie-law-info-20261209T155352Z cookie-notice-20261203T150620Z cookie-notice-20261204T161523Z
cookie-notice-20261215T152705Z custom-fonts-20261204T092018Z disable-comments-20261204T094732Z
essential-addons-for-elementor-lite-20261207T085449Z essential-addons-for-elementor-lite-20261216T133011Z
happy-elementor-addons-20261216T142630Z happy-elementor-addons-20261216T161212Z
so-widgets-bundle-20261208T155834Z so-widgets-bundle-20261208T163430Z so-widgets-bundle-20261209T080939Z
so-widgets-bundle-20261209T092828Z wpforms-lite-20261207T164155Z wpforms-lite-20261207T165015Z
wpforms-lite-20261207T165647Z wpforms-lite-20261208T102204Z wpforms-lite-20261208T110930Z
wpvivid-backuprestore-20261209T160415Z wpvivid-backuprestore-20261210T110421Z""".split()
SECTIONS = ("body_params", "query_params", "cookies", "json_params")


def ignored(name):
    return name in ("action", "security", "_locale", "wp_lang", "_wp_http_referer") or "nonce" in name.lower()


def names(config, with_fuzz=False):
    """Root field names; PHUZZ old can drop a field from "data" and keep it in "fuzz"."""
    found = set()
    for section in SECTIONS:
        part = config.get(section) or {}
        rows = [row["name"] for row in part.get("data", [])] + (part.get("fuzz", []) if with_fuzz else [])
        found |= {name.split("[")[0] for name in rows}
    return {name for name in found if not ignored(name)}


def touched_inputs(run_dir):
    """{(hook, root callback): root field names} any saved replay or probe trace touches, isset() included."""
    touched = {}
    for state_path in filesystem_path(run_dir / "campaigns").glob("*/state.json"):
        versions = json.loads(state_path.read_text("utf-8-sig")).get("versions") or [{}]
        for folder, _, files in os.walk(state_path.parent):
            for file in files if Path(folder).name == "zend" else []:
                for event in json.loads((Path(folder) / file).read_text("utf-8-sig")).get("events") or []:
                    context = event.get("callback_context") or {}
                    if context.get("attributed") is True and event.get("path") and event.get("source") in ("GET", "POST", "REQUEST"):
                        key = (versions[0].get("hook_name"), _canonical_callback_name(context.get("root_callback")))
                        touched.setdefault(key, set()).add(str(event["path"][0]))
    return touched


hooks = {}
for run in RUNS:
    slug = re.sub(r"-\d{8}T\d{6}Z$", "", run)
    run_dir = CODE / "fuzzer/output/online-linked" / run
    touched = touched_inputs(run_dir)
    for path in sorted((run_dir / "final-configs").glob("*.json")):
        config = json.loads(path.read_text("utf8"))
        meta = config["metadata"]
        row = hooks.setdefault((slug, meta["hook_name"]), {"published": set(), "traced": set()})
        row["published"] |= names(config)
        row["traced"] |= touched.get((meta["hook_name"], _canonical_callback_name(meta["callback_repr"])), set())
        row["file"], row["line"] = meta["callback_source_file"], meta["callback_start_line"]

total_old = total_body = total_traced = 0
zips_folder = CODE / "web/applications/wordpress/_plugins"
with tempfile.TemporaryDirectory() as temp:
    for slug in sorted({slug for slug, _ in hooks}):
        plugin_zip = next(p for p in (zips_folder / "archive" / f"{slug}.zip", zips_folder / f"{slug}.zip") if p.exists())
        print(f"\n{slug}: {plugin_zip.relative_to(zips_folder).as_posix()} "
              f"sha256={hashlib.sha256(plugin_zip.read_bytes()).hexdigest()}")
        old = {}
        generate(plugin_zip, Path(temp) / slug)
        for path in (Path(temp) / slug).glob("*.json"):
            hook = "wp_ajax_" + re.sub(r"^fuzzer-config\.|\.json$", "", path.name)
            old.setdefault(hook, set()).update(names(json.loads(path.read_text("utf8")), with_fuzz=True))
        with zipfile.ZipFile(plugin_zip) as archive:
            for (hook_slug, hook), row in sorted(hooks.items()):
                if hook_slug != slug:
                    continue
                source = Path(temp) / "callback.php"
                source.write_bytes(archive.read(row["file"].split("/wp-content/plugins/")[-1]))
                lines = {}
                for item in InputSignatureExtractor().extract(
                    {"source_file": str(source), "start_line": row["line"]}
                )["input_params"]:
                    name = item["name"].split("[")[0]
                    if item["source"] in ("GET", "POST", "REQUEST") and not ignored(name):
                        lines.setdefault(name, item["line"])
                by_old, by_body = old.get(hook, set()) - row["published"], set(lines) - row["published"]
                traced = by_body & row["traced"]
                total_traced += len(traced)
                total_old, total_body = total_old + len(by_old), total_body + len(by_body)
                if by_old or by_body:
                    print(f"  {hook}  {row['file'].split('/wp-content/plugins/')[-1]}:{row['line']}")
                    print("    not in final-configs:", ", ".join(f"{n}:{lines[n]}" for n in sorted(by_body)) or "-")
                    if traced:
                        print("    of these, touched in a Zend trace of this callback:", ", ".join(sorted(traced)))
                    if by_old - by_body:
                        print("    only in PHUZZ old (not in the real callback):", ", ".join(sorted(by_old - by_body)))
print(f"\nhooks={len(hooks)} phuzz_old_not_in_final_configs={total_old} "
      f"callback_body_not_in_final_configs={total_body} of_these_traced_by_zend={total_traced}")
