"""Compare, per plugin, the hooks and parameters found by the static generator and by the dynamic (Zend) runs.

Run from the repository root:
    python docs/reports/2026-12-27-static-vs-dynamic.py                markdown tables
    python docs/reports/2026-12-27-static-vs-dynamic.py cookie-notice  every hook and parameter of one plugin
Reads the plugin ZIPs, fuzzer/configs/online-linked and fuzzer/output/online-linked (git-ignored, local only);
writes only to a temp folder. See 2026-12-27-static-vs-dynamic.md for the definitions.
"""
import json
import re
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

CODE = Path(__file__).resolve().parents[2] / "phuzz-main" / "code"
FUZZER = CODE / "fuzzer"
sys.path.insert(0, str(FUZZER))
sys.stdout.reconfigure(encoding="utf-8")
from config_comparison.phuzz_generate import generate  # noqa: E402
from filesystem_paths import filesystem_path  # noqa: E402
from online_linked.static_primary import _hook_name  # noqa: E402

ZIPS = CODE / "web/applications/wordpress/_plugins"
CONFIGS = FUZZER / "configs/online-linked"
RUNS = FUZZER / "output/online-linked"
# From this day runs could start from static configs or static parameter hints.
STATIC_SEEDING_STARTED = datetime(2026, 12, 18)


def names(config, with_fuzz=False):
    """Root field names without action and nonces; the static generator can keep a field only in "fuzz"."""
    found = set()
    for section in ("body_params", "query_params", "cookies", "json_params"):
        part = config.get(section) or {}
        found |= {str(row["name"]) for row in part.get("data", [])}
        if with_fuzz:
            found |= {re.sub(r"\\(.)", r"\1", name) for name in part.get("fuzz", [])}
    skip = ("action", "security", "_locale", "wp_lang", "_wp_http_referer")
    return {name for name in (raw.split("[")[0] for raw in found) if name not in skip and "nonce" not in name.lower()}


def static_hooks(slug, folder):
    plugin_zip = next(p for p in (ZIPS / f"{slug}.zip", ZIPS / "archive" / f"{slug}.zip") if p.exists())
    generate(plugin_zip, folder / slug)
    hooks = {}
    for path in (folder / slug).glob("fuzzer-config.*.json"):
        config = json.loads(path.read_text("utf8"))
        hook = _hook_name(re.sub(r"^fuzzer-config\.|(\.\d+)?\.json$", "", path.name), config)
        hooks.setdefault(hook, set()).update(names(config, with_fuzz=True))
    return hooks


def saved_runs():
    """({campaign: run}, runs that were given static configs or static hints)."""
    campaigns, seeded = {}, set()
    for run in RUNS.iterdir():
        state = run / "batch-state.json"
        if (run / "static-params.json").exists() or (
            state.exists() and "static_primary" in json.loads(state.read_text("utf-8-sig"))
        ):
            seeded.add(run.name)
        if (run / "campaigns").exists():
            campaigns.update({campaign.name: run.name for campaign in (run / "campaigns").iterdir()})
    return campaigns, seeded


def dynamic_hooks(slug, campaigns, seeded):
    hooks = {}
    for campaign in filesystem_path(CONFIGS / slug).iterdir():
        paths = list(campaign.glob("versions/v*/v*-config.json"))  # accepted versions, not probe trials
        if not paths:
            continue
        configs = [json.loads(path.read_text("utf-8-sig")) for path in paths]
        runs = set(re.findall(re.escape(slug) + r"-\d{8}T\d{6}Z", json.dumps([c.get("metadata") for c in configs])))
        if campaign.name in campaigns:
            runs.add(campaigns[campaign.name])
        known = bool(runs) and all((RUNS / run).exists() for run in runs)
        written = datetime.fromtimestamp(min(path.stat().st_mtime for path in paths))
        if runs & seeded or (not known and written >= STATIC_SEEDING_STARTED):
            continue
        for config in configs:
            hooks.setdefault(config["metadata"]["hook_name"], set()).update(names(config))
    return hooks


def diff(static, dynamic):
    return f"{dynamic - static:+d}" if dynamic != static else "0"


def count(hooks, only=None):
    return sum(len(hooks[hook]) for hook in (hooks if only is None else only))


campaigns, seeded = saved_runs()
slugs = [p.name for p in sorted(CONFIGS.iterdir()) if not p.name.startswith("hookphuzz-")]
with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp, ThreadPoolExecutor(6) as pool:
    if len(sys.argv) > 1:
        slugs = [slug for slug in slugs if slug == sys.argv[1]] or sys.exit("unknown plugin")
    static = dict(zip(slugs, pool.map(lambda slug: static_hooks(slug, Path(temp)), slugs)))
dynamic = {slug: dynamic_hooks(slug, campaigns, seeded) for slug in slugs}

if len(sys.argv) > 1:
    s, d = static[slugs[0]], dynamic[slugs[0]]
    for hook in sorted(set(s) | set(d)):
        side = "cả hai" if hook in s and hook in d else ("chỉ static" if hook in s else "chỉ dynamic")
        print(f"{hook}  [{side}]")
        for label, found in (("cả hai", s.get(hook, set()) & d.get(hook, set())),
                             ("chỉ static", s.get(hook, set()) - d.get(hook, set())),
                             ("chỉ dynamic", d.get(hook, set()) - s.get(hook, set()))):
            if found:
                print(f"    param {label}: {', '.join(sorted(found))}")
    sys.exit()

ran = sorted((slug for slug in slugs if dynamic[slug]), key=lambda x: len(static[x]) - len(dynamic[x]))
print("| Plugin | Config static | Config dynamic | Lệch | Param static | Param dynamic | Lệch | Dynamic không param | Ghi chú |")
print("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |")
for slug in ran:
    s, d = static[slug], dynamic[slug]
    rest, empty, missed = sum(h.startswith("rest_route:") for h in d), sum(not v for v in d.values()), len(set(s) - set(d))
    notes = [f"{rest} REST"] if rest else []
    if missed * 2 >= len(s):
        notes.append(f"thiếu {missed}/{len(s)} hook static")
    print(f"| {slug} | {len(s)} | {len(d)} | {diff(len(s), len(d))} | {count(s)} | {count(d)} | "
          f"{diff(count(s), count(d))} | {empty} | {', '.join(notes)} |")

print("\n| Plugin | Hook chung | Param static | Param dynamic | Chỉ static có | Chỉ dynamic có |")
print("| --- | ---: | ---: | ---: | ---: | ---: |")
for slug in ran:
    s, d = static[slug], dynamic[slug]
    both = set(s) & set(d)
    only_static, only_dynamic = sum(len(s[h] - d[h]) for h in both), sum(len(d[h] - s[h]) for h in both)
    if only_static or only_dynamic:
        print(f"| {slug} | {len(both)} | {count(s, both)} | {count(d, both)} | {only_static} | {only_dynamic} |")
