"""List the plugin callbacks that use the less common DPD access types, so those types can be tested again.

Run from the repository root (about 20 seconds):
    python docs/reports/2026-12-29-dpd-callbacks.py
Reads the plugin ZIPs and fuzzer/configs/online-linked (git-ignored, local only) and never runs plugin code.
Types used by more than COMMON callbacks are left out: any plugin run covers them.
Writes 2026-12-29-dpd-callbacks.csv (every callback, by plugin) and 2026-12-29-dpd-callbacks.md (a short list per type) next to it.
Test results are kept in the CSV only (AGENTS.md says who fills them in); a new run carries them over.
"""
import csv
import json
import re
import subprocess
import sys
import tempfile
import zipfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
CODE = HERE.parents[1] / "phuzz-main" / "code"
sys.path.insert(0, str(CODE / "fuzzer"))
sys.stdout.reconfigure(encoding="utf-8")
from filesystem_paths import filesystem_path  # noqa: E402

ZIPS = CODE / "web/applications/wordpress/_plugins"
CONFIGS = filesystem_path(CODE / "fuzzer/configs/online-linked")
SKIP = re.compile(r"hookphuzz-|hp-ap|show-all-comments-in-one-page-old|2\.7\.2")
PICKS = 10
COMMON = 40
RESULTS = ["Ngày test lại", "Kết quả", "Ghi chú"]
# (group, title, code shape, scanner tags)
TYPES = [
    ("Nhóm cốt lõi", "ZEND_FETCH_DIM_R", "`$_POST['k']`", ["READ"]),
    ("Nhóm cốt lõi", "ZEND_FETCH_DIM_IS", "`$_POST['k'] ?? ''`", ["COALESCE", "ALIAS_COALESCE", "COPY_COALESCE", "PARAM_COALESCE", "PROP_COALESCE", "SUB_COALESCE"]),
    ("Nhóm cốt lõi", "ZEND_ISSET_ISEMPTY_DIM_OBJ", "`isset($_POST['k'])`, `empty(...)`", ["ISSET"]),
    ("Nhóm cốt lõi", "ZEND_ARRAY_KEY_EXISTS", "`array_key_exists('k', $_POST)`", ["ARRAY_KEY_EXISTS"]),
    ("Nhóm cốt lõi", "ZEND_FETCH_LIST_R", "`['k' => $x] = $_POST`", ["FETCH_LIST_R"]),
    ("Nhóm cốt lõi", "ZEND_ASSIGN (gán alias)", "`$d = $_POST; $d['k']`, `isset($d['k'])`", ["ALIAS_READ", "ALIAS_ISSET"]),
    ("Nhóm cốt lõi", "HashTable*: cả mảng vào helper", "`helper($_POST)` rồi đọc key bên trong", ["PARAM_READ", "PARAM_ISSET"]),
    ("Nhóm cốt lõi", "HashTable*: cả mảng vào thuộc tính", "`$this->d = $_POST`, đọc ở method khác", ["PROP_READ", "PROP_ISSET"]),
    ("Nhóm cốt lõi", "$_FILES", "`$_FILES['k']`", ["SRC_FILES"]),
    ("Nhóm bổ trợ", "ZEND_FETCH_R (cả mảng làm đối số)", "`f($_POST)`", ["WHOLE_ARRAY_ARG"]),
    ("Nhóm bổ trợ", "Bản chép của mảng request", "`$d = wp_unslash($_POST); $d['k']`", ["COPY_READ", "COPY_ISSET"]),
    ("Nhóm bổ trợ", "Mảng con lấy ra biến", "`$r = $_POST['rows']; $r['k']`, `isset($r['k'])`", ["SUB_READ", "SUB_ISSET"]),
    ("Nhóm bổ trợ", "ZEND_FETCH_DIM_W / RW, ASSIGN_DIM", "`$_POST['k'] = ...`", ["WRITE"]),
    ("Nhóm bổ trợ", "ZEND_ISSET_ISEMPTY_VAR", "`isset($_POST)`, `empty($_POST)`", ["ISSET_VAR"]),
    ("Nhóm bổ trợ", "ZEND_RETURN", "helper `return $_POST['k']`", ["RETURN"]),
    ("Nhóm bổ trợ", "ZEND_CAST", "`(int) $_POST['k']`", ["CAST"]),
    ("Nhóm bổ trợ", "ZEND_FE_RESET_R / FE_FETCH_R (theo key)", "`foreach ($_POST['items'] as $it)`", ["FOREACH_KEY"]),
    ("Nhóm bổ trợ", "ZEND_FE_RESET_R trên cả mảng / mảng con", "`foreach ($_POST as $k => $v)`", ["FOREACH_ALL"]),
    ("Nhóm bổ trợ", "Key lồng nhau", "`$_POST['a']['b']`", ["NESTED"]),
    ("Nhóm bổ trợ", "Key động", "`$_POST[$k]`", ["DYNAMIC_KEY"]),
    ("A. Hàm đọc input gốc của PHP", "filter_input()", "`filter_input(INPUT_POST, 'k')`", ["FILTER_INPUT"]),
    ("A. Hàm đọc input gốc của PHP", "filter_has_var()", "`filter_has_var(INPUT_POST, 'k')`", ["FILTER_HAS_VAR"]),
    ("A. Hàm đọc input gốc của PHP", "filter_input_array()", "`filter_input_array(INPUT_POST, [...])`", ["FILTER_INPUT_ARRAY"]),
    ("A. Hàm đọc input gốc của PHP", "parse_str() / wp_parse_str()", "`parse_str($_POST['k'], $out)`", ["PARSE_STR"]),
    ("B. Raw body và HTTP header", "php://input", "`file_get_contents('php://input')`", ["RAW_BODY"]),
    ("B. Raw body và HTTP header", "getallheaders() / apache_request_headers()", "`getallheaders()`", ["HEADERS"]),
    ("B. Raw body và HTTP header", "json_decode() trên tham số", "`json_decode($_POST['k'])`", ["JSON_DECODE"]),
    ("C. API REST của WordPress", "WP_REST_Request::get_param()", "`$request->get_param('k')`", ["GET_PARAM"]),
    ("C. API REST của WordPress", "WP_REST_Request::has_param()", "`$request->has_param('k')`", ["HAS_PARAM"]),
    ("C. API REST của WordPress", "WP_REST_Request::get_params()", "`$request->get_params()`", ["GET_PARAMS"]),
    ("C. API REST của WordPress", "WP_REST_Request::get_json_params()", "`$request->get_json_params()`", ["GET_JSON_PARAMS"]),
    ("C. API REST của WordPress", "WP_REST_Request::get_body_params()", "`$request->get_body_params()`", ["GET_BODY_PARAMS"]),
    ("C. API REST của WordPress", "WP_REST_Request::get_query_params()", "`$request->get_query_params()`", ["GET_QUERY_PARAMS"]),
    ("C. API REST của WordPress", "Guard trên mảng REST", "`$p = $request->get_params(); isset($p['k'])`, `$p['k'] ?? ''`", ["REST_ARRAY_GUARD"]),
    ("C. API REST của WordPress", "offsetGet()", "`$request['k']`", ["OFFSET_GET"]),
    ("C. API REST của WordPress", "offsetExists()", "`isset($request['k'])`, `$request['k'] ?? ''`", ["OFFSET_EXISTS"]),
    ("Nguồn đặc biệt", "$_REQUEST", "`$_REQUEST['k']`", ["SRC_REQUEST"]),
    ("Nguồn đặc biệt", "$_COOKIE", "`$_COOKIE['k']`", ["SRC_COOKIE"]),
    ("CmpLog (tìm giá trị, không tìm tên)", "ZEND_IS_EQUAL / IS_IDENTICAL (và phủ định)", "`$_POST['k'] === 'x'`", ["IS_EQUAL"]),
    ("CmpLog (tìm giá trị, không tìm tên)", "ZEND_SWITCH_STRING", "`switch ($_POST['k']) { case 'x': ... }`", ["SWITCH_STRING"]),
    ("CmpLog (tìm giá trị, không tìm tên)", "ZEND_IN_ARRAY", "`in_array($_POST['k'], ['x', 'y'])`", ["IN_ARRAY"]),
    ("CmpLog (tìm giá trị, không tìm tên)", "in_array() trong namespace", "`in_array($_POST['k'], ['x', 'y'])`, file có `namespace` và không viết `\\in_array`", ["IN_ARRAY_NAMESPACED"]),
]
# Types no plugin callback uses: where a test case exists instead.
FALLBACK = {
    "ZEND_FETCH_LIST_R": "Dùng `fuzzer/tests/fixtures/hookphuzz-key-exists-and-list-fixture.php`.",
    "getallheaders() / apache_request_headers()": "LearnPress có gọi ở `inc/MCP/Auth/ApiKeyAuthenticator.php:285`, nhưng ở bước xác thực API key, script không nối được tới callback nào. Cần viết fixture.",
}
# Read by hand: why a listed callback is not a usable test as it stands.
NOTES = {
    "php://input": "**Callback này không dùng để test được:** `LP_Request::get()` chỉ đọc `php://input` khi `$env` là `put` hoặc `delete`, còn `update_email_status` gọi với mặc định `request`. Cần viết fixture.",
}


def runtime_callbacks(slug):
    found = {}
    for path in (CONFIGS / slug).glob("*/versions/v*/v*-config.json") if (CONFIGS / slug).exists() else ():
        meta = json.loads(path.read_text("utf-8-sig")).get("metadata", {})
        found[meta.get("hook_name")] = {"hook": meta.get("hook_name") or "", "repr": meta.get("callback_repr") or "",
                                        "file": meta.get("callback_source_file") or "", "line": meta.get("callback_start_line") or 0}
    return list(found.values())


def scan(path, folder):
    seen, out = folder / f"{path.stem}.in.json", folder / f"{path.stem}.out.json"
    seen.write_text(json.dumps(runtime_callbacks(path.stem)), "utf8")
    subprocess.run(["php", str(HERE / "2026-12-29-dpd-callbacks.php"), str(path), str(seen), str(out)], check=True, timeout=110)
    result = json.loads(out.read_text("utf8"))
    return path.stem, result, wrong_lines(path, result["callbacks"])


def wrong_lines(path, callbacks):
    """Hits whose literal keys are not in the source at the reported line: a check on the scanner itself."""
    bad, sources = [], {}
    with zipfile.ZipFile(path) as archive:
        for callback in callbacks:
            for hit in callback["hits"]:
                if hit["file"] not in sources:
                    sources[hit["file"]] = archive.read(hit["file"]).decode("utf8", "replace").split("\n")
                near = "\n".join(sources[hit["file"]][max(0, hit["line"] - 4):hit["line"] + 4])
                key = hit["key"].split(" -> ")[0].split(" == ")[0].split(": ")[0].split("(")[0]
                last = re.split(r"[:\[]", re.sub(r"\{.*", "", key).rstrip("]*["))[-1].rstrip("]")
                through_value = hit["type"] in ("IS_EQUAL", "SWITCH_STRING", "IN_ARRAY", "IN_ARRAY_NAMESPACED")  # $x = $_POST['k'] earlier
                through_name = hit["type"].startswith(("PARAM_", "SUB_", "ALIAS_", "COPY_", "PROP_", "REST_ARRAY", "FOREACH", "SRC_", "NESTED", "CAST", "RETURN", "DYNAMIC"))
                if last and not through_value and last not in near and hit["type"] != "FOREACH_ALL" and not (through_name and "[" in key):
                    bad.append((path.stem, hit))
    return bad


def main():
    zips = [p for p in [*ZIPS.glob("*.zip"), ZIPS / "archive/astra-sites.zip", ZIPS / "archive/ninja-forms.zip"] if not SKIP.search(p.name)]
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp, ThreadPoolExecutor(6) as pool:
        scans = sorted(pool.map(lambda p: scan(p, Path(temp)), zips), key=lambda x: x[0])
    unmatched = [f"{slug}: {name}" for slug, result, _ in scans for name in result["lost"]]
    bad = [item for _, _, items in scans for item in items]
    rows = defaultdict(list)
    for slug, result, _ in scans:
        for callback in result["callbacks"]:
            ran = [h for h, origin in callback["hooks"].items() if origin == "runtime"]
            hooks = ran or list(callback["hooks"])
            by_tag = defaultdict(list)
            for hit in callback["hits"]:
                if hit["type"] == "SRC_FILES" or not hit["key"].startswith("FILES:"):  # the extension cannot see $_FILES, so it is a type of its own
                    by_tag[hit["type"]].append(hit)
            for group, title, _, tags in TYPES:
                hits = [hit for tag in tags for hit in by_tag[tag]]
                if hits:
                    rows[title].append({"slug": slug, "callback": callback["callback"], "hooks": hooks, "ran": bool(ran), "hits": hits})
    common = [(title, len(rows[title])) for _, title, *_ in TYPES if len(rows[title]) > COMMON]
    rare = sorted((t for t in TYPES if len(rows[t[1]]) <= COMMON), key=lambda t: len(rows[t[1]]))
    write_csv(rows, rare)
    write_markdown(rows, rare, common, scans, unmatched)
    print(f"plugins={len(scans)} callbacks={sum(len(r['callbacks']) for _, r, _ in scans)} types={len(rare)} rows={sum(len(rows[t[1]]) for t in rare)}")
    print("unmatched runtime callbacks:", unmatched)
    print("lines that do not contain the reported key:", len(bad))
    for slug, hit in bad[:15]:
        print("  ", slug, hit)


def write_csv(rows, types):
    path = HERE / "2026-12-29-dpd-callbacks.csv"
    tested = {}
    if path.exists():
        with open(path, encoding="utf-8-sig", newline="") as old:
            tested = {(r["Plugin"], r["Callback"], r["Loại DPD"]): [r[c] for c in RESULTS] for r in csv.DictReader(old) if any(r[c] for c in RESULTS)}
    lines = []
    for group, title, *_ in types:
        for row in rows[title]:
            lines.append([row["slug"], " | ".join(row["hooks"]), row["callback"], title, group, ", ".join(dict.fromkeys(h["key"] for h in row["hits"])),
                          "Có" if row["ran"] else "", *tested.pop((row["slug"], row["callback"], title), [""] * len(RESULTS))])
    if tested:
        sys.exit(f"Nothing written: these tested rows are no longer in the scan: {list(tested)}")
    with open(path, "w", encoding="utf-8-sig", newline="") as out:
        writer = csv.writer(out)
        writer.writerow(["Plugin", "Hook", "Callback", "Loại DPD", "Nhóm DPD", "Tham số", "Đã từng chạy dynamic", *RESULTS])
        writer.writerows(sorted(lines, key=lambda line: (line[0], line[2])))  # stable: rarest type first within a callback


def rank(row):
    best = min(row["hits"], key=hit_rank)
    return (not row["ran"], "{…}" in row["hooks"][0], hit_rank(best), len(row["hits"]))


def hit_rank(hit):
    return (hit["via"].count(">") + bool(hit["via"]), "{" in hit["key"], hit["key"].endswith("== ''"))


def pick(rows):
    """Best candidates first, one per plugin before a second one from the same plugin."""
    ordered, used = sorted(rows, key=rank), defaultdict(int)
    for row in ordered:
        row["turn"] = used[row["slug"]]
        used[row["slug"]] += 1
    return sorted(ordered, key=lambda row: (row["turn"], rank(row)))[:PICKS]


def cell(text):
    return text.replace("|", "\\|").replace("\n", " ")


def write_markdown(rows, types, common, scans, unmatched):
    total = sum(len(r["callbacks"]) for _, r, _ in scans)
    lines = [
        "# Callback plugin theo các loại DPD ít gặp, dùng để test lại", "",
        f"29/12/2026. Loại DPD lấy từ mục 3.4 của Google Docs \"Fix PHUZZ wordpress\". Quét {len(scans)} plugin trong `_plugins`, {total} callback AJAX, admin-post, login, admin-action và REST.", "",
        f"- **Chỉ gồm loại ít gặp** (tối đa {COMMON} callback), hiếm nhất xếp trước. Đã bỏ các loại gần như run nào cũng gặp: " + ", ".join(f"{t} ({n})" for t, n in common) + ".",
        "- **Danh sách đầy đủ:** [2026-12-29-dpd-callbacks.csv](2026-12-29-dpd-callbacks.csv), xếp theo plugin, mỗi dòng là một cặp callback + loại DPD. **Kết quả test chỉ ghi ở đó**, theo quy tắc trong [AGENTS.md](../../AGENTS.md).",
        f"- **File này:** xếp theo loại DPD, tối đa {PICKS} callback nên test trước cho mỗi loại. Ưu tiên callback đã từng chạy dynamic (có config cũ để so), đọc thẳng trong callback, và mỗi plugin một callback.",
        "- **Đây là kết quả đọc mã nguồn, chưa phải kết quả test.**", "",
        "## Tổng hợp", "", "| Loại DPD | Nhóm | Dạng code | Callback | Plugin | Đã chạy dynamic |", "| --- | --- | --- | ---: | ---: | ---: |"]
    for g, title, shape, _ in types:
        found = rows[title]
        lines.append(f"| {title} | {g} | {cell(shape)} | {len(found)} | {len({r['slug'] for r in found})} | {sum(r['ran'] for r in found)} |")
    lines += ["", "## Callback theo loại"]
    for _, title, shape, _ in types:
        lines += ["", f"### {title} ({len(rows[title])})", "", f"Dạng code: {shape}.", ""]
        if title in NOTES:
            lines += [NOTES[title], ""]
        if not rows[title]:
            lines.append("Không có callback nào trong kho plugin dùng dạng này. " + FALLBACK.get(title, "Cần viết fixture."))
            continue
        lines += ["| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |", "| --- | --- | --- | --- | :---: |"]
        for row in pick(rows[title]):
            hits = sorted(row["hits"], key=hit_rank)
            keys = list(dict.fromkeys(h["key"] for h in hits))
            more = f" (+{len(keys) - 3})" if len(keys) > 3 else ""
            hooks = f"`{cell(row['hooks'][0])}`" + (f" (+{len(row['hooks']) - 1})" if len(row["hooks"]) > 1 else "")
            lines.append(f"| {row['slug']} | {hooks} | `{row['callback']}` | {', '.join(f'`{cell(k[:90])}`' for k in keys[:3])}{more} | {'Có' if row['ran'] else ''} |")
    lines += ["", "## Cách đọc và giới hạn", "",
              "- `POST:k` là nguồn và tên tham số; `{$x}` là key lấy từ biến; `[*]` là từng phần tử của `foreach`; `{…}` trong tên hook là phần ghép bằng biến mà script không tính được.",
              "- `(+n)` là còn n tham số hoặc hook khác, xem trong CSV. Một callback có thể thuộc nhiều loại.",
              "- Bỏ `action`, `security` và mọi tên có `nonce`. Key đọc từ `$_FILES` chỉ nằm ở mục `$_FILES`, dù code có `isset`, ép kiểu hay `foreach`.",
              "- Có đi vào helper của plugin tối đa 2 cấp, với lời gọi `$this->x()`, `Class::x()` và hàm thường. Không đi qua `$obj->x()`, hook do plugin tự gọi, hoặc callback đăng ký bằng hàm bọc riêng (trừ khi run cũ đã ghi lại). Vì vậy số đếm là mức tối thiểu.",
              "- Có mặt trong danh sách nghĩa là code có đọc tham số, không có nghĩa request sẽ tới được dòng đó (còn quyền, nonce, nhánh `if`).",
              "- \"Đã chạy\" là hook có config trong `fuzzer/configs/online-linked`, không phải đã đạt test cho loại này.",
              f"- Callback có trong run cũ nhưng không khớp được với mã nguồn: {', '.join(f'`{cell(u.strip())}`' for u in unmatched) or 'không có'}.",
              "", "Chạy lại: `python docs/reports/2026-12-29-dpd-callbacks.py` (cần `php` trong PATH). Lệnh này sinh lại cả hai file và giữ nguyên kết quả đã ghi trong CSV.", ""]
    (HERE / "2026-12-29-dpd-callbacks.md").write_text("\n".join(lines), "utf8")


if __name__ == "__main__":
    main()
