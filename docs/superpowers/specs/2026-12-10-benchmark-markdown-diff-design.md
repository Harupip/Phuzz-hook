# Báo cáo Markdown: PHUZZ cũ vs HookPhuzz cho cả bộ plugin

Ngày: 2026-12-10. Trạng thái: người dùng duyệt 2026-12-10; đã triển khai, chưa commit.

## Mục đích

Người dùng muốn xem **config của PHUZZ cũ khác config HookPhuzz sinh ra ở đâu**, cho cả bộ plugin trong một lần chạy. Không chấm bên nào đúng.

Bằng chứng (2026-12-10, chạy trong thư mục nháp): `experiment/02-0day-vulns/configs` là output nguyên văn của `experiments/02-0day-vulns/01-analyze-plugin.py` trong repo PHUZZ gốc (regex tĩnh trên zip). Với 31 plugin có zip local, 26 plugin giống hệt 100%. Phần lệch đều giải thích được:

- woocommerce và happy-elementor-addons: zip local khác phiên bản.
- wpforms-lite: script lỗi trên Windows vì tên hook chứa `{$this->...}`.
- essential-addons (2 file): script dùng chung một list giữa bản priv và bản nopriv, nên kết quả nonce phụ thuộc thứ tự duyệt set.

Vì vậy "PHUZZ cũ" = thư mục experiment, không cần chạy lại script.

`config_comparison/benchmark.py` đã ghép hook và tính phần khác (`missing_params`, `extra_params`, `missing_hooks`, `unreferenced_exports`, `nonce_differences`), nhưng còn ba vấn đề:

- Chỉ xuất ra JSON.
- Nhãn coi experiment là đáp án.
- Thiếu danh sách param cả hai bên cùng có, và khi lệch fixed/fuzz thì không ghi bên nào đặt thế nào.

## Cách làm (người dùng chọn A, 2026-12-10)

- **A (chọn):** thêm `--markdown PATH` vào `benchmark.py` để render từ chính report JSON. Cách này dùng lại logic ghép hook và chuẩn hoá đã có test.
- B: tool riêng so 2 thư mục config bất kỳ. Bỏ vì phải viết lại phần ghép hook và chưa có nhu cầu.
- HTML tương tác: để sau, nếu cần thì dựng trên nền A.

## Thay đổi

1. **`_score_pair` thêm 2 trường vào JSON, chỉ thêm chứ không sửa trường cũ:**
   - `shared_params`: param cả hai bên cùng có, dạng `section:name`.
   - `classification_differences`: `[{"param": "...", "reference": "fixed|fuzz|unclassified", "actual": "..."}]`.

   `classification_mismatches`, metric và `diff_baseline` giữ nguyên.
2. **`render_markdown(report) -> str`:** hàm thuần, không đọc file.
3. **CLI:** thêm `--markdown PATH`, không bắt buộc. Kiểm tra xung đột giống `--output`: không được nằm trong `--runs`/`--references`, không được trùng `--output` hay `--baseline`. Không có cờ này thì hành vi giữ nguyên như hiện tại.
4. **Hỏi sau khi chạy xong một plugin** (người dùng yêu cầu, 2026-12-10). Hiện tại, khi `ONLINE_COMPARE_PROMPT=1` (đang bật trong `phuzz.env`), `invoke-online-linked.ps1` gọi `config_comparison.online_linked --prompt-batch <run>`. Lệnh này hỏi `[y/N]`, cho chọn một final config, rồi hỏi đường dẫn một file experiment. Sau thay đổi, trả lời `y` thì hỏi thêm chế độ:

   ```
   Compare an online-linked final config? [y/N]: y
     1) One final config with one experiment config
     2) Param diff of this run against PHUZZ old (experiment) configs
   Select comparison mode [1-2] (Enter to cancel): 2
   PHUZZ old configs: ...\experiment\02-0day-vulns\configs\1000000-cookie-notice.2.4.8.zip
   cookie-notice: hooks both=5 only_old=0 only_hookphuzz=0 · params both=6 only_old=13 only_hookphuzz=0 · fixed/fuzz diff=0
   Param diff report: ...\output\online-linked\<run>\config-param-diff.md
   ```

   - Chế độ 1 giữ nguyên luồng cũ. Chế độ 2 chỉ chấm **đúng run vừa chạy**, không lấy run mới nhất của plugin. Nó dùng lại `_score_plugin(run_dir, batch, reference_dir)` và `render_markdown`.
   - Thư mục experiment được tìm tự động theo slug, dùng `reference_slug` trong thư mục gốc lấy từ `ONLINE_COMPARE_REFERENCES_DIR` của `phuzz.env` (thêm theo yêu cầu người dùng, 2026-12-10). Biến này được resolve tương đối so với `phuzz-main/code` (như `PLUGIN_ZIP_DIR`) rồi truyền cho Python qua `--references-root`. Để trống thì dùng `<repo>/experiment/02-0day-vulns/configs`. Thư mục khai báo mà không tồn tại thì báo lỗi, exit 2, không hỏi đường dẫn:
     - Không tìm thấy: hỏi đường dẫn thư mục; Enter để huỷ.
     - Tìm thấy nhiều hơn một thư mục: báo `AMBIGUOUS_REFERENCE`, liệt kê các thư mục đó rồi dừng.
   - Ghi 2 file `config-param-diff.json` và `config-param-diff.md` vào thư mục run. Không sửa `batch-state.json`, vì đây là báo cáo diff chứ không phải verdict.
   - Lỗi trong chế độ 2 không đổi trạng thái của run, giống chế độ 1 (`invoke-online-linked.ps1` đã xử lý việc này).
   - Không có terminal tương tác hoặc gặp EOF: bỏ qua như hiện tại. `-AllPlugins` vẫn tắt prompt.
   - Prompt và nội dung file Markdown đều dùng tiếng Anh (người dùng yêu cầu đồng bộ, 2026-12-10).

## Bố cục Markdown

Nhãn tiếng Anh: "PHUZZ old" = experiment, "HookPhuzz" = final config. Mỗi mục một dòng: trong ô bảng dùng `<br>`, trong danh sách dùng bullet lồng (người dùng yêu cầu, 2026-12-10).

```
# PHUZZ old vs HookPhuzz: config differences
- Runs: <runs_dir>
- PHUZZ old: <references_dir>
- Rules:
  - params are compared by (section, name)
  - `headers:Content-Type` and a body `action` next to the query `action` are not counted
  - nonces are listed in their own rows

## Summary
| Plugin | Run | Hooks both | Hooks only PHUZZ old | Hooks only HookPhuzz | Params both | Params only PHUZZ old | Params only HookPhuzz | Fixed/fuzz differences |
| ... một dòng cho mỗi plugin SCORED ... |
| **Total** | | ... |

## cookie-notice — run cookie-notice-20261204T161523Z
- Hooks only PHUZZ old: —
- Hooks only HookPhuzz:
  - `wp_ajax_x`
- HookPhuzz candidates not exported: N
- Errors: (chỉ khi có)
- Identical hooks:
  - `wp_ajax_cn-deactivate-plugin` (3 params)

### wp_ajax_cn_dismiss_notice
| PHUZZ old | HookPhuzz |
|---|---|
| `query_params:action` (fixed) | `query_params:action` (fixed) |
| `body_params:token` (fixed) | `body_params:token` (fuzz) |
| `body_params:param` (fuzz) | — |
| — | `body_params:extra` (fuzz) |
| — | nonce `body_params:_ajax_nonce` |
| Config: `<đường dẫn experiment>` | Config: `<đường dẫn final config>` |

## Not compared
- NO_RUN (103):
  - ad-inserter
  - ...
```

- Ô rỗng ghi "—".
- Hook không có param chỉ một bên, không lệch fixed/fuzz, không khác nonce thì chỉ ghi một dòng trong "Identical hooks".
- "Hooks both" = số hook experiment đã ghép (`paired_reference_hooks`); "Hooks only PHUZZ old" = `missing_hooks`; "Hooks only HookPhuzz" = `unreferenced_exports`.
- Bảng mỗi hook có 2 cột, PHUZZ old bên trái, HookPhuzz bên phải; mỗi param một dòng kèm fixed/fuzz của từng bên, bên thiếu ghi "—" (người dùng chọn, 2026-12-11). Thứ tự dòng: param cả hai cùng có, chỉ PHUZZ old, chỉ HookPhuzz, nonce khác nhau, rồi dòng Config chứa 2 đường dẫn cạnh nhau. JSON mỗi hook có thêm `param_classes` (`reference`/`actual`: param → fixed/fuzz).
- "Not compared" ở cuối báo cáo vì danh sách có thể dài.

## Không làm

- Không chấm đúng/sai, không thêm metric mới, không đổi cách ghép hook hay quy tắc bỏ qua param.
- Không chạy lại `01-analyze-plugin.py`, không đưa script đó vào repo.
- Không sửa `benchmark-wordpress-phuzz.ps1`. Script PowerShell chỉ đổi để truyền `ONLINE_COMPARE_REFERENCES_DIR` xuống Python.
- Không đổi mặc định `[y/N]`. Biến mới duy nhất trong `phuzz.env` là `ONLINE_COMPARE_REFERENCES_DIR`.

## Kiểm thử (`tests/test_config_benchmark.py`)

- Một hook có param chung, param chỉ bên này, param chỉ bên kia và một param lệch fixed/fuzz: Markdown phải hiện đúng từng param ở đúng dòng, và ghi đúng bên nào là fixed. Test này fail nếu nhãn hai bên bị đảo.
- Hook chỉ PHUZZ cũ và hook chỉ HookPhuzz xuất hiện ở mục của plugin; trạng thái NO_RUN/NO_REFERENCE xuất hiện ở dòng "Không so được".
- `--markdown` trùng `--output`, `--baseline`, hoặc nằm trong `--runs`: exit 2, không ghi file.
- JSON có thêm `shared_params` và `classification_differences`; test cũ giữ nguyên.
- Prompt (`test_config_comparison_experiment.py`, giả lập `input`/`isatty`):
  - Chọn mode 2 với một run fixture: ghi 2 file vào thư mục run, `batch-state.json` không đổi.
  - Chọn mode 1: luồng cũ chạy y như trước.
  - Slug không có experiment: hỏi đường dẫn; Enter thì huỷ và trả 0.
  - Chọn mode không hợp lệ: exit 2.

## Để builder quyết

Thứ tự sắp xếp trong bảng, và cách ghi đường dẫn (tuyệt đối hay tương đối so với `runs_dir`).
