# Sinh config PHUZZ cũ từ chính zip đang chạy, rồi hỏi so sánh

Ngày: 2026-12-15. Trạng thái: người dùng duyệt 2026-12-15; đã triển khai.

## Mục đích

Khi chạy một zip, luôn có config PHUZZ cũ **đúng phiên bản zip đó** để so với HookPhuzz. Trước đây chỉ so được với `experiment/02-0day-vulns/configs`: 14 plugin thật có zip local không có ở đó, và vài zip lệch phiên bản (woocommerce 7.8.0 so với 7.6.1).

Thay quyết định ngày 2026-12-10 ("không đưa `01-analyze-plugin.py` vào repo", xem `2026-12-10-benchmark-markdown-diff-design.md`).

## Cách làm

- **A (chọn):** đưa `01-analyze-plugin.py` của PHUZZ gốc vào repo, chạy bằng Python trên máy.
- B: viết lại bộ sinh config. Bỏ vì kết quả không còn là của PHUZZ.
- C: chạy script trong Docker. Bỏ vì nặng hơn mà lợi ích ít.

## Bằng chứng chạy trên Windows (2026-12-15, thư mục nháp, 55 zip)

54 zip chạy xong, 0,1-2,5 giây mỗi zip; `hookphuzz-rest-bucket-proof.zip` là file hỏng. 27/33 plugin có trong `experiment` giống hệt. Script nguyên văn lỗi ở ba điểm:

| Lỗi | Cách xử lý |
|---|---|
| Ghi file bằng cp1252 (cookie-notice) | `python -X utf8` |
| Đường dẫn > 260 ký tự (`LongPathsEnabled=0`) | chạy trong `%TEMP%`, chỉ chép `fuzzer-config.*.json`, lưu phẳng |
| Tên file có `: < > " / \ | ? *` (theme-editor, wpforms-lite) | sửa cách đặt tên file trong `generate_config` của script: thay bằng `_`, tên trùng sau khi thay thì thêm số chứ không ghi đè; nội dung config không đổi |

Kết quả của script phụ thuộc thứ tự duyệt `set`, nên đặt `PYTHONHASHSEED=0`.

## Hành vi

1. Trước bước Docker, runner sinh config vào `fuzzer/output/phuzz-old-configs/<run-id>/`. Hai hàm cùng sinh một tên file thì file sau có thêm `.2`.
2. Xong run, có final config và terminal tương tác thì hỏi:
   ```
   PHUZZ old configs generated from this zip: 12 configs (<thư mục>)
   Compare this run with them now? [Y/n]
   ```
   Enter/`y`: ghi `config-param-diff.md/.json` vào thư mục run. `n`: hiện câu hỏi cũ.
   Nhánh này nhận cả run `PARTIAL` (5/13 run đã kết thúc là `PARTIAL`, thêm sau khi chạy thật 2026-12-15) và in cảnh báo. Chế độ 1 và 2 của câu hỏi cũ vẫn chỉ nhận run hoàn tất.
3. Sinh lỗi, quá 300 giây hoặc 0 config: báo lý do lúc sinh, run vẫn chạy; cuối run nhắc lại một dòng rồi hiện câu hỏi cũ. Script hoặc bước chép lỗi giữa chừng thì không giữ config dở dang: thư mục chỉ xuất hiện khi đã chép đủ.
4. `ONLINE_COMPARE_PROMPT=0`, `-AllPlugins`, `-NoComparePrompt`: không sinh, không hỏi.

## Không làm

Không đụng `experiment/`, không đổi cách ghép hook, không thêm biến `phuzz.env`, không sửa `batch-state.json`.

Giới hạn: script chỉ tìm `wp_ajax_*` bằng regex, nên hook REST và `admin_post` luôn nằm ở "only HookPhuzz". wpforms-lite có thêm 4 hook tên chưa hoàn chỉnh (`{$this->slug}`).
