# Handoff: admin-ajax bootstrap probe (2026-12-01)

## Vấn đề

Registry callback chỉ chứa hook được đăng ký trong các request bootstrap gửi trước khi chụp
snapshot. Trước bản sửa, bootstrap chỉ gửi `GET /?rest_route=/` (script) và `GET http://web/`
(fuzzer bootstrap). Override `99-wordpress.php` ép `is_admin()` = true, nhưng không chạy
action `admin_init` và không đặt `DOING_AJAX`.

Hook `wp_ajax_*` bị bỏ sót theo ba kiểu:

| Plugin | Nơi đăng ký | Điều kiện |
|---|---|---|
| Breadcrumb NavXT 7.2.0 | `admin_init` → `mtekk_adminKit::init()` | chỉ cần `admin_init` chạy |
| BackWPup 4.0.0 | `admin_init` → `BackWPup_Admin::admin_init()` | `return` nếu không có `DOING_AJAX` |
| WP Smushit 3.12.6 | `plugins_loaded` → `App\Admin::__construct()` | `new Ajax()` chỉ khi `wp_doing_ajax()` |

Chỉ request tới `wp-admin/admin-ajax.php` thỏa cả ba (đặt `DOING_AJAX`, rồi chạy `admin_init`).
`admin-post.php` chạy `admin_init` nhưng không đặt `DOING_AJAX`, nên vẫn trượt BackWPup và Smush.

## Thay đổi

- `phuzz-main/code/scripts/wordpress/run-wordpress-phuzz.ps1`: thêm `Invoke-ZendAdminAjaxBootstrap`,
  gọi ngay sau `Invoke-ZendRestRouteBootstrap` cho mọi plugin.
  `POST /wp-admin/admin-ajax.php`, `action=hookphuzz_registry_probe` (action không tồn tại).
  - Status < 500 (gồm 400 `"0"` của action lạ): thành công.
  - Status ≥ 500: cảnh báo, chạy tiếp (shutdown function vẫn flush các đăng ký trước lỗi).
  - Không có phản hồi: throw, giống REST bootstrap.
- `phuzz-main/code/fuzzer/tests/test_zend_admin_ajax_bootstrap.py`: chạy hàm PowerShell thật
  (tách bằng AST) với HTTP server local; thêm 1 test kiểm tra hàm được gọi cho mọi plugin.
- `plugin-test-checklist.md`: 5 dòng WP Smushit 3.12.6 (run `wp-smushit-20261201T144218Z`).

## Đã kiểm chứng

- Test mới: 5/5 pass trên pwsh 7.7 và Windows PowerShell 5.1.
- Script parse 0 lỗi.
- 26 test cũ liên quan: 24 pass; 2 fail trong `test_plugin_zip_directory` do đường dẫn Temp
  dạng ngắn `NGHIA~1.CD_` khác dạng dài — lỗi môi trường máy này, có từ trước, không liên quan.

## Chưa kiểm chứng — cần làm ở máy khác

Chưa chạy thật trên plugin nào sau bản sửa.

1. Cần `backwpup.zip` (4.0.0) trong `web/applications/wordpress/_plugins/` (zip không nằm trong git):

   ```powershell
   Invoke-WebRequest -Uri "https://downloads.wordpress.org/plugin/backwpup.4.0.0.zip" -OutFile "web\applications\wordpress\_plugins\backwpup.zip"
   ```

2. Chạy ngắn (trong `phuzz-main/code`):

   ```powershell
   .\phuzz.ps1 -PluginSlug backwpup -OnlineMaxCandidates 3 -OnlineCampaignTimeoutSeconds 180 -OnlineTimeoutSeconds 30 -OnlineParallel 0
   ```

   Output phải có `Zend admin-ajax bootstrap completed: ... status=400`.

3. Kiểm tra registry:

   ```powershell
   $reg = Get-ChildItem fuzzer\output\online-seed-generation -Recurse -Filter hookphuzz-callback-registry.json | Where-Object FullName -like "*backwpup-*" | Sort-Object LastWriteTime | Select-Object -Last 1; (Select-String -Path $reg.FullName -Pattern 'wp_ajax_backwpup_\w+' -AllMatches).Matches.Value | Sort-Object -Unique
   ```

   Đúng khi có `wp_ajax_backwpup_working`, `wp_ajax_backwpup_cron_text`, `wp_ajax_backwpup_view_log`
   (trước bản sửa: rỗng).

Tùy chọn: chạy lại `breadcrumb-navxt` (phải có `wp_ajax_mtekk_admin_message_dismiss`) và
`wp-smushit` (phải có thêm ~18 action như `wp_smushit_manual`, `scan_for_resmush`; trước chỉ có 8 hook `wp_ajax_*`).

## Nếu lỗi

- Không thấy dòng `admin-ajax bootstrap completed`: kiểm tra script trên máy đó có bản sửa (`git log`).
- Có dòng completed nhưng registry vẫn thiếu hook: request probe có thể không được instrumentation
  ghi lại (REST bootstrap không gửi header `X-HookPhuzz-*` mà vẫn được ghi, nên probe cũng không gửi).
  Xem `/shared-tmpfs/hook-coverage/total_coverage.json` trong container `web`.
- Status ≥ 500: plugin fatal khi `DOING_AJAX`; xem log PHP của container `web`.

## Việc còn mở (ngoài bản sửa này)

- REST route `(?P<id>[\d]+)` bị chặn `unsupported_named_group` vì
  `fuzzer/discovery/wordpress/rest_routes.py:22` chỉ nhận đúng chuỗi `\d+` (Breadcrumb NavXT).
- `fuzzer/discovery/wordpress/bootstrap_probe_runner.py` có danh sách probe cũ (đã gồm admin-ajax)
  nhưng không được `phuzz.ps1` gọi — hai bộ probe song song, nên dọn.
- `phuzz-main/code/.gitignore` thêm `fuzzer/configs/online-linked/` và `fuzzer/.test-temp/`
  (thay đổi có sẵn trên máy, gộp vào commit này theo yêu cầu; không liên quan tới probe).
- Số candidate sẽ tăng (Smush có thể ~30) → chạm giới hạn 1 giờ thường hơn.
- Run Essential Addons ngày 2026-12-01 dùng bootstrap cũ, không có probe này.
