# Param có trong callback nhưng không có trong final-configs

Ngày: 2026-12-17. Số liệu dùng cho [thiết kế ghép regex](../superpowers/specs/2026-12-17-static-param-hints-design.md).

## Cách đếm và giới hạn

Chạy lại từ thư mục gốc repo:

```powershell
python docs/reports/2026-12-17-static-param-gap.py
```

- **Có trong final-configs:** tên field trong `final-configs` của 21 run liệt kê trong script, gồm 76 hook. Cùng một hook ở nhiều run thì gộp lại. Con số 57 tính theo tập này.
- **Zend đã chạm:** tên field mà trace replay hoặc probe đã lưu ghi nhận (đọc, `isset`, `empty`), chỉ tính event thuộc đúng callback đích. Hai tập này **không giống nhau**, xem mục kế tiếp.
- **Có trong callback:** tên mà `InputSignatureExtractor` đọc được trong thân callback, theo file và dòng runtime đã ghi. Không tính `action`, nonce, `security`. Field lồng nhau tính theo tên gốc.
- **Đơn vị đếm:** một cặp (hook, param). Cùng param ở hook đăng nhập và hook `nopriv` là 2 mục.
- `output/` bị git bỏ qua, nên chỉ máy đã chạy các run này mới đếm lại được. SHA-256 của từng ZIP do script in ra.
- **Không đếm được** param mà regex cũng không thấy: param trong hàm con, tên lấy từ biến, `$_POST` gán vào biến khác. Vì vậy báo cáo này không cho biết AST sẽ tìm thêm được bao nhiêu.
- Cột "Bị chặn bởi" là kết quả **đọc code**, chưa được kiểm bằng cách gỡ chỗ chặn rồi chạy lại. Riêng nhóm hết giờ lấy từ `state.json`.

## Final-configs và trace Zend khác nhau ở 3 mục

| Nhóm | Số mục |
| --- | ---: |
| Không có trong final-configs | 57 |
| Trong đó: Zend đã chạm trong callback đích, nhưng chưa được nhận vào config | 3 |
| Trong đó: không có trong trace nào đã lưu của callback đích | 54 |

- Ba mục đó là `subscriber_info`, `query_settings`, `widget_id` ở hai hook `nopriv` của Happy Addons.
- Chiều ngược lại không lệch: ở cả 76 hook, mọi param có trong final-configs đều có trong trace. Phép đếm không tính `action`, nonce và `security`.
- Phải lọc theo callback đích. `page` của Essential Addons có trong trace, nhưng do callback khác (`typeform_auth_handle`, `Helper.php:40`) kiểm, nên vẫn thuộc nhóm 54.
- Chỉ xét trace replay và probe còn lưu trong thư mục run, không có request của worker lúc fuzz.

## Từ 59 xuống 57

| Nguồn tên param, trừ đi final-configs | Số mục |
| --- | ---: |
| Config PHUZZ cũ tạo từ cùng ZIP | 59 |
| Thân callback thật | 57 |

Hai mục chênh là `wpforms` và `__amp_form_verify` của `wp_ajax_nopriv_wpforms_connect_process`. PHUZZ cũ đọc nhầm hàm `process` ở `includes/class-process.php:150`; callback thật nằm ở `src/Lite/Admin/Connect.php:145`.

## 57 mục không có trong final-configs, theo chỗ chặn

Số sau dấu `:` là dòng đọc param.

| Hook | Param | Số mục | Bị chặn bởi |
| --- | --- | ---: | --- |
| `cn_api_request` | `subscriptionID:87` | 1 | Nhánh `request=use_license` (`includes/welcome-api.php:86`) |
| `cn_api_request` | `plan:118`, `method:118` | 2 | Nhánh `request=payment` (`:114`) |
| `cn_api_request` | `cn_payment_identifier:195` | 1 | API ngoài phải trả `customer->id` (`:186`) |
| `cn_api_request` | `pass:290`, `pass2:291`, `language:314` | 3 | Email hợp lệ (`:281`, `:507`); `language` còn cần mật khẩu hợp lệ |
| `cn_dismiss_notice` | `param:801` | 1 | `case 'threshold'` (`cookie-notice.php:799`) |
| `load_more`, `nopriv_load_more` | `active_taxonomy:180`, `active_term_id:179`, `class:142`, `exclude_ids:177`, `page:143`, `post__not_in:156`, `taxonomy:145`, `template_info:203` | 16 | Không tìm thấy widget Elementor (`Ajax_Handler.php:133-135`) |
| `eael_product_gallery`, `nopriv_eael_product_gallery` | `page:638`, `taxonomy:640`, `template_info:646` | 6 | Như trên (`:627-628`) |
| `woo_product_pagination`, `nopriv_…` | `args:384`, `limit:391`, `number:390`, `template_name:408` | 8 | Như trên (`:377-379`) |
| `woo_product_pagination_product`, `nopriv_…` | `args:314`, `limit:321`, `number:320`, `templateInfo:333` | 8 | Như trên (`:308-309`) |
| `eael_select2_get_title`, `nopriv_…` | `post_type:778`, `source_name:767` | 4 | `id` phải là mảng (`:763`) |
| `ha_twitter_feed_action`, `nopriv_…` | `loaded_item:21` | 2 | Transient Twitter phải có sẵn (`ajax-handler.php:17-19`) |
| `nopriv_ha_twitter_feed_action` | `query_settings:19`, `widget_id:15` | 2 | Zend đã chạm; hết giờ trước khi được nhận, xem bên dưới |
| `nopriv_ha_mailchimp_ajax` | `subscriber_info:309` | 1 | Zend đã chạm; hết giờ trước khi được nhận, xem bên dưới |
| `so_widgets_image_import` | `post_id:231` | 1 | Chữ ký phải đúng (`base/inc/actions.php:223`) |
| `so_widgets_search_posts` | `language:96` | 1 | Cần WPML (`:96`) |
| **Tổng** | | **57** | 17 hook |

## Ba mục Happy Addons hết giờ trước khi được nhận

Run `happy-elementor-addons-20261216T142630Z`. Trace của v0 và v1 ở hai hook `nopriv` đã ghi các param này (`ajax-handler.php:15`, `:19`, `:309`). Hook đăng nhập dùng chung callback thì param được nhận ở probe `p2`:

| Hook | Campaign | Thời gian còn lại | Kết quả `p2` |
| --- | --- | ---: | --- |
| `ha_twitter_feed_action` | `0c09405220c4e8c4` | 3,3 giây | Nhận, thấy `query_settings`, `widget_id` |
| `ha_mailchimp_ajax` | `1816a4322d67df31` | 2,7 giây | Nhận, thấy `subscriber_info` |
| `nopriv_ha_twitter_feed_action` | `aca7a5836b0b3772` | 1,8 giây | `PROBE_BUDGET_EXPIRED` |
| `nopriv_ha_mailchimp_ajax` | `69ee780ebb41b7a9` | 1,8 giây | `PARENT_CHECK_TIMEOUT` |

Vậy code đã chạy tới chỗ đọc param, chỉ thiếu bước nhận vào config. Chưa chạy lại với thời gian dài hơn để xác nhận param sẽ được nhận.

## Kết quả chạy thật với gợi ý param tĩnh (2026-12-18)

Bốn lượt chạy đủ hook, đều bằng `phuzz.ps1 -OnlineKeepRuntimeArtifacts 1`, chỉ khác `-OnlineStaticParams`. Giờ là UTC.

| Plugin | Gợi ý tĩnh | Run ID | Thời gian | Kết thúc | Probe | Version | Probe `STATIC_BRANCH` |
| --- | --- | --- | ---: | --- | ---: | ---: | ---: |
| Cookie Notice 2.4.8 | tắt | `cookie-notice-20261218T091958Z` | 02:19–02:44 (≈24 phút) | 5 `BOUNDED_ONLINE_COMPLETE`, 1 `NOT_VERIFIED` | 33 | 25 | 0 |
| Cookie Notice 2.4.8 | bật | `cookie-notice-20261218T101911Z` | 03:19–03:43 (≈24 phút) | 4 `BOUNDED_ONLINE_COMPLETE`, 2 `NOT_VERIFIED` | 52 | 33 | 2 |
| Happy Addons 3.50.0 | tắt | `happy-elementor-addons-20261218T104549Z` | 03:45–04:24 (≈39 phút) | 6 `BOUNDED_ONLINE_COMPLETE`, 16 `NOT_VERIFIED` | 24 | 32 | 0 |
| Happy Addons 3.50.0 | bật | `happy-elementor-addons-20261218T112439Z` | 04:24–05:03 (≈38 phút) | 6 `BOUNDED_ONLINE_COMPLETE`, 16 `NOT_VERIFIED` | 24 | 32 | 0 |

Còn một lượt bật Cookie Notice trước đó, `cookie-notice-20261218T094424Z`, chạy với code cũ: mỗi allowlist tự dò ngược lên dòng gần nhất. Lượt đó cho thấy báo cáo tĩnh gợi ý sai `plan=compliance_yearly_20` cho `pass`, nên code đã sửa thành một lần dò chung (`nearest_branch_values`). Lượt `101911Z` chạy trên code đã sửa và là lượt dùng cho kết luận.

### Kết quả config

Cookie Notice, lượt bật so với lượt tắt:

- `wp_ajax_cn_api_request` có thêm `subscriptionID`, `plan`, `method`, cùng hai nonce `cn_payment_nonce`, `payment_nonce`. Đây là 3/57 mục đã dự kiến. Mỗi param mới có trace Zend của đúng callback `Cookie_Notice_Welcome_API::api_request`:
  - `subscriptionID`: `versions/v6/probe/p9/zend/r-2b54a607744614398e455e88.json`, dòng 87
  - `plan`: `versions/v9/probe/p29/zend/r-af455c4c0548c609572348c8.json`, dòng 118
  - `method`: `versions/v11/probe/p19/zend/r-a5b9c9f960b3197c376279bd.json`, dòng 118
  - Các đường dẫn trên nằm dưới `campaigns/aa0261b26b9b76d8/` của run `101911Z`.
- `request`, `terms`, `email`, `cn_nonce` vẫn còn. `seeds` của `request` là `payment`, `use_license`, `register`.
- Hai probe `STATIC_BRANCH`, cả hai được nhận: `request=use_license` và `request=payment`. `request=register` có sẵn từ FUNCTION_GUARD nên không cần probe.
- Chỉ `cn_api_request` có probe `STATIC_BRANCH`. Hook nào cũng giữ đủ param của lượt tắt.
- Hai file final của `cn_api_request` đều được giữ:
  - v15 (version chọn) không có `plan`, `method`. Ở replay của v15, Zend thấy lại `plan` nhưng bị hoãn với lý do `INSUFFICIENT_VERIFICATION_BUDGET`.
  - v13 có `plan`, `method`, nên export không gộp nó vào v15.
- Param còn thiếu so với dự kiến của spec: `cn_payment_identifier` (cần API ngoài trả `customer->id`), `pass`, `pass2`, `language` (cần email hợp lệ). Gợi ý tĩnh không mở được các chặn này.

Happy Addons: lượt bật và lượt tắt có cùng param trên từng hook. Không có probe `STATIC_BRANCH`, vì `static-params.json` không có giá trị allowlist nào. Mọi param chưa chạm có lý do `NO_ALLOWLIST_VALUE`.

Ba mục Happy Addons ở mục trên (`subscriber_info`, `query_settings`, `widget_id`) nay có trong `final-configs` ở **cả hai** lượt. Việc này không do gợi ý tĩnh mang lại.

Tóm lại, gợi ý tĩnh thêm đúng 3 trên 57 mục như dự kiến, không làm hook nào mất param, và tốn thêm 19 probe, 8 version trên Cookie Notice. Trên Happy Addons nó không tốn thêm probe hay version nào.

### Worker có gửi đủ các nhánh không

Đếm request artifact trong `/shared-tmpfs/hook-coverage/requests` của container `web`, chỉ lấy worker fuzz của `cn_api_request` (không tính replay và probe):

| Version | `register` | `use_license` | `payment` | Giá trị khác |
| --- | ---: | ---: | ---: | ---: |
| v15 | 19 | 32 | 19 | 2197 |

Worker v15 gửi đủ cả ba nhánh.

### Điểm chưa đạt: `cn_api_request` kết thúc `NOT_VERIFIED`

- Lý do ghi lại là `CHILD_WORKER_START_FAILED`. Replay v15 đạt, rồi lệnh khởi động worker v15 bị coi là lỗi.
- Container `…-wp_ajax_cn_api_request-v15` thật ra đã được tạo và vẫn chạy sau khi campaign kết thúc. 2197 request ở bảng trên là do container này gửi. Tôi đã dừng và xoá container đó sau khi đếm.
- `worker_runner` ghi đè lỗi thật bằng chuỗi `WORKER_START_FAILED`, nên không biết chắc nguyên nhân. Khả năng cao nhất là lệnh `docker compose run -d` vượt timeout `min(30, thời gian còn lại)`: ngay trước đó campaign đã hoãn param vì thiếu thời gian.
- Lỗi này không do code gợi ý tĩnh gây ra. Nhưng gợi ý tĩnh tạo thêm version, làm hết giờ dễ xảy ra hơn. Lượt bật trước (`094424Z`) không gặp lỗi này.
- `cn_welcome_screen` cũng `NOT_VERIFIED` với lý do `BUDGET_EXPIRED`, giống hệt ở lượt tắt.

### Kết quả fuzz (finding)

Ghi riêng với kết quả config. Finding thuộc worker của version cuối `cn_api_request`.

| Run | Finding |
| --- | --- |
| `cookie-notice-20261218T091958Z` (tắt) | `PathTraversal` ×3, 2 artifact (v6) |
| `cookie-notice-20261218T094424Z` (bật, code cũ) | `PathTraversal` ×2, 2 artifact (v19) |
| `cookie-notice-20261218T101911Z` (bật) | không có: kết quả của worker v15 không được thu vì coordinator coi worker khởi động lỗi |
| `happy-elementor-addons-20261218T104549Z` (tắt) | không có |
| `happy-elementor-addons-20261218T112439Z` (bật) | không có |

Chưa có kết quả fuzz nào cho thấy gợi ý tĩnh làm tăng hoặc giảm số finding.
