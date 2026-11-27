# Body `action` cho probe GET→POST của AJAX: tóm tắt kết quả

Ngày: 2026-11-27 · Plan chi tiết: [2026-11-27-ajax-post-probe-body-action.md](superpowers/plans/2026-11-27-ajax-post-probe-body-action.md)

## 1. Vấn đề ban đầu

Callback `wp_ajax_tfa_frontend` (All-in-One WP Security 5.1.8) mở đầu bằng:

```php
if (empty($_POST)) { ... }   // $_POST rỗng thì thoát luôn
```

Fuzzer không tìm ra tham số `subaction`, `nonce` của callback này, nên không tạo được config.

## 2. Fuzzer chuyển GET → POST thế nào (code có từ trước, commit `fc5e3478`)

Fuzzer gửi GET trước. Nó chuyển sang POST trong 2 trường hợp
([bridge_cli.py:384-431](../phuzz-main/code/fuzzer/hook_energy/seed_generation/zend_runtime/bridge_cli.py)):

| Trường hợp | Điều kiện | Fuzzer biết hay đoán |
| --- | --- | --- |
| Có bằng chứng | Zend thấy callback đọc/kiểm tra một key cụ thể của `$_POST`, ví dụ `isset($_POST['nonce'])`, trong khi request là GET (`method_transition_required`, [engine.py:485](../phuzz-main/code/fuzzer/zend_discovery/engine.py)) | Biết, vì code plugin tự đọc `$_POST` |
| Đoán (`method_fallback`) | Callback AJAX, seed GET, callback **có chạy tới** nhưng không đọc tham số nào | Đoán, thử POST một lần |

`empty($_POST)` kiểm tra cả mảng, không có tên key, nên chỉ có thể rơi vào trường hợp "đoán".

## 3. Đã sửa gì

| # | Thay đổi | File |
| --- | --- | --- |
| 1 | Khi probe chuyển GET→POST, chép `action` từ query sang body. Trước đây body rỗng nên `$_POST` rỗng và `empty($_POST)` chặn callback lại. | `bridge_cli.py` (+6 dòng) |
| 2 | Với AJAX/admin-post, body `action` luôn nằm trong `fixed` và không fuzz. WordPress chọn callback theo `$_REQUEST['action']`, `request_order=GP` cho POST thắng, nên đổi `action` sẽ gọi sang hook khác. Trước đây Cookie Notice có 0/439 request tới đúng callback. Các entrypoint khác vẫn fuzz `action`. | `config_exporter.py`, `phuzz_config_writer.py` |

Việc **quyết định** có thử POST hay không vẫn giữ nguyên, bản sửa không đụng tới.

Lưu ý: exporter phân loại entrypoint bằng `_endpoint_type()`, còn writer dùng tiền tố hook và path. Nếu sửa cách phân loại ở một chỗ thì phải sửa cả chỗ kia.

## 4. Kiểm chứng

- **Test:** 424 test của 6 module bị ảnh hưởng: OK, 2 skip (chạy lại trước khi commit). Lần chạy rộng hơn của phiên thực hiện: 446 OK, 2 skip, không có failure mới.
- **Run thật** `all-in-one-wp-security-and-firewall-20261127T142121Z` (24 phút 21 giây):
  - 5 callback AJAX đi qua `method_fallback` và tìm được tham số ngay ở probe POST đầu tiên.
  - Body probe có `action` bằng `action` trên query.
  - `action` không bao giờ nằm trong `fuzz`.
  - Có 5 config mới, đều PARTIAL trong `plugin-test-checklist.md`.
- **Gửi tay tới `tfa_frontend`:**

  | Body | Kết quả |
  | --- | --- |
  | rỗng (trước khi sửa) | dừng ở `empty($_POST)` |
  | `action=tfa_frontend` (sau khi sửa) | qua được `empty($_POST)`, Zend thấy `POST[subaction]` |

## 5. Mục tiêu cuối chưa đạt: chưa có config cho `tfa_frontend`

Bản sửa đúng, nhưng không có tác dụng với callback này vì có 2 trở ngại ở các bước trước:

1. **Không thành candidate.** `wp_ajax_tfa_frontend` không có trong 79 suggested seeds. Theo phiên thực hiện, nguyên nhân là `Simba_TFA::init()` (`includes/simba-tfa/simba-tfa.php:763`) chỉ đăng ký hook khi `is_user_logged_in()` đúng tại thời điểm `init`.
2. **Event không gắn với callback.** Khi gửi tay, event trong callback có `callback_context.attributed=false` và `root_callback=null`. Discovery chỉ nhận tham số từ event đã gắn với callback, nên vẫn không nhận được `subaction`.

Kể cả khi gỡ được cả hai trở ngại, callback vẫn dừng ở bước kiểm tra nonce, nên kết quả tốt nhất là PARTIAL.

### Điểm chưa giải thích được (cần điều tra trước khi sửa trở ngại 1)

Harness **đã giả lập trạng thái đăng nhập**. Trong [`_overrides/99-wordpress.php:63`](../phuzz-main/code/web/applications/wordpress/_overrides/99-wordpress.php), request **không có** header `X-HookPhuzz-Auth-Context` thì mặc định là `authenticated` (`is_user_logged_in()` trả `true`, user 1).

Các request ở bước tìm hook ([bootstrap_probe_runner.py:98](../phuzz-main/code/fuzzer/discovery/wordpress/bootstrap_probe_runner.py)) không gửi header này, nên lẽ ra cũng chạy ở trạng thái đã đăng nhập. Vậy giải thích "chỉ đăng ký khi đăng nhập" ở trở ngại 1 **chưa khớp** với code. Các khả năng cần kiểm tra:

- `uopz_set_return('is_user_logged_in', …)` có thể chạy trước khi WordPress định nghĩa hàm này (`pluggable.php`), nên không có tác dụng lúc `init`.
- Suggested seeds có thể lấy từ một nguồn khác, không phải các hook được đăng ký trong lúc chạy bootstrap probe.

Lần gửi tay thành công có kèm header `authenticated` rõ ràng, nhưng kết quả này không phân biệt được hai khả năng trên.

## 6. Việc tiếp theo (chưa làm)

1. Điều tra vì sao bootstrap không ghi nhận `wp_ajax_tfa_frontend` dù harness mặc định đã đăng nhập (mục 5).
2. Gắn event với callback cho những callback chưa có trong registry.
3. Ngoài phạm vi, giữ nguyên như plan: REST PUT/PATCH/DELETE, Cookie, JSON, `php://input`, chẩn đoán `ISSET_ISEMPTY_VAR` cho `empty($_POST)`.

## 7. Thay đổi không nằm trong commit này

`online_linked/coordinator.py` và 2 test liên quan trong `test_online_linked_coordinator.py` (xóa cặp file `observation` sau khi convergence đọc xong) **không thuộc plan này**. Các thay đổi đó được để ngoài commit và vẫn còn trong working tree.
