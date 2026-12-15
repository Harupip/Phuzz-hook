# Online-linked: chạy guard discovery từ child replay bị HTTP 4xx/5xx (Task 2, approach A)

Ngày: 2026-12-08. Trạng thái: approach A đã được người dùng chọn; chờ duyệt tài liệu này. Chưa có trace SiteOrigin: phần "Bằng chứng" sẽ bổ sung sau khi có `so-widgets-bundle.zip`.

## Vấn đề

`WorkerRunner.handoff_to_next_worker` (`online_linked/coordination/worker_runner.py:284-292`): child replay chạm tới callback, đúng identity (`replay_verdict.callback_passed`), nhưng response không phải 2xx và không phải redirect đã xác minh (`replay_http_admitted` sai) thì child bị đánh dấu `guard_unverified` / `GUARD_SATISFACTION_UNKNOWN` và hàm trả về ngay. `_discover_replay_guards` ở ngay dưới không chạy, nên guard mà chính trace đó đã thấy trên field chưa gửi (ví dụ `empty($_POST['widget'])` rồi `wp_die(..., 400)`) không bao giờ được probe.

Task gốc: SiteOrigin Widgets Bundle, `so_widgets_bundle_manage` (POST `widget`) và `so_widgets_image_search` (GET `q`).

## Hành vi được duyệt

Khi child replay có `callback_passed` và `non_success_response`, ngoài vòng discovery (`_replay_discovery_active` sai), và child là AJAX:

1. Vẫn đánh dấu child `guard_unverified` như hiện tại (HTTP 4xx/5xx **không** được tính PASS, child không có worker).
2. Gọi `_discover_replay_guards(child, baseline, running_parent=parent)` trên trace của child đó, trước khi trả về.
3. Nếu discovery trả về một version con khác `child`: version đó đã có replay pass đầy đủ (2xx hoặc redirect đã xác minh, theo kiểm tra sẵn có trong vòng discovery) nên được handoff như một child pass bình thường.
4. Nếu không có version con nào (không có probe, probe bị từ chối, hoặc version con cũng bị 4xx/5xx): giữ nguyên hành vi cũ — `terminal_status=PARTIAL`, `terminal_reason=GUARD_SATISFACTION_UNKNOWN`, sự kiện `CHILD_REPLAY DEFERRED`.

5. (Thêm sau review) Khi discovery kết thúc, mọi hàng `pending_probe_queue` có `parent_version` là child 4xx bị bỏ, ghi `PARAMETER_PROBE SKIPPED PARENT_NOT_VERIFIED`: child đó không bao giờ qua gate được nữa, nên một lượt drain khởi động lại nó sẽ dừng worker của version con đã handoff và kết thúc campaign.

Không đổi: `replay_verdict`, `replay_http_admitted`, export (`export.py` vẫn chỉ xuất version có replay pass), v0 gate.

## Các hướng đã cân nhắc

- **A (chọn):** probe từ trace 4xx/5xx, chỉ nhận version con có replay pass. Sửa đúng chỗ chặn, ít code.
- **B:** A cộng đi tiếp qua các version con cũng bị 4xx/5xx (chuỗi nhiều guard). Chỉ làm nếu trace SiteOrigin cho thấy cần.
- **Loại:** coi 4xx là pass trong `replay_verdict` — trộn "cho discovery chạy tiếp" với "config fuzzing_ready", trái điều kiện đạt.

## Điều kiện đạt

- Unit test: child AJAX có callback chạy, response 400, trace có guard trên field chưa gửi → có probe, version con mang field đó; version con 2xx được handoff; child 400 vẫn `guard_unverified`, không có worker, không có final config.
- Unit test: không có probe hoặc version con cũng 400 → kết quả giống hệt hành vi cũ.
- Runtime SiteOrigin: param `widget` / `q` vào version kế tiếp, probe vượt guard tương ứng; version 400 không được xuất thành final config.

## Để builder quyết định

- Thứ tự gọi chính xác so với `_write_state()` và cách ghi sự kiện, miễn sao giữ được các sự kiện và trạng thái cũ khi không tìm thấy gì.
- Nếu trace SiteOrigin cho thấy chỗ dừng nằm ở v0 gate (`gate_runner.gate_v0`, config `fuzzing_ready` bị 400) thay vì child replay, dừng lại và báo người dùng trước khi mở rộng phạm vi.

## Mở rộng 2026-12-08: probe đổi method từ trace 4xx (chờ duyệt)

### Bằng chứng (run `so-widgets-bundle-20261208T155834Z`, SiteOrigin 1.49.2)

- Hướng A chạy đúng: `so_widgets_image_search`, `siteorigin_widgets_get_icons`, `so_dismiss_widget_teaser` đi 400 → probe → 200 và được export.
- `so_widgets_bundle_manage` (`so-widgets-bundle.php:416`, `empty($_POST['widget'])` → 400), `so_widgets_preview` (`actions.php:12`, `empty($_POST['class'])` → 400), `sow_get_javascript_variables` (`so-widgets-bundle.php:563`, đọc `$_POST['widget']`): v1 là **GET**. `normalize_runtime_evidence` đánh dấu field POST trên request GET là `method_transition_required`; `converge_iteration` gộp chúng thành một probe `method_probe` (POST). `unsent_guard_probes` chỉ lấy `candidate_reason == "unsent_guard"` nên bỏ probe này; discovery không có gì để gửi và child bị defer.

### Hành vi đề xuất

Trong `GateRunner.discover_replay_guards`, khi một vòng không có probe unsent-guard **và** `current["status"] == "guard_unverified"` (child 4xx), lấy probe `method_probe is True` trong `result["pending_probes"]` (tối đa một) làm probe của vòng, sự kiện `REPLAY_GUARD_DISCOVERY PENDING METHOD_TRANSITION`. Nếu cũng không có, giữ thứ tự cũ (numeric retry).

Probe đổi method dùng máy có sẵn: `_run_pending_probe` gửi lại request của child dưới dạng POST (giữ `_wpnonce` trên query); trace POST nhận field POST vắng mặt (`accept_absent_key`), `match_probe_parameters` chỉ công nhận field POST. Version con chỉ được handoff khi replay của nó pass (2xx/redirect đã xác minh), như hướng A.

Không đổi: child 2xx (worker poll đã xử lý method probe của nó), mọi điều trong phần "Không đổi" ở trên.

### Kỳ vọng runtime

- `so_widgets_bundle_manage`: version con POST có `widget`; replay với `widget=fuzz` qua `empty()` và đọc `active` → 200 → fuzz.
- `so_widgets_preview`, `sow_get_javascript_variables`: tìm được `class` / `widget`, nhưng sau đó vẫn 400 ở tra `$wp_widget_factory->widgets[...]` (allowlist, Task 6) → defer, không export.
