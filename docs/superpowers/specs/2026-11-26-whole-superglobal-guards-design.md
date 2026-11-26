# Thiết kế đề xuất: khám phá guard trên toàn bộ superglobal

Ngày: 26/11/2026. Trạng thái: bản đề xuất theo yêu cầu lập plan, chưa triển khai. Các lựa chọn dưới đây là đề xuất của agent, chưa phải quyết định đã được người dùng phê duyệt.

## Mục tiêu và lý do

Hook `wp_ajax_tfa_frontend` của All-in-One WP Security dừng tại `empty($_POST)` trước khi đọc tên field. Phuzz phải nhận biết guard này, thử body form không rỗng, rồi nhận các field thực sự xuất hiện ở trace tiếp theo. Giữ rõ bằng chứng container, parameter, replay và fuzzing.

Đánh giá nguồn và các case bổ sung: [báo cáo](../../reports/2026-11-26-whole-superglobal-guards-assessment.md).

## Các hướng đã cân nhắc

- Chỉ thêm `ISSET_ISEMPTY_VAR`: chưa đủ để nối vào discovery/probe; bỏ sót alias CV và truthiness.
- **Đề xuất chọn:** hỗ trợ VAR, CV có provenance và BOOL/JMP trên root; dùng một container probe trong luồng hiện có.
- Bao phủ luôn COUNT/type/nested/SERVER/FILES: để đợt riêng vì cần semantics hoặc transport khác.

## Phạm vi giai đoạn 1

- `empty/isset` trên root `_GET`, `_POST`, `_REQUEST`, `_COOKIE`; root qua local copy/helper có provenance.
- CV có path không rỗng vẫn là field guard. Sửa DIM guard đang bỏ operand CV có provenance.
- Root truthiness ở BOOL_NOT/JMPZ/JMPNZ, gồm cả root đang rỗng.
- Tự động probe chỉ dành cho AJAX, nguồn POST, root là `empty_array`, operation `empty` hoặc `truthy`, method là POST hoặc GET bootstrap chưa chứng minh method. Giữ nguyên GET đã được chứng minh; không đổi ngữ cảnh đó tự động.
- `isset($_POST)` chỉ là kiểm tra tồn tại: không tạo nonempty probe. GET/REQUEST/COOKIE root được ghi nhận nhưng không tự đổi transport hoặc cookie.

## Contract bằng chứng

Thêm collection tùy chọn `container_guards` vào Zend artifact schema 4. Artifact cũ thiếu collection này tương đương `[]`. Tái dùng bounded event storage và attribution hiện có; root guard không đi vào `unique_parameters` hoặc CmpLog parameter hints.

Một row gồm `source`, `path: []`, `operation` (`empty`, `isset`, `truthy`), `opcode`, `container_state` (`empty_array`, `nonempty_array`, `unset`, `null`, `other`), `guard_result` boolean, `file`, `line`, `callback_context` theo format event hiện có. Không lưu nội dung mảng hoặc giá trị request. Không truyền provenance của container sang kết quả boolean.

`guard_result` là kết quả predicate chuẩn hóa: empty/isset của giá trị tại điểm kiểm tra; với `truthy` là phép chuyển giá trị container sang bool trước phủ định. Nó không phải kết luận nhánh PHP đã được chọn hoặc kết quả cả biểu thức compound. BOOL_NOT/JMPZ/JMPNZ giữ opcode gốc để đối chiếu.

Guard normalization phải kiểm tra cặp artifact cùng request/run, plugin, callback, auth, method, target loading và attribution. Nếu event bị mất hoặc trạng thái không rõ thì chỉ ghi chẩn đoán, không tạo probe. Không nới điều kiện path của field normalizer.

## Request thử và bằng chứng thành công

1. Với GET bootstrap hoặc POST form có root POST rỗng đã được xác minh, tạo variant `container_probe=true`, `probe_kind=post_nonempty`; `method_probe=true` chỉ khi GET → POST.
2. Giữ URL, query, auth, headers/cookies hợp lệ. Dùng `application/x-www-form-urlencoded`. Body khởi đầu dùng `action` cùng giá trị route AJAX fixed trong query, chỉ khi không có body action xung đột. Giữ cả hai selector cố định. Nếu không có selector fixed hợp lệ hoặc có xung đột, ghi lý do và không ghi đè dữ liệu hiện có. Không thêm sentinel ngẫu nhiên.
3. JSON/raw body không bị đổi sang form ngầm: ghi `form_transport_required`. POST đang có body không rỗng không cần probe này.
4. Đưa control vừa tạo vào metadata `container_bootstrap` của seed (`source`, `location`, `name`, `value`, `value_origin=generated_control`). Nó là control cố định, không phải param mới quan sát được. Giữ control qua child replay/export nếu vẫn cần body không rỗng; không đổi policy chung của POST action ở các config không thuộc variant này.
5. Chỉ ghi guard đã thay đổi khi trace mới của cùng callback/điểm guard thấy POST thành `nonempty_array`, tương quan với request form đã gửi. HTTP 200 hoặc callback hit riêng lẻ chưa đủ.
6. Những field mới được quan sát đi vào admission hiện có; child chỉ thay parent sau baseline của chính child. Guard-only không có field fuzz thì giữ `replay_only`/`NO_FUZZABLE_INPUTS`, không tạo final fuzz config chỉ có action.

Một container probe cho cùng request context/guard/state đích. Dùng caps, deadline, dedupe và checkpoint hiện có; request ID mới không cho phép lặp cùng probe. Probe container không tạo progress extension như một parameter mới. Giữ config đã xác minh trước đó khi probe thất bại.

## Các giới hạn giữ rõ

Không đổi GET mặc định toàn hệ thống, không bỏ nonce/auth, không đánh dấu vulnerability PASS. Chưa giải `count > N`, array equality, is_array guard, arbitrary variables/properties, nested form admission, SERVER method guards, FILES, raw JSON hay REQUEST root transport. Biểu thức `&&`/`||`/phủ định lồng nhau chỉ cung cấp các điểm kiểm tra đã thực thi; nonempty variant phải được replay, không suy luận toàn bộ biểu thức đã thỏa mãn.

## Nghiệm thu

- Fixture PHP thật chạy với tối ưu tắt/bật chứng minh VAR, CV, alias DIM, helper, BOOL/JMP và provenance không rò sau reassignment.
- Fixture AJAX minh họa `empty($_POST)` → đọc `subaction`; giữ action fixed và không phát sinh root param giả.
- Chỉ root guard không có field, guard không đổi, callback sai, thiếu artifact, JSON, isset root và hết budget đều không thành fuzz PASS.
- Runtime All-in-One xác nhận đã qua guard đầu và thấy `subaction`/`nonce` theo từng trace thực tế. Nếu chưa có nonce/quyền hợp lệ thì ghi giới hạn đó, không coi toàn callback thành công.
- Nếu triển khai tạo/sửa config, cập nhật đúng dòng checklist trong cùng task theo AGENTS.md. Lập plan hiện tại không thay checklist.
