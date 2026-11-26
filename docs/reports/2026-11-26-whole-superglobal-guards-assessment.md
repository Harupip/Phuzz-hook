# Đánh giá guard trên toàn bộ superglobal — 26/11/2026

## Kết luận

Bổ sung riêng `ZEND_ISSET_ISEMPTY_VAR` chưa đủ. Cần đưa bằng chứng kiểm tra cả biến qua discovery, tạo một probe có body form không rỗng, rồi xác minh trace của probe trước khi nhận param hoặc đổi config. Đây là mở rộng khả năng khám phá đường chạy, không phải tự vượt nonce, quyền hay xác nhận vulnerability.

Phạm vi đã kiểm tra: source hiện tại, opcode của 20 hàm PHP cô lập trên PHP 8.2.10 trong `code-web-1`, OPcache optimization `0` và `0x7FFEBFFF`, cùng tìm kiếm văn bản trong 6 ZIP của batch-01/batch-02. Không gửi request WordPress, không chạy campaign, không kiểm thử extension đã sửa.

## Plan bổ sung: các chỗ phải nối

| Chỗ hiện tại | Bằng chứng trong repo | Hệ quả |
| --- | --- | --- |
| Chưa đăng ký `ISSET_ISEMPTY_VAR` / `ISSET_ISEMPTY_CV` | `fuzzer/zend_discovery/extension/hookphuzz_opcode.c`, MINIT/MSHUTDOWN | Không có event trực tiếp cho `empty($_POST)` hoặc `empty($p)` |
| Handler guard theo phần tử bỏ qua operand `IS_CV` | `hookphuzz_isempty_dim_obj_handler()` | `$p = $_POST; empty($p['x'])` còn có một lỗ hổng khác, dù opcode DIM đã được hook |
| CmpLog bỏ provenance có depth 0, chỉ chép scalar | `hookphuzz_sensitive_path()` / `hookphuzz_record_comparison_event()` | Có hook BOOL/JMP/comparison không có nghĩa theo được điều kiện trên cả mảng |
| Normalizer AJAX chỉ nhận path đúng một phần tử | `zend_discovery/engine.py::normalize_runtime_evidence()` / `runtime_parameter_is_accepted()` | `path=[]` không thể là param; không nên nới kiểm tra này để tạo param giả |
| Đã có GET → POST fallback, nhưng body probe có thể vẫn `{}` | `hook_energy/seed_generation/zend_runtime/bridge_cli.py::converge_iteration()` / `_materialize_ajax_runtime_probes()`; test `test_ajax_empty_get_bootstrap_has_one_post_method_probe` | Đổi method có thể vẫn dừng tại `empty($_POST)` |
| Runner và replay discovery nhận probe theo param | `coordination/probe_runner.py`, `probe_results.py::match_probe_parameters()`, `gate_replay.py::unsent_guard_probes()` | Cần loại probe riêng cho container; không dùng param có tên rỗng làm bằng chứng fuzz |

Các đường dẫn `fuzzer/...` trong báo cáo này tính từ `phuzz-main/code/`.

## Đánh giá các case khác

“Thiếu” dưới đây là kết luận từ source/opcode; chưa phải kết quả một campaign mới.

| Case | Kết quả kiểm tra | Đề xuất |
| --- | --- | --- |
| `empty($_POST)` | `ISSET_ISEMPTY_VAR`; chưa hook | Giai đoạn 1: ghi root guard, thử form POST không rỗng |
| `!empty($_POST)` | Cùng guard rồi đảo bool | Giai đoạn 1: dùng guard gốc; không đoán ý nghĩa cả biểu thức từ một opcode |
| `isset($_POST)` | Cùng opcode, cờ `isset`; mảng rỗng vẫn được xem là đã tồn tại | Ghi nhận; **không** suy ra cần body không rỗng |
| `$p = $_POST; empty($p)` | `ISSET_ISEMPTY_CV`, kể cả khi bật tối ưu | Giai đoạn 1: theo provenance của CV; bỏ qua biến local không có nguồn request |
| Helper `check($_POST)` rồi `empty($p)` | `ISSET_ISEMPTY_CV` trong helper | Giai đoạn 1: giữ attribution đúng root callback qua cơ chế truyền argument hiện có; test thực tế |
| `$v = $_POST['x']; empty($v)` / `isset($v)` | Cũng là CV, nhưng provenance có path `['x']` | Giai đoạn 1: ghi guard của field `x`, không biến nó thành root guard |
| `$p = $_POST; empty($p['x'])` | DIM guard dùng `CV`; handler hiện tại chỉ nhận TMP/VAR | Giai đoạn 1: cho phép CV có provenance; kiểm tra cả bật/tắt tối ưu |
| `if ($_POST)` / `if (!$_POST)` | FETCH + JMPZ; bản phủ định đổi BOOL_NOT/JMPZ thành JMPNZ khi tối ưu | Giai đoạn 1: xử lý root truthiness trong handler BOOL/JMP hiện có, kể cả giá trị falsey |
| `empty($GLOBALS['_POST'])` | Trong fixture PHP 8.2 được compile thành cùng root VAR guard | Giai đoạn 1 có test riêng cho biểu thức constant này; không hứa hỗ trợ mọi `$GLOBALS` động |
| `empty($_GET)` / `empty($_REQUEST)` / `empty($_COOKIE)` | Cùng nhóm root opcode | Ghi nguồn riêng; phase 1 không tự gửi cookie, xóa selector hay đoán REQUEST thành POST |
| `count($_POST) > 0`, `sizeof(...)`, `$_POST === []` | COUNT/relational hoặc comparison với array; CmpLog scalar chưa bao phủ | Đợt tiếp: cần cardinality/array-comparison evidence; một field không đủ cho `count > 2` |
| `is_array($_POST)` / `is_array($_POST['settings'])` | TYPE_CHECK; handler hiện tại chỉ xử lý kiểm tra null | Đợt tiếp: guard kiểu dữ liệu. POST root rỗng vốn đã là array; gửi body không tự sửa mọi type guard |
| `empty($_POST['settings']['enabled'])` | Extension có chuỗi FETCH_DIM_IS + guard; normalizer AJAX từ chối path dài hơn 1 | Đợt tiếp: nested form admission/materialization, tách khỏi root guard |
| `empty($_POST[$key])` | DIM dùng key runtime | Có thể ghi key khi nó thực sự được tính và truy cập; không suy ra key chưa chạy tới |
| `$_SERVER['REQUEST_METHOD'] !== 'POST'` | Source `_SERVER` không có trong tập provenance hiện tại | Đợt tiếp: request-context guard riêng, không coi `_SERVER` là param fuzz |
| `$_FILES`, `php://input`, JSON | Upload/raw body không có cùng transport với `$_POST` | Workflow riêng; JSON POST không làm PHP tự điền `$_POST` |
| `$_POST` bị ghi đè/unset hoặc alias bị thay đổi | Nguồn dữ liệu ban đầu không chứng minh trạng thái tại điểm kiểm tra | Probe phải thấy guard đổi trạng thái trong trace mới; không nhận thành công chỉ do đã gửi body |

Không phải mọi dòng trên đều là lỗi cùng một loại. Một số đã có opcode handler nhưng thiếu provenance/admission; một số cần loại bằng chứng khác hẳn.

## Ví dụ thực trong batch-01/batch-02

Tìm kiếm văn bản, loại các thư mục `/vendor/`, thấy **7 dòng** kiểm tra toàn bộ superglobal và **1 phép gán alias**. Đây không phải danh sách callback đã thực thi; tìm kiếm regex có thể bỏ qua biểu thức nhiều dòng hoặc wrapper.

- All-in-One WP Security: `includes/simba-tfa/includes/tfa_frontend.php:31` — `empty($_POST)` đứng trước `subaction` và `nonce`.
- Coming Soon: `resources/views/debug.php:20,28` — có `!empty($_POST)`, kể cả biểu thức phủ định lồng nhau. `app/lpage.php:604` gán `$sp_post = $_POST`.
- Essential Addons: `includes/Template/Woocommerce/Checkout/Woo_Checkout_Helper.php:44` — kết hợp `empty($_POST)` với điều kiện WooCommerce.
- EWWW Image Optimizer: `classes/class-ewww-flag.php:82` — kết hợp `!empty($_POST)` và `empty($_REQUEST['ewww_reset'])`.
- Hai dòng còn lại nằm trong tính năng rename-login của All-in-One (`wp-security-rename-login-feature.php:1198` và bản `pre-5-7.php:1340`). Tổng số 7 đã bao gồm mọi dòng, không cộng lại các ví dụ.

## Hướng nên chọn

1. Chỉ hook VAR: ít thay đổi nhất nhưng không giải quyết alias, probe rỗng và admission.
2. **Đề xuất: root guard + CV alias + truthiness + probe có bằng chứng**, giữ nguyên contract của field parameter. Giải quyết ca hiện tại và các cách viết gần nhất.
3. Bao phủ luôn COUNT, mọi type check, nested form, SERVER, FILES: phạm vi lớn, cần thêm semantics và transport; để đợt sau.

Root guard chỉ chứng minh chương trình đã kiểm tra container. Nó chưa chứng minh tên field, giá trị hợp lệ, nonce, callback xử lý thành công hay fuzzing PASS. Nonempty probe là một nhánh thử có giới hạn, không phải bộ giải mọi biểu thức PHP.

## Bằng chứng và giới hạn

- [Opcode dump có source fixture và cả hai chế độ tối ưu](../../.superpowers/source-inspection/2026-11-26-superglobal-guard-opcodes.txt).
- [Kết quả scan 6 ZIP, gồm path và dòng](../../.superpowers/source-inspection/2026-11-26-superglobal-guard-plugin-scan.json).
- [PHP 8.2 compiler: phân loại isset/empty](https://github.com/php/php-src/blob/PHP-8.2/Zend/zend_compile.c#L8781-L8835).
- [PHP 8.2 VM: VAR/CV semantics](https://github.com/php/php-src/blob/PHP-8.2/Zend/zend_vm_def.h#L6777-L6837).

Chưa có bằng chứng chạy extension mới vì chưa triển khai. Không kết luận các case khác đã được bao phủ chỉ từ opcode dump. Không sửa checklist: task này không tạo hoặc sửa config plugin.
