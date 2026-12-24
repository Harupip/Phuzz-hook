# Zend nhận ra mảng `$_POST` khi nó nằm trong biến khác

Ngày: 2026-12-24. Trạng thái: **người dùng đã duyệt ngày 2026-12-24**, sau đó sửa khi lập kế hoạch và sau review (xem [Sửa sau khi duyệt](#sửa-sau-khi-duyệt) và [Sửa khi thực hiện](#sửa-khi-thực-hiện)). Đã sửa code, chưa commit.

Nguồn: mục 5 của [2026-12-23-static-first-demo.md](../../reports/2026-12-23-static-first-demo.md). Đường dẫn code tính từ `phuzz-main/code/`.

## Vấn đề

Extension nhớ "biến nào, trong lần gọi hàm nào, đang chứa `$_POST`". Khi cả mảng sang biến khác qua tham số hoặc thuộc tính thì mất dấu. `isset`/`empty` còn bỏ qua mọi biến thường (`IS_CV`).

Đã chạy fixture trên image `code-web:latest` (PHP 8.2.10). Các hàm liên quan trong image giống source hiện tại.

| Code | Hiện tại | Sau bước này |
| --- | --- | --- |
| `$_POST['x']`, `isset($_POST['x'])` | Thấy | Thấy, không đổi |
| `$d = $_POST; $d['x']` | Thấy | Thấy, không đổi |
| `helper($_POST)`, bên trong đọc hoặc `isset` `$d['x']` | Sót | Thấy |
| `$this->d = $_POST`, đọc hoặc `isset` `$this->d['x']` | Sót | Thấy |
| `$d = $_POST; isset($d['x'])`, `empty($d['x'])` | Sót | Thấy |
| `wp_unslash($_POST)`, `helper($_POST['nest'])` | Sót | Vẫn sót, để bước 2 |

Phải sửa cả hai phần cùng lúc. Ví dụ `ig_es_get_data($_POST, 'x')` của Email Subscribers kiểm bằng `isset($array[$var])` ngay trên tham số.

## Mục tiêu

- Zend ghi nhận lần đọc qua helper, thuộc tính và biến gán, như thể plugin đọc thẳng `$_POST['x']`.
- Mọi lần đọc **đúng** mà bản cũ thấy thì bản mới vẫn thấy, với cùng nguồn (`GET`, `POST`, `REQUEST`, `COOKIE`). Event ghi sai của bản cũ được phép mất.
- Không ghi nhầm mảng không liên quan.

## Các cách đã xét

| Cách | Được | Mất |
| --- | --- | --- |
| **A. So địa chỉ mảng lúc đọc (chọn)** | Một chỗ sửa cho cả tham số, thuộc tính và biến | Không theo được mảng đã bị copy |
| B. Chuyển dấu qua tham số khi vào hàm | Theo được cả mảng con | Không xử lý thuộc tính. Observer chỉ được gắn ở lần gọi đầu tiên, nên hàm chạy lần đầu trước callback sẽ bị sót |
| C. Gắn dấu cho từng thuộc tính | Xử lý `$this->d` | Phải theo vòng đời object; chỉ khoảng 8 chỗ ở 2 plugin |

Người dùng đã chọn A.

## Thiết kế

Chỉ sửa `fuzzer/zend_discovery/extension/hookphuzz_opcode.c`, và tăng version trong file `.h` từ 0.9.0 lên 0.10.0.

**1. Hàm mới `hookphuzz_superglobal_identity(container, &source)`.** Hàm lấy 4 mảng request đang sống trong `EG(symbol_table)` và so địa chỉ với `container`. Không lưu địa chỉ nào lại, nên không có chuyện khớp nhầm với vùng nhớ cũ đã được dùng lại.

- Thứ tự so: `_GET`, `_POST`, `_COOKIE`, `_REQUEST`.
- Mảng rỗng viết sẵn trong code (`[]`) thì trả về "không khớp". Mảng rỗng tạo lúc chạy vẫn được so.

**2. Gọi hàm này ở ba chỗ. Địa chỉ trùng được tin hơn dấu cũ**, trừ khi dấu cũ có depth 0 và mảng của chính nguồn đó cũng trùng:

| Chỗ | Thay đổi |
| --- | --- |
| `hookphuzz_fetch_dim_handler` (đọc, `??`) | So địa chỉ; không trùng thì dùng dấu cũ |
| `hookphuzz_isempty_dim_obj_handler` (`isset`, `empty`) | `IS_CV`: chỉ so địa chỉ, không dùng dấu cũ. `TMP`/`VAR`: so địa chỉ, không trùng thì dùng dấu cũ |
| `hookphuzz_fe_reset_r_handler` (`foreach`) | So địa chỉ; không trùng thì dùng dấu cũ |

**3. Xóa dấu của frame khi hàm `return`**, sau khi đã chuyển dấu của giá trị trả về.

Khi khớp, extension ghi event bằng đúng hàm đang có. Vì vậy định dạng file trace và `schema_version` giữ nguyên, phía Python không sửa. Phép so sánh sau đó (`$d['x'] === 'pay'` trong helper) cũng được ghi, do giá trị vừa đọc đã có dấu.

## Sửa sau khi duyệt

Bản được duyệt cho `isset`/`empty` trên biến thường dùng cả dấu cũ. Khi lập kế hoạch, tôi chạy thử và thấy dấu cũ có thể dính nhầm. Đây là lỗi có sẵn của extension:

```php
$a = $_POST['real'];
$d = json_decode($json, true);
$d['x'] ?? 0;              // OPcache bật: bị ghi là đọc POST[x]
```

OPcache cho nhiều giá trị tạm dùng chung một ô nhớ, và không có gì xóa dấu của ô đó khi một lời gọi hàm ghi kết quả vào. `web/configs/php.ini` bật OPcache. Khi tắt OPcache, lỗi tương tự xảy ra sau `unset($d)`.

Nếu `isset($d['x'])` tin dấu cũ thì lỗi lan sang mọi `isset` trên biến thường. Vì vậy `isset`/`empty` trên biến thường **chỉ so địa chỉ**. Cả 5 dòng ở bảng đầu vẫn đạt. Phần chưa bắt được là mảng con, ví dụ `$row = $_POST['rows']; isset($row['id'])`, thuộc bước 2.

Lỗi có sẵn ở các lần **đọc** mảng không liên quan không được sửa trong bước này.

Review độc lập sau đó tìm thêm hai trường hợp, đã dựng lại để xác nhận:

- **Dấu cũ được ưu tiên thì ghi sai tên.** `$this->data['a'] ?? ''; isset($this->data['b'])` thành `POST a.b`, vì không có gì xóa dấu của ô tạm khi đọc thuộc tính. Nên địa chỉ trùng phải được tin hơn.
- **Dấu sót lại từ hàm trước.** Hàm được gọi lần đầu trước callback thì PHP không báo lúc nó kết thúc, nên dấu không được xóa. Hàm sau dùng lại đúng vùng nhớ đó sẽ thừa kế dấu. Nên phải xóa ngay khi `return`. Hàm thoát bằng exception vẫn chưa được xử lý.

## Sửa khi thực hiện

Năm điểm dưới đây khác với bản được duyệt. Chúng đến từ review trong lúc viết code. **Người dùng đã duyệt cả năm điểm ngày 2026-12-24.**

1. **Xóa dấu của ô tạm khi một lệnh khác ghi vào đó.** Nếu không, bản mới tự sinh param sai: sau `rd($_POST, 'a') ?? ''`, `isset($this->cfg['x'])` bị ghi là `POST a.x`. Việc xóa áp dụng cho đọc thuộc tính, thuộc tính tĩnh, hằng số, phần tử `list()`, mảng tạo tại chỗ và biến toàn cục không phải superglobal. Phải bắt thêm chín opcode; `uopz` đã dùng một trong số đó nên handler mới gọi tiếp handler có trước.
2. **Kiểm tra hàm gọi là code PHP trước khi đọc `caller->opline`.** Callback của `array_map` trả về giá trị input làm PHP crash. Bản cũ cũng crash khi callback đọc thẳng `$_POST[$k]`.
3. **Mất một dạng đọc đúng, chỉ khi bật OPcache.** `$this->rows = $_POST['rows'] ?? []; isset($this->rows['k'])` không còn ra `POST rows.k`; với thuộc tính tĩnh và `$GLOBALS` cũng vậy. Bản cũ bắt được nhờ ô nhớ tình cờ được dùng lại. Đây là mảng con, thuộc bước 2.
4. **Vẫn còn dấu cũ sau một số lệnh, thường gặp khi bật OPcache.** Sau khi đọc input, kết quả của lời gọi hàm, phép tính, nối chuỗi, `count()`, `instanceof`, `new`, `clone`, `include` có thể mang dấu của input đó. Bản cũ cũng vậy sau khi đọc thẳng; bản mới thêm trường hợp đọc qua helper. Không xóa dấu ở lời gọi hàm vì sẽ mất `wp_unslash($_POST['rows'])['k']`, dạng mà bản cũ bắt được khi bật OPcache.
5. **So cả mảng rỗng tạo lúc chạy.** Bản được duyệt loại mọi mảng rỗng, vì tưởng tất cả dùng chung địa chỉ. Như vậy `isset` trong `helper($_POST)` bị sót ở mọi request GET, và hook chỉ đọc `$_POST` qua helper có thể không được thử bằng POST.

Đã thử rồi bỏ: quét ngược để tìm lệnh ghi ô tạm. OPcache cho hai nhánh của `$_POST['rows'] ?? self::$dflt` ghi chung một ô, nên phép quét chọn nhầm nhánh không chạy và mất event đúng.

## Hai điểm dễ sai

**`$_REQUEST` và `$_POST` có thể là cùng một mảng.** WordPress gán `$_REQUEST = array_merge($_GET, $_POST)`. Khi `$_GET` rỗng, PHP trả lại chính mảng `$_POST` (đã đo bằng refcount). Lúc đó `helper($_REQUEST)` được ghi là `POST`; ngược lại, khi `$_POST` rỗng thì ghi là `GET`. Khi cả hai rỗng thì ghi là `POST`. Nguồn này đúng với nơi param thật sự được gửi. Đọc thẳng `$_REQUEST['x']` vẫn ghi `REQUEST`, nhờ ngoại lệ ở mục 2.

**Mảng rỗng viết sẵn dùng chung địa chỉ.** Trong PHP, mọi `[]` viết sẵn trong code trỏ về cùng một mảng rỗng, nên phải loại. `$_POST` rỗng của một request GET thật thì có địa chỉ riêng, nên vẫn so được.

## Kiểm chứng

Thêm một fixture và một nhóm test cạnh `tests/test_cmplog_extension.py`, dùng cách chạy trong container có sẵn. Viết test trước, chạy với extension cũ để thấy fail.

1. **Bắt được:** mỗi dòng "Sót → Thấy" ở bảng đầu, đúng nguồn, đúng tên param và đúng callback gốc. Có ca helper đã được gọi một lần trước khi callback chạy.
2. **Không ghi nhầm:** mảng thường có cùng key; bản sao của `$_POST` đã bị sửa rồi truyền vào helper; mảng rỗng `[]` khi `$_GET` rỗng; `isset` trên biến thường khi OPcache dùng lại ô nhớ cũ.
3. **`$_REQUEST`:** cả hai trường hợp `$_GET` rỗng và không rỗng.
4. **Không mất gì:** chạy các fixture có sẵn trên bản cũ và bản mới. Event đúng của bản cũ phải còn trong bản mới. Chạy cả khi bật và tắt OPcache.
5. **Tốc độ:** đo lại như mục 6 của doc demo, thêm một vòng lặp đọc mảng không liên quan, là trường hợp phải so nhiều nhất. Báo số đo; nếu trang chủ chậm thêm quá 5% so với bản cũ thì dừng lại hỏi trước khi đi tiếp.
6. **Plugin thật:** build lại image `web`, chạy Cookie Notice (không được mất param) và Email Subscribers (ba hook dùng helper, kỳ vọng có thêm param). So bản cũ và bản mới với cùng tùy chọn.

Nhóm test này tự bỏ qua nếu không có container, nên khi báo kết quả phải nêu rõ test nào đã chạy và test nào bị bỏ qua.

## Ảnh hưởng cần biết

- Áp dụng cho mọi plugin, vì extension dùng chung.
- Plugin hay dùng helper có thể ra nhiều param hơn, nên thêm probe, version và thời gian.
- Run trước và sau thay đổi này không so sánh trực tiếp số param được.
- Gần như không giảm 57 mục trong [báo cáo gap](../../reports/2026-12-17-static-param-gap.md): phần lớn bị chặn vì code chưa chạy tới nhánh đọc.

## Ngoài phạm vi

- Bước 2: mảng con, `wp_unslash()`, `stripslashes_deep()`, `array_merge()`.
- Bước 3: đổi danh sách dò tuần tự sang bảng băm.
- Dấu cũ dính nhầm sang biến khác ở các lần đọc (xem [Sửa sau khi duyệt](#sửa-sau-khi-duyệt)). Nên sửa trước bước 2, vì bước 2 dựa nhiều hơn vào dấu này.
- `$_POST['x'] ?? ''`: có trong trace nhưng phía Python chỉ nhận `read`, `isset`, `empty`, nên không thành param. Đọc thẳng hay qua helper đều vậy.
- `array_key_exists('x', $_POST)`: extension chưa xử lý opcode này, kể cả khi đọc thẳng.
- Chỗ gọi `$_POST` bị sửa sau khi đã gán sang biến khác: hai mảng tách nhau nên không còn khớp.
