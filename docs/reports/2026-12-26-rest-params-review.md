# Rà lại phần nhận tham số REST từ `$params` / `$json` (2026-12-26)

Phạm vi: mục 2 của bảng "Fix PHUZZ wordpress", tức `isset`, `empty`, `??` trên mảng của `get_json_params()`, `get_params()` và các hàm tương tự. Chưa commit.

## 1. Vấn đề là gì

Plugin REST thường viết như sau:

```php
$params = $request->get_params();
if ( ! empty( $params['page'] ) ) { ... }
```

Muốn fuzz endpoint này, tool phải biết có tham số tên `page`. Lần gửi đầu tiên tool chưa biết tên nào nên request trống, và `empty()` chỉ trả về "không có". Tool phải bắt được **câu hỏi** "có `page` không?", dù câu trả lời là không.

## 2. Zend theo dõi như thế nào

Hình dung Zend là người đứng cạnh PHP, xem từng bước nhỏ và dán **nhãn nguồn gốc** lên dữ liệu.

**Bước 1. WordPress chia request vào các giỏ:** `GET` (query), `POST` (form), `JSON` (body JSON), `URL` (phần trên đường dẫn), `defaults` (giá trị mặc định của route, không phải do người dùng gửi).

**Bước 2. Plugin lấy mảng ra.**

- `get_json_params()`, `get_query_params()`, `get_body_params()` lấy đúng một giỏ, nên cả mảng mang nhãn của giỏ đó.
- `get_params()` đổ mọi giỏ vào một mảng. Từng key giữ nhãn giỏ của nó. Cả mảng mang nhãn `ANY`, nghĩa là "chưa rõ giỏ nào".

**Bước 3. Mảng đi qua code plugin.**

- Gán sang biến khác hoặc truyền vào hàm khác: nhãn đi theo.
- Plugin tự ghi một key: key đó mất nhãn, các key khác giữ nguyên.
- Biến bị gán giá trị khác: nhãn của mảng không còn được dùng.

**Bước 4. Plugin hỏi `isset` / `empty` / `??`.** Zend ghi lại tên key và nhãn. Có ba khả năng:

| Nhãn thấy được | Nghĩa là | Tool làm gì |
|---|---|---|
| `GET`, `POST`, `JSON`, `URL` | Key này có trong request, và giá trị đang được hỏi đúng là giá trị đã gửi | Nhận là tham số |
| `defaults` | Request chưa gửi, đang dùng giá trị mặc định | Gửi thử |
| `ANY` | Request chưa gửi, **hoặc** plugin đã tự ghi đè | Gửi thử, chưa được nhận |

**Bước 5. Gửi thử một request có đủ các tên ở trên rồi xem lại nhãn.**

- Nhãn đổi thành `GET`/`POST`/`JSON`: tham số thật, đưa vào config.
- Nhãn vẫn là `ANY`: plugin đã ghi đè lên giá trị vừa gửi, không nhận.

**Bước 6. Từ kết quả đó, gửi tiếp nếu còn tên chưa rõ.**

- Có tên **mới lộ ra** (nằm trong `if` của một tên vừa gửi): gửi tên mới **cùng với** các tên đã xác nhận, rồi gộp chung vào một config.
- Không có tên mới, nhưng còn tên đã gửi mà chưa được xác nhận: gửi **riêng** các tên đó, vì có thể tên khác đã che chúng. Tên được xác nhận ở lượt này nằm trong một config riêng, vì gửi chung thì lại bị che. Config riêng này được gửi kiểm chứng ngay khi v0 còn chạy và được xuất ra, nhưng tool không tự fuzz nó trong lần chạy đó.
- Dừng khi không còn tên nào chưa thử, hoặc khi một lượt không xác nhận được tên nào.

## 3. Các trường hợp, lấy từ LearnPress GET `courses`

| Trường hợp | Code plugin | Kết quả hiện tại |
|---|---|---|
| Hỏi thẳng | `! empty( $params['popular'] )` | Nhận đúng |
| Hỏi bằng `??` | `$params['page'] ?? 1` | Nhận đúng |
| Có giá trị mặc định của route | `page`, `order`, `user`, `learned`, `per_page` | Nhận đúng, vì `defaults` cũng được gửi thử |
| Hỏi trong hàm khác | `convert_params_query_courses( $params )` | Nhận đúng, vì nhãn đi theo mảng |
| Plugin luôn tự ghi | `$params['return_type'] = 'json'` | Không nhận (đúng). Trước khi rà thì **nhận nhầm** |
| Bị ghi đè vì một tên khác cùng được gửi | có `user` thì `c_author` bị ghi; `search` ghi `c_search`; `on_sale` ghi `sort_by` | Nhận đúng từ 2026-12-26, trong config riêng `.v1` |
| Nằm ở nhánh kia của `if` | có `popular` thì không đọc `orderby` | Nhận đúng từ 2026-12-26, trong config riêng `.v1`. Cùng kiểu này: `page_tag_id_current` nằm sau `elseif` của `page_term_id_current` |
| `if` lồng nhau | `if (learned) { if (course_filter) ... }` | Nhận đúng từ 2026-12-26, trong config chính |

Ba dòng cuối trước đây bị sót vì cùng một nguyên nhân: tool chỉ gửi thử **một lần**, và gửi **mọi tên cùng lúc**. Zend ghi nhận đúng những gì đã xảy ra trong request đó; cái thiếu là một request khác để các tên này lộ ra (bước 6).

Kết quả trên LearnPress thật (run `learnpress-20261226T222738Z`):

| Endpoint | Trước | Sau |
|---|---|---|
| GET `courses` | 1 config, 20 tên | Config chính 21 tên (thêm `course_filter`) và config `.v1` 5 tên: `c_author`, `c_search`, `orderby`, `page_tag_id_current`, `sort_by` |
| POST `courses` | Không ra config: request thử gửi cả `id` nên bị từ chối `Cannot create existing lp_course` | 1 config 8 tên: `_fields`, `content`, `context`, `excerpt`, `name`, `optimize`, `slug`, `status` (HTTP 201) |

`return_type`, `term_id`, `order_by` được gửi riêng thêm một lượt, vẫn bị plugin ghi đè nên không nhận (đúng).

## 4. Những chỗ đã đánh giá nhầm

1. **Báo "đã xong" khi mới thử trên code mẫu.** Code mẫu tự viết không có kiểu truyền mảng sang hàm khác, nên LearnPress thật không ra config.
2. **Coi "có 25 tham số" là đúng cả 25.** Khi so với code plugin thì 5 tên sai căn cứ: `return_type`, `term_id`, `order_by` luôn bị plugin ghi đè; `c_search`, `sort_by` bị ghi đè trong chính request đó.
3. **Quy tắc "nhãn `ANY` mà tên có trong request thì là tham số".** Đây là gốc của lỗi số 2. Tên đã gửi thì phải có nhãn giỏ, nên còn `ANY` là dấu hiệu plugin đã ghi đè, ngược hẳn với cách hiểu cũ.
4. **Thêm hỗ trợ `array_filter` và mảng con vì thấy trong code plugin**, mà chưa kiểm tra tool có tới được các endpoint đó không.
5. **Nói lỗi mất nhãn khi plugin thêm key là thứ chặn config LearnPress.** Thứ chặn thật là hai lỗi quanh tên `context` (mục 5, hai dòng cuối bảng "Giữ").

6. **Để lượt gửi riêng nằm chờ trong hàng đợi rồi quay về v0.** Test giả lập đạt, nhưng trên LearnPress thật (run `learnpress-20261226T221703Z`) việc dừng v1 và khởi động lại v0 dùng hết 60 giây: lượt gửi riêng không kịp gửi, và v1 gần như không được fuzz. Đã đổi sang gửi ngay khi v0 còn chạy.
7. **Tưởng bước kiểm chứng version con dùng được cho REST.** `parameter_replay_v1` chỉ hiểu `$_GET`, `$_POST`, `$_COOKIE`, nên version con REST đi qua đường đó luôn bị loại. REST giờ luôn dùng `callback_baseline_v1`.

## 5. Phần nào giữ, phần nào bỏ

Đo bằng cách tắt từng phần rồi gọi callback LearnPress thật. "Đúng" là số tên có nhãn `GET` khi gửi đủ 25 tên; bản đầy đủ được 20.

### Giữ

| Phần | Khi tắt đi |
|---|---|
| Nhãn cho cả mảng của `get_json_params()`, `get_query_params()`, `get_body_params()` | Mất mọi `isset`/`empty` trên biến `$json`, `$body`, `$query` (test) |
| Nhãn `ANY` cho mảng của `get_params()` | Không thấy tên chưa gửi, không có gì để gửi thử |
| Nhãn đi theo khi truyền mảng vào hàm | 20 còn 1 |
| Giữ nhãn các key khác khi plugin thêm một key | 20 còn 1 |
| `isset`/`empty` đọc nhãn của từng key | 20 còn 12 |
| Tên đọc hai lần (`context`) chỉ mất chính nó | Còn 0 tham số |
| Request thử đạt khi callback đọc bất kỳ tên nào đã gửi | Request bị loại vì tên đầu là `context`, callback không đọc tên này |

### Bỏ

| Phần | Lý do |
|---|---|
| Quy tắc `ANY` + có trong request = tham số | **Sai**, tạo ra 5 tham số không có căn cứ |
| Hỗ trợ `array_filter( $request->get_params() )` | Thừa: chỉ WooCommerce dùng, cả 6 endpoint thử đều dừng trước đó (`zend_target_callback_not_loaded`) |
| Theo dõi mảng con `$item = $params['item']` | Thừa: chỉ gặp ở route `lp/v1` của LearnPress, tool chưa phát hiện được route này |
| 5 trong 7 kiểu lệnh truyền tham số | Thừa: không plugin nào trong 49 plugin cần tới |

## 6. Còn lại

- **Config riêng chưa được fuzz trong lần chạy online:** nó đã kiểm chứng và được xuất ra, muốn fuzz thì chạy config đó.
- **Hai tên che nhau bên trong một `if` lồng** (`if (page) { if (sort) … elseif (dir) … }`): nhận `sort`, còn `dir` thì sót, vì lượt gửi riêng không kèm `page`.
- **Endpoint có tham số ngay từ lần gửi đầu** (ví dụ tham số trên đường dẫn): không gửi thử lượt nào, như trước.
- **POST với `get_params()`:** test từng phần đạt, chưa chạy trọn luồng trên plugin thật. POST `courses` ở trên đọc bằng `$request['name']`, không phải `get_params()`.
- **LearnPress `lp/v1`:** tool chưa phát hiện được route. Chưa tìm nguyên nhân.
- **WooCommerce `wc/v3/.../batch`:** Zend chưa nạp được callback. Chưa tìm nguyên nhân.
- **Email Subscribers:** cần bật API và có API key.
- **Mảng đi qua `array_merge`:** chưa theo được (1 chỗ trong LearnPress).
- **Truyền thẳng kết quả vào hàm ở file hoặc class khác** (`X::helper( $request->get_params() )`): không theo nữa sau khi bỏ phần thừa. Gán ra biến trước rồi truyền thì vẫn nhận.
