# Zend nhận ra mảng `$_POST` sau khi bị chép qua hàm

Ngày: 2026-12-25. Trạng thái: **đã thực hiện ngày 2026-12-25, chưa commit, chờ người dùng review**. Phần khác với hướng được duyệt: [Đổi khi lập kế hoạch](#đổi-khi-lập-kế-hoạch), [Sửa khi thực hiện](#sửa-khi-thực-hiện) và [Sửa sau review](#sửa-sau-review). Số đo: [Kết quả](#kết-quả).

Đây là "Bước 2" của [2026-12-24-zend-superglobal-identity-design.md](2026-12-24-zend-superglobal-identity-design.md). Đường dẫn code tính từ `phuzz-main/code/`.

## Vấn đề

Bản 0.10.0 nhận ra `$_POST` bằng địa chỉ mảng. `wp_unslash($_POST)` trả về mảng mới, địa chỉ khác, nên mất dấu.

Đã đo 15 dạng trên extension 0.10.0, PHP 8.2.10. Container test bật OPcache.

| Dạng | Tắt OPcache | Bật OPcache |
| --- | --- | --- |
| `$d = wp_unslash($_POST);` rồi `$d['k']` hoặc `$d['k'] ?? ''` | Sót | Thấy, nhờ dấu cũ còn trong ô nhớ tạm |
| `isset($d['k'])` | Sót | Sót |
| `helper(wp_unslash($_POST))` | Sót | Sót |
| `$this->d = wp_unslash($_POST)` | Sót | Sót |
| `$d = wp_unslash($_POST['rows']); isset($d['s'])` | Sót | Sót |

## Mục tiêu

- Đọc, `??`, `isset`, `empty`, `foreach` trên bản chép được ghi như trên mảng gốc, cả khi bật và tắt OPcache.
- Mọi lần đọc đúng mà 0.10.0 thấy thì bản mới vẫn thấy.
- Không ghi nhầm mảng không liên quan.

## Các cách đã xét

| Cách | Được | Mất |
| --- | --- | --- |
| **A. Ghi nhớ kết quả của các hàm chép đã biết (người dùng chọn)** | Chắc chắn, dùng lại cách so địa chỉ đang có | Chỉ theo được hàm trong danh sách |
| B. Coi mảng có key giống `$_POST` là bản chép | Bắt cả vòng lặp và hàm riêng của plugin | Dễ sinh param giả |
| C. Dựa tiếp vào dấu ở ô nhớ tạm | Không cần thêm gì | Không sửa được `isset`, helper, thuộc tính |

## Thiết kế

Chỉ sửa extension, 0.10.0 → 0.11.0. Định dạng trace và Python giữ nguyên.

1. Khi một hàm chép kết thúc, extension tìm xem mảng đầu vào có phải là mảng request, bản chép đã nhớ, hoặc mảng con của chúng không. Phép tìm chỉ so địa chỉ.
2. Nếu phải, nhớ mảng kết quả cùng nguồn và đường dẫn (`POST`, hoặc `POST rows`). Extension giữ một tham chiếu tới hết request, nên PHP không dùng lại địa chỉ đó cho mảng khác. Tối đa 64 mảng mỗi request.
3. Ba handler đang so địa chỉ (đọc, `isset`/`empty`, `foreach`) so thêm với các mảng đã nhớ. Mảng request thật được ưu tiên trước.
4. `array_merge` chỉ tính khi đối số **cuối** là mảng request, vì mảng sau ghi đè mảng trước. Trộn nhiều nguồn trong GET, POST, REQUEST thì ghi `REQUEST`.

## Đổi khi lập kế hoạch

- **Theo dõi 4 hàm thay vì 6:** `stripslashes_deep`, `array_map`, `array_filter`, `array_merge`. `wp_unslash` chỉ gọi `stripslashes_deep`; `wp_parse_args` chỉ gọi `array_merge` hoặc trả lại chính mảng đó. Các dạng bắt được không đổi.
- **Tìm mảng con bằng địa chỉ, không bằng dấu cũ.** Dấu cũ có thể sai khi bật OPcache; nếu dùng nó thì một dấu sai sẽ được nhớ đến hết request.
- **REST giữ nguyên như 0.10.0.** WordPress nạp request REST bằng `wp_unslash($_GET)` và `wp_unslash($_POST)`. Nếu nhớ hai bản chép này thì param REST bị ghi thành `GET`/`POST` và phía Python bỏ hết. Kết quả `array_merge` gọi trực tiếp trong method của `WP_REST_Request` cũng không được nhớ: với PUT, PATCH, DELETE có body dạng form, `parse_body_params()` trộn body với `$_POST` rỗng. `isset`/`??` của REST là việc riêng.
- **Mảng con chỉ tìm trong mảng request và bản chép của `stripslashes_deep`.** Kết quả của ba hàm kia có thể chứa mảng của chính plugin. Vì vậy `stripslashes_deep` gọi trên kết quả của ba hàm kia cũng không được tìm mảng con.
- **Không nhớ kết quả có object, resource hoặc tham chiếu (`&`) ở bất kỳ cấp nào**, hoặc quá lớn để quét hết. Giữ chúng làm destructor chạy muộn, file chưa được đóng, hoặc làm plugin thấy giá trị khác.
- **Không nhớ kết quả trùng địa chỉ với một đối số.** Khi `$_POST` rỗng, `array_merge($defaults, $_POST)` trả lại chính `$defaults`.

## Sửa khi thực hiện

- **Sửa thêm handler thứ tư, `hookphuzz_assign_dim_handler`.** Vì extension giữ tham chiếu tới bản chép, `$d = wp_unslash($_POST); $d['id'] = $_GET['id']` từng bị ghi sai nguồn. Nay ghi `GET id` như 0.10.0. Dạng `$d = $_POST; $d['id'] = $_GET['id']` cũng đổi từ `POST id` (sai) sang `GET id`.
- **Kiểm object, resource và tham chiếu ở mọi cấp** của kết quả, không chỉ cấp ngoài cùng.
- **`stripslashes_deep` chỉ mở đường tìm mảng con khi đầu vào là mảng request**, bản chép cùng loại, hoặc mảng con của chúng.
- **Thêm giới hạn 8 MiB mỗi request cho các bản chép được nhớ**, tính cả chuỗi và bộ nhớ của mảng. Không có giới hạn này, 40 lần chép một giá trị 5 MB làm PHP hết bộ nhớ.
- **Đổi nhãn đã biết:** `$d = wp_unslash($_REQUEST['rows']); $d['s']` khi bật OPcache đổi từ `REQUEST rows.s` sang `POST rows.s`, vì hai mảng dùng chung mảng con.

## Sửa sau review

Hai lượt review độc lập tìm ra các lỗi sau. Mỗi lỗi có test riêng, test đó không đạt trên bản chưa sửa.

- **Dấu cũ ghi sai nguồn.** Dấu của từng key gắn với địa chỉ mảng và còn lại sau khi mảng bị hủy. Khi PHP cấp lại địa chỉ đó cho bản chép, `$_POST['id']` bị ghi là `GET id`. Nay các dấu ở địa chỉ đó bị xóa khi bản chép được nhớ.
- **Param giả do `hookphuzz_assign_dim_handler`.** Bản đầu của 0.11.0 đặt dấu lên cả mảng riêng của plugin, nên helper có `$args = []; $args['id'] = $_GET['id']` sinh `GET id` giả ở mảng khác. Nay chỉ mảng chứa input được đánh dấu, và dấu cũ ở địa chỉ mới bị xóa.
- **Mất trace khi gần hết bộ nhớ.** Nay các bản chép được thả trước khi ghi trace.
- **Crash có từ 0.10.0.** `hookphuzz_context_begin` đọc vùng nhớ đã bị `erealloc` chuyển đi. Bộ nhớ thường: chỉ crash khi gọi lồng rất sâu (150.000 cấp). Với `USE_ZEND_ALLOC=0`: crash ở hầu hết callback có gọi hàm khác.

## Giới hạn

- Bản chép bị plugin ghi thêm (`$d['a'] = 1`): PHP tách thành mảng mới, nên `isset` và helper không theo được. Việc đọc thẳng `$d['k']` vẫn như 0.10.0.
- Hàm chép riêng của plugin, vòng lặp tự chép, và `map_deep` gọi trực tiếp.
- `$args['f'] = $_POST['f']; $args['f']['sub']` trên mảng mới của plugin chỉ ghi `f`, không ghi `f.sub`, như 0.10.0.
- Ghi giá trị từ nguồn khác vào một dòng lấy ra từ input, ví dụ `$r = $_POST['rows']; $r['id'] = $_GET['id']`, có thể để lại dấu cũ và sinh `GET id` giả ở mảng khác. Bản 0.10.0 không có lỗi này, nhưng ghi sai `$r['id']` thành `POST rows.id`.
- Request có `$_POST` rỗng: `array_map` và `array_filter` trả về mảng rỗng dùng chung, không nhận ra được. `wp_unslash` vẫn nhận ra, vì nó trả lại chính mảng cũ.
- Mảng nhiều dòng qua hàm đệ quy như `wc_clean`: các mảng con được nhớ trước, nên có thể dùng hết 64 chỗ trước mảng ngoài.
- Callback của `array_map` tự tạo dữ liệu mới: `$d['a']['type']` có thể bị ghi là `POST a.type`. `array_merge($rows, $_POST['rows'])` đánh số lại key nên dòng từ DB có thể bị ghi là `POST rows.0`. Bản 0.10.0 chỉ ghi vậy khi bật OPcache, 0.11.0 cả khi tắt.
- Đọc mảng con sau `wp_unslash(wp_parse_args($_POST, $defaults))` không được nhận ra; key ở cấp ngoài cùng thì có.
- Mảng con lấy ra mà không chép, ví dụ `$r = $d['rows']; isset($r['s'])`.
- `wp_unslash($_REQUEST)` khi `$_GET` rỗng được ghi là `POST`, đúng nơi giá trị được gửi. Bản 0.10.0 ghi `REQUEST` khi bật OPcache và bỏ sót khi tắt.
- Bản chép có từ 9 cấp mảng không được nhớ. Mỗi lần hàm chép kết thúc chỉ xét tối đa 4096 phần tử, tính cả lúc tìm mảng đầu vào và lúc kiểm kết quả, nên mảng nhỏ hơn 4096 phần tử cũng có thể bị bỏ.
- Các bản chép được nhớ chiếm tối đa 8 MiB mỗi request. Ví dụ: với mảng 1.000 dòng trong phép thử, chỉ nhớ được 19 bản.
- `array_merge` trộn cookie với GET hoặc POST: mọi key được ghi theo nguồn của mảng cuối.
- Plugin tự gọi `set_body_params( wp_unslash( $_POST ) )` trên `WP_REST_Request`: param được ghi là `POST` thay vì `REST` (suy từ code, chưa chạy).
- Param giả do dấu cũ ở các lần đọc: lỗi có sẵn, là bước nên làm tiếp theo.

## Kiểm chứng

- Test viết trước, chạy cả khi bật và tắt OPcache: bắt được, không ghi nhầm, request rỗng.
- So event của bản cũ và mới trên các fixture có sẵn.
- Trang chủ WordPress chậm thêm quá 5% thì dừng và hỏi người dùng.
- Plugin thật: `wp_ajax_nopriv_es_add_subscriber` của Email Subscribers gọi `$this->process_request( wp_unslash( $_POST ) )`, rồi đọc `$form_data` bằng `empty` và `isset`.

## Kết quả

Đo ngày 2026-12-25 trên bản cuối, sau khi sửa theo review (`hookphuzz_opcode.c` có sha256 bắt đầu bằng `e4cdacc9`), so với 0.10.0.

- **Event:** 55 bộ input của `test_cmplog_extension`, tắt và bật OPcache. Không mất event đúng nào: 16 event không còn đều là event sai nguồn của 0.10.0, do dấu cũ hoặc do ghi đè key. Event thêm đều nằm trong fixture bản chép. Một bộ input không so được, vì 0.10.0 hết bộ nhớ ở đó.
- **Trang chủ WordPress**, 11 lần mỗi bản, chạy xen kẽ, trung vị: 268,4 → 265,9 ms (−0,9%). Đạt ngưỡng 5%.
- **Đo riêng**, 21 lần mỗi bản, tắt OPcache, trung vị:

| Phép đo | 0.10.0 | 0.11.0 |
| --- | ---: | ---: |
| 300.000 lượt đọc `$plain['k']`, nhớ 0 bản chép | 16,5 ms | 17,4 ms |
| Như trên, nhớ 64 bản chép | 18,8 ms | 27,2 ms |
| 3.000 lần `array_filter($plain)`, `$_POST` có 100 phần tử | 0,3 ms | 1,3 ms |
| Như trên, `$_POST` có 4.000 phần tử | 0,3 ms | 19,5 ms |
| 1.000 lần `array_map` và 1.000 lần `array_merge` trên mảng của plugin, `$_POST` có 200 dòng 5 trường | 0,3 ms | 13,3 ms |

Hai dòng cuối là chi phí tìm mảng: khoảng 6 µs cho mỗi lần gọi khi `$_POST` lớn. Lần ghi đầu tiên vào một mảng dùng chung cũng phải dò bảng dấu: khoảng 2–4 µs khi có 4.000 dấu, là trường hợp tệ nhất tự tạo.

- **Email Subscribers, `wp_ajax_nopriv_es_add_subscriber`** (run `email-subscribers-20261225T105839Z` với 0.10.0 và `email-subscribers-20261225T163541Z` với bản cuối, cùng tùy chọn; run sau có thêm phần Python cho REST của việc khác): giữ đủ 3 param cũ của plugin, thêm `POST esfpx_es_hp_email`, đọc bằng `isset` và `empty` ở `validate_data` (`class-es-handle-subscription.php:506`). Config cuối từ 3 lên 4 param fuzz. Các key đọc sau dòng 506, như `esfpx_name` và `esfpx_email`, chưa thấy: plugin dừng ở đó nếu `esfpx_es_hp_email` không có hoặc khác rỗng.
