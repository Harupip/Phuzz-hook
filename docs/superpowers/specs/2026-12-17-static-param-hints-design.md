# Ghép quét param tĩnh (regex) vào online-linked

Ngày: 2026-12-17. Trạng thái: **đã duyệt** (2026-12-17). Người dùng đã chốt hướng "regex trước, AST sau" (2026-12-17).

## Mục đích

Phần động chỉ thấy param khi code chạy tới chỗ đọc param đó. Phần tĩnh đọc được tên param viết thẳng trong thân callback (như `$_POST['x']`), kể cả ở nhánh chưa chạy, nhưng không biết nhánh nào chạy được. Ghép hai phần: **tĩnh chỉ ra param Zend chưa chạm tới và nhánh cần vào, động thử và xác nhận bằng Zend.**

Ví dụ: `cn_api_request` của Cookie Notice rẽ nhánh theo `request`. Online-linked thử `request=register`, qua được guard `in_array` rồi coi guard đó là xong. `subscriptionID` nằm trong nhánh `use_license` nên không bao giờ được đọc.

## Lợi ích dự kiến, ước tính từ dữ liệu đã lưu

Nguồn: 76 hook của 8 plugin. **Số param không có trong final-configs là số đếm được; nguyên nhân chặn và cột cuối là suy ra từ đọc code, chưa kiểm bằng chạy thật.** Danh sách từng param, dòng code, run, ZIP và script đếm lại nằm trong [báo cáo đối chiếu](../../reports/2026-12-17-static-param-gap.md).

Có 57 mục (hook, param) nằm trong thân callback nhưng **không có trong `final-configs`** của mẫu. Trong đó 3 mục Zend đã chạm nhưng chưa được nhận vào config, 54 mục không có trong trace nào đã lưu của callback. Nếu lấy tên param từ config PHUZZ cũ thì là 59; 2 mục chênh do PHUZZ cũ đọc nhầm hàm `process` khác của WPForms.

| Bị chặn bởi | Số mục | Thiết kế này xử lý được |
| --- | ---: | --- |
| Nhánh theo giá trị allowlist (`subscriptionID`, `plan`, `method`) | 3 | Có, dự kiến |
| `cn_api_request`: cần email hợp lệ hoặc API ngoài trả về khách hàng | 4 | Không |
| `cn_dismiss_notice`: `param` nằm trong `case 'threshold'`, không có `in_array` | 1 | Không |
| Essential Addons: cần trang có widget Elementor thật | 38 | Không |
| Essential Addons: `id` phải là mảng | 4 | Không |
| Happy Addons: cần transient của Twitter (`loaded_item`) | 2 | Không |
| SiteOrigin: cần chữ ký đúng hoặc WPML | 2 | Không |
| Happy Addons, hook `nopriv`: Zend đã chạm, hết giờ trước khi được nhận | 3 | Không; cần thêm thời gian chạy |

Vậy lợi ích **dự kiến** trên mẫu này nhỏ: 3/57 mục, ở 1 hook. Phần còn lại chỉ được liệt kê là "chưa xác nhận". Con số thật chỉ có sau khi chạy ở mục Kiểm chứng.

Bảng này **không dùng để kết luận về AST**. 57 mục đều là param regex đã đọc được tên, nên riêng việc biết tên bằng AST không làm chúng được đọc lúc chạy. Param mà regex không thấy thì không nằm trong bảng, và chưa đo được có bao nhiêu.

## Mục tiêu

1. Với mỗi callback AJAX, biết param nào có trong code mà Zend chưa chạm tới.
2. Nếu param chưa chạm nằm sau một giá trị allowlist chưa thử thì thử đúng giá trị đó.
3. Param chỉ vào config khi Zend thấy callback đọc nó, như hiện tại.
4. Param chưa xác nhận được ghi vào báo cáo riêng, kèm file và dòng.
5. Tắt tùy chọn thì kết quả và số request như cũ.

## Không làm

- Không dùng AST, không lần theo hàm con. Vì vậy phần tĩnh bỏ sót param trong hàm con, tên lấy từ biến (`$_POST[$field]`) và `$_POST` gán vào biến khác. Danh sách "chưa xác nhận" không phải danh sách đầy đủ.
- Không tạo dữ liệu mẫu (trang Elementor, transient), không đoán email hay kiểu mảng.
- Không lấy giá trị từ `case '...'` khi runtime không có guard allowlist.
- Không xử lý REST và shortcode trong bản đầu.
- Không sửa `config_comparison/vendor/01-analyze-plugin.py`: file này là mốc "PHUZZ cũ" khi so sánh.

## Phản mục tiêu

- Đưa tên param tĩnh vào `known_parameters` hoặc config publish khi chưa có bằng chứng Zend.
- Thêm được nhánh mới nhưng làm mất nhánh cũ khi fuzz.
- Dùng hết trần version cho các giá trị không liên quan tới param chưa chạm.

## Các cách đã cân nhắc

| Cách | Đánh đổi | Kết luận |
| --- | --- | --- |
| Gộp thẳng config PHUZZ cũ với config HookPhuzz | Dễ nhất, nhưng gửi thêm `subscriptionID` khi `request=register` thì code vẫn không đọc; config lẫn param không có bằng chứng | Loại |
| **Regex chỉ ra param chưa chạm và giá trị cần thử, Zend xác nhận** | Giữ nguyên quy tắc bằng chứng, tốn tối đa vài probe ở hook còn param chưa chạm | **Chọn** |
| Luôn thử mọi giá trị allowlist, không cần tĩnh | Tốn probe ở cả hook không còn param chưa chạm; `configure` có thể mở hơn 10 param, mỗi param một version, dễ chạm trần 20 version trước khi tới `use_license` | Loại |
| AST trước | Phải thêm hoặc khôi phục phần phân tích cú pháp PHP (đã có bản cũ ở nhánh `feature/php-ast-static-analysis`, chưa chạy thử); phần ghép vẫn phải làm y như vậy | Để sau |

## Thiết kế

### 1. Bật/tắt

`online_linked` nhận `--static-params-zip <đường dẫn ZIP>`. Không truyền thì tính năng tắt. Script PowerShell truyền `$requiredPlugin` khi `ONLINE_STATIC_PARAMS=1` (mặc định `0`). Giá trị này nằm trong context resume, nên không bật/tắt giữa chừng một run.

### 2. Quét param: module mới `online_linked/static_params.py`

Một hàm: nhận file và dòng bắt đầu của callback, trả về `[{name, source, line}]`. Sau này muốn dùng AST thì thay hàm này.

- Vị trí callback lấy từ metadata runtime (`callback_source_file`, `callback_start_line`), nên không dính lỗi hook ghép tên và hàm trùng tên.
- Dùng lại `InputSignatureExtractor` và `materialize_plugin_source` có sẵn trong `seed_generation/source_assisted/`, **không** dùng regex của PHUZZ cũ. Cùng là regex, nhưng bộ này nhận đúng đầu vào file + dòng và cả tên có gạch ngang. Đã chạy trên 76 hook: so với regex cũ trên cùng đoạn code chỉ thiếu `action`, là tên hook. Riêng `wpforms` được trả về ở dạng `wpforms[id]`.
- Module nằm trong `online_linked/`, không nằm trong `zend_runtime/`, nơi README cấm import bộ quét tĩnh.
- Chỉ giữ `GET`, `POST`, `REQUEST`. Bỏ `action`, nonce và tên nhạy cảm theo `_SECURITY_NAME_PARTS`.
- So theo tên gốc: `wpforms[id]` tính là `wpforms`. `REQUEST` khớp với `GET` hoặc `POST` cùng tên.

Mỗi param tĩnh thuộc đúng một trạng thái, tính trên mọi trace trong chuỗi version của callback:

| Trạng thái | Điều kiện | Xử lý |
| --- | --- | --- |
| Đã xác nhận | Có trong config của version được chọn | Như hiện tại |
| Đã chạm, chưa nhận | Zend ghi nhận đọc, `isset` hoặc `empty` trong đúng callback này, nhưng chưa vào config | Để các stage hiện có xử lý, ghi vào báo cáo |
| **Chưa chạm** | Không có event Zend nào của callback này | Chọn giá trị cần thử ở mục 3 |

`STATIC_BRANCH` chỉ dùng nhóm **chưa chạm**: param đã chạm nghĩa là code đã tới nhánh đó, đổi nhánh là thừa. Event của callback khác trong cùng request không được tính.

Con số 57 ở trên là "không có trong final-configs", tức gồm cả hai nhóm sau. Không dùng nó thay cho nhóm chưa chạm.

### 3. Chọn giá trị cần thử

Với mỗi chỗ đọc param chưa chạm, đi ngược từ dòng đó lên đầu callback và lấy dòng gần nhất có chứa một phần tử của `allowed_values` dưới dạng chuỗi trong dấu nháy. Đó là giá trị cần thử.

Đã thử trên `cn_api_request`, cả 7 param chưa chạm ra đúng nhánh: `subscriptionID` → `use_license`; `plan`, `method`, `cn_payment_identifier` → `payment`; `pass` → `register`, `login`; `pass2`, `language` → `register`.

`allowed_values` lấy từ event `FUNCTION_GUARD` của Zend, có liên kết rõ tới một input (bỏ `value_match_ambiguous`). Không tìm được giá trị thì không gửi gì, param vào báo cáo.

### 4. Gửi probe: thêm stage `STATIC_BRANCH`

Trong `GateRunner.discover_replay_guards`, stage này chạy **cuối cùng**, sau `FUNCTION_GUARD` và `NUMERIC_RETRY`, chỉ khi các stage trước không tạo được version mới.

- Mỗi giá trị chưa thử thành một probe thay giá trị của field đang gửi. Dùng đường `probe_value` và `guard_key` hiện có, nên hai giá trị của cùng một field không bị coi là trùng.
- Một giá trị chỉ thử một lần trong chuỗi version, kể cả khi bị từ chối. Tối đa 6 probe mỗi vòng, vẫn tính vào `MAX_PROBE_ATTEMPTS`, trần version và deadline.
- Chỉ nhận khi trace có **param chưa biết** (`reveals_unknown_parameter`). Đảo được guard mà không có param mới thì từ chối: `STATIC_BRANCH_NO_NEW_PARAMETER`.
- Được nhận thì tạo version con như hiện tại. Vòng sau, `UNSENT_GUARD` tự tìm các param còn lại trong nhánh mới (`payment_nonce`, `plan`, `method`).

### 5. Giữ mọi nhánh đã vào được

Config hiện chỉ giữ một giá trị `request`. Đổi sang `payment` thì `terms`, `email` của nhánh `register` còn trong config nhưng không được đọc nữa.

Config của version vì vậy ghi `seeds` thay cho `value` ở field rẽ nhánh: giá trị mới nhất đứng đầu, rồi tới các giá trị đã được Zend xác nhận trước đó. `fuzzer.py` đã hỗ trợ `seeds` và tạo một candidate ban đầu cho mỗi giá trị; `probe_sender` dùng phần tử đầu. Ba chỗ phải sửa theo: `published_numeric_retry_fields` chỉ so `value`; `restore_request_values` và `apply_probe_value` đang xóa `seeds`, nên danh sách giá trị đã xác nhận phải lưu ở version và ghi lại sau hai bước đó. Chỉ áp dụng cho field do `STATIC_BRANCH` đổi.

### 6. Báo cáo

Ghi `static-params.json` trong thư mục run. Mỗi callback có ba nhóm param ở mục 2 kèm file:dòng, giá trị đã thử và lý do dừng. Không ghi tên chưa xác nhận vào config.

## Kiểm chứng

1. **Unit:** phân đúng ba trạng thái, không tính event của callback khác; quét đúng đoạn callback khi có hai hàm trùng tên; chọn đúng giá trị theo nhánh; probe không có param mới bị từ chối; `seeds` giữ giá trị cũ; tên tĩnh không bao giờ vào `known_parameters` nếu thiếu Zend.
2. **Tắt tùy chọn:** test online-linked hiện có vẫn qua, không có probe `STATIC_BRANCH`.
3. **Chạy thật Cookie Notice**, so tắt và bật:
   - `cn_api_request` có thêm `subscriptionID`, `plan`, `method`, mỗi param có trace Zend;
   - vẫn còn `request`, `terms`, `email`, `cn_nonce`; `request` có đủ `register`, `use_license`, `payment`;
   - hook không có param chưa chạm thì không phát sinh probe `STATIC_BRANCH`.
4. **Chạy lại một plugin khác** (Happy Addons) để kiểm không làm mất param cũ.

Đạt config không có nghĩa là fuzz tìm thêm lỗi; hai kết quả này ghi riêng.

## Rủi ro

- **Số version:** lượt cũ của `cn_api_request` dừng ở v6; ước tính cần thêm khoảng 5 version, dưới trần 20. Mỗi probe trước đây mất khoảng 1,2 giây.
- **Nonce của nhánh `payment`:** dự kiến qua được vì nhánh `register` đã qua `wp_verify_nonce` với `cn_nonce=probe`. Cần xác nhận khi chạy.
- **Chọn giá trị theo dòng gần nhất là phỏng đoán:** sai thì tốn một probe, không làm sai config vì Zend vẫn quyết định.

## Điều chỉnh khi lập kế hoạch

Bốn điểm dưới đây lấy từ việc chạy thử trên bộ giả lập của test và đọc thêm code, sau khi thiết kế được duyệt. Chỗ nào khác phần trên thì theo mục này.

1. **Đổi giá trị nhánh phải được tính là tiến triển.** Run có deadline tạo version ngay sau khi probe nhánh được nhận, lúc đó config con chỉ khác cha ở giá trị `request`. Khi chạy thử, version này bị bỏ với lý do `NO_SEMANTIC_PROGRESS`. Vì vậy `seeds` được tính vào phép so trùng.
2. **Bỏ qua chuỗi `worker_poll`.** Chuỗi này đòi replay cuối phải đọc mọi field mới của cả chuỗi. Sau khi đổi nhánh, field của nhánh cũ không còn được đọc nên version bị từ chối (`PARAMETER_REPLAY_NOT_VERIFIED`). Trong các run đã lưu, 3/86 chuỗi dò guard thuộc loại này; `cn_api_request` thì không. Không nới quy tắc bằng chứng để lấy thêm 3 chuỗi.
3. **Đọc thẳng file callback trong ZIP**, không dùng `materialize_plugin_source`: chỉ cần một file, không phải giải nén cả plugin. Quét từng dòng thay vì gọi `extract()`, vì `extract()` chỉ trả lần đọc đầu của mỗi tên, sẽ mất nhánh `login` của `pass`.
4. **Hai luật thêm khi tìm giá trị gần nhất:** tên trong `$_POST['...']` không tính là giá trị nhánh; dòng chứa đủ mọi giá trị là chính allowlist nên không chọn được giá trị nào. Chạy lại trên `cn_api_request`: 7 param vẫn ra đúng nhánh.

## Khi nào làm AST

Chưa đủ dữ liệu để quyết định. Cần đo số param mà cả regex lẫn phần động cùng sót, xác nhận bằng cách đọc code. Repo có sẵn nhánh `feature/php-ast-static-analysis` (2026-06-10, chưa chạy thử), có thể dùng để đo trước khi viết mới.

Với 57 mục đã biết, chỗ chặn lớn nhất là thiếu trang có widget Elementor (38 mục, theo đọc code).
