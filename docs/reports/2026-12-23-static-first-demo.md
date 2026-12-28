# Demo static-first và cách Zend theo vết param

Ngày: 2026-12-23. Thiết kế: [2026-12-18-phase1-static-primary-design.md](../superpowers/specs/2026-12-18-phase1-static-primary-design.md).

"Bản cũ" trong tài liệu này là online-linked trước Phase 1, không phải PHUZZ gốc. Thư mục `output/` bị git bỏ qua, nên các run ID dưới đây chỉ mở được trên máy đã chạy.

## 1. Thay đổi so với bản cũ

Trước đây tool bắt đầu từ config rỗng và phải tự dò param. Giờ nó bắt đầu từ config phân tích tĩnh; runtime dùng để kiểm chứng và bổ sung.

```text
CŨ :  runtime thấy hook → v0 rỗng (GET) → dò từng param → fuzz
MỚI:  ZIP → config tĩnh → v0 đủ param → fuzz ngay
      runtime (AGT+DHRM, Zend) → xác nhận param + thêm hook static không có
```

## 2. Luồng chạy hiện tại

Mô tả khi `ONLINE_STATIC_PRIMARY=1` và `ONLINE_AGT_ALL_GATEWAYS=1`, đúng như `phuzz.env` hiện tại. Bản chi tiết: [online-linked-flow.md](../../phuzz-main/code/docs/guides/online-linked-flow.md).

```mermaid
flowchart TD
    A["phuzz.ps1: chọn plugin ZIP"] --> B["Phân tích tĩnh ZIP, sinh config PHUZZ cũ"]
    B --> C["Xóa DB WordPress và shared-tmpfs"]
    C --> D["Khởi động WordPress, cài plugin"]
    D --> E["AGT gửi request tới các gateway, DHRM ghi hook được đăng ký"]
    E --> F["Xuất seed và danh sách callback cho Zend"]
    F --> G["Gộp hai nguồn thành hàng đợi hook"]
    G --> H["Lấy hook tiếp theo, tạo v0 đủ param tĩnh"]
    H --> I{"Request thử vào đúng callback?"}
    I -->|Có| J["Worker fuzz v0"]
    I -->|Không| R
    J --> K{"Zend thấy param mới?"}
    K -->|Có| L["Tạo config con, gửi lại để kiểm chứng"]
    L -->|Đạt| M["Worker chuyển sang config con"]
    L -->|Trượt| J
    M --> K
    K -->|"Không, hết giờ"| R["Thu finding, ghi kết quả của hook"]
    R -->|Còn hook| H
    R -->|Hết hook hoặc hết giờ| S["Xuất config, evaluation.json, summary.md"]
```

### Chuẩn bị (wrapper PowerShell)

| Bước | Việc làm | Kết quả |
| --- | --- | --- |
| 1 | Phân tích tĩnh ZIP plugin | `output/static-configs/<run-id>/` |
| 2 | Xóa container `db` cùng volume và dữ liệu trong `shared-tmpfs`. Lỗi thì dừng run (`ENVIRONMENT_RESET_FAILED`) | Môi trường sạch |
| 3 | Khởi động WordPress, cài plugin, theme và plugin phụ thuộc | Web sẵn sàng |
| 4 | Container bootstrap gọi trang chủ. AGT gửi 9 request tới các gateway (trang chủ, `admin-post`, REST, `wp-login`, `wp-admin`, XML-RPC, `wp-cron`), sau đó một bước riêng POST tới `admin-ajax.php` | Hook được đăng ký, `agt-report.json` |
| 5 | Xuất hook thành seed, chép danh sách callback vào container cho Zend | `suggested_seeds.json`, `hookphuzz-callback-registry.json` |
| 6 | Ghi điều kiện run rồi gọi `python -m online_linked` | `run_conditions.json` |

### Gộp hai nguồn và xếp hàng đợi

Hai nguồn được gộp theo endpoint và handler. Mỗi hook có một nhãn `discovery_source`:

| Nhãn | Nghĩa | v0 |
| --- | --- | --- |
| `static+runtime` | Cả hai nguồn cùng thấy | Method và param từ config tĩnh |
| `runtime` | Chỉ AGT+DHRM thấy | Rỗng, dò param như bản cũ |
| `static` | Chỉ phân tích tĩnh thấy | Param tĩnh; worker chạy để chờ hook được đăng ký |

Hook AJAX chạy trước, hook chỉ có từ static chạy cuối. Tối đa 128 hook mỗi run.

### Xử lý từng hook

1. **Request thử (gate v0):** gửi v0 một lần, kiểm tra request có vào đúng callback không.
2. **Fuzz:** một worker chạy v0. Coordinator liên tục đọc cặp file request/Zend của worker.
3. **Dò thêm:** khi Zend thấy phép so sánh hoặc chỗ đọc chưa tới, coordinator gửi probe với giá trị có thể mở nhánh. Ví dụ `request=payment`.
4. **Chuyển config:** Zend xác nhận param mới thì tạo config con, tạm dừng worker và gửi lại một request để kiểm chứng. Đạt và có thêm field để fuzz thì chuyển sang config con; trượt thì worker cũ chạy tiếp. Param tĩnh luôn giữ vai trò fuzz ở config con.
5. **Kết thúc:** dừng khi hết cửa sổ thời gian mà không có param mới. Mỗi param mới được xác nhận sẽ gia hạn cửa sổ. Nếu `ONLINE_PARALLEL=1` thì chạy thêm pha nhiều node trước khi dừng.

**Khi request thử vào đúng callback nhưng plugin chuyển hướng hoặc trả lỗi (3xx, 4xx, 5xx) và chưa đủ bằng chứng:** hook có config tĩnh vẫn được fuzz, nhưng config không được tính là đã kiểm chứng. Hook không có config tĩnh thì dừng ở đây.

### Ngân sách theo `phuzz.env`

| Biến | Giá trị | Nghĩa |
| --- | ---: | --- |
| `ONLINE_TIMEOUT_SECONDS` | 60 | Cửa sổ của mỗi hook, được gia hạn khi có param mới |
| `ONLINE_MAX_VERSIONS` | 9 | Số version khởi đầu của mỗi hook, gồm v0 |
| `ONLINE_CAMPAIGN_TIMEOUT_SECONDS` | 7200 | Tổng thời gian khởi đầu của campaign |
| `ONLINE_PARALLEL` | 0 | Pha nhiều node đang tắt |

### Ví dụ thật: `cn_api_request`

Lấy từ `timeline.md` của run `cookie-notice-20261222T085716Z`. Run này bật pha song song 4 node.

| Lúc | Việc | Kết quả |
| --- | --- | --- |
| 09:08:06 | Tạo v0 và gửi request thử | Đạt sau 7,3 giây |
| 09:08:14 | Khởi động worker, bắt đầu fuzz v0 | |
| 09:08:16 | Gửi 18 probe trên `request`, `email`, `subscriptionID`, `method`, `plan` | 3 probe của `request` có ích |
| 09:09:05 | Chuyển từ v0 sang v4 | Thêm 2 param |
| 09:09:50 | Pha song song 4 node | 188,8 giây |
| 09:13:00 | Thu finding, dọn dữ liệu tạm | 0 finding, tổng 293,7 giây |

### Kết quả nằm ở đâu

Trong `phuzz-main/code/fuzzer/output/online-linked/<run-id>/`:

| File | Dùng để |
| --- | --- |
| `summary.md` | Đọc trước: kết quả từng hook, param static so với Zend |
| `final-configs/` | Config đã kiểm chứng trong run |
| `static-fallback-configs/` | Config static (PHUZZ cũ) giữ lại cho hook không có final config, chưa được kiểm chứng |
| `runtime-draft-configs/` | Config nháp của lượt chạy runtime khi hook chưa xong, không phải config static |
| `findings/` | Các finding, chưa xác minh |
| `timeline.md` | Từng bước, thời gian và lý do dừng |
| `static-params.json`, `evaluation.json` | Bằng chứng từng param và số liệu đo |

Các run trước ngày 2026-12-24, gồm mọi run nêu trong tài liệu này, dùng tên cũ: `fallback-configs/`, `partial-configs/` và `output/phuzz-old-configs/`.

## 3. Kịch bản demo (khoảng 10 phút)

1. **Vấn đề (1 phút):** cho xem sơ đồ ở mục 1.
2. **Một hook, `cn_api_request` của Cookie Notice (3 phút):** mở config v0 của hai bên cạnh nhau.

   | | Cũ (`cookie-notice-20261218T091958Z`) | Mới (`cookie-notice-20261222T085716Z`) |
   | --- | --- | --- |
   | v0 | GET, 0 param | POST, 10 param fuzz |
   | Config cuối | 3 param fuzz | 10 param fuzz |

3. **Kết quả tổng (3 phút):**

   | | Cũ | Mới |
   | --- | ---: | ---: |
   | Cookie Notice: tổng param fuzz | 9 | 17 |
   | Cookie Notice: số version phải tạo | 25 | 11 |
   | Cookie Notice: thời gian | ~23 phút | ~23 phút |
   | SiteOrigin: hook có config | 9 | 15 (10 đã kiểm chứng, 5 lấy nguyên từ static) |

   Run SiteOrigin: cũ `so-widgets-bundle-20261209T092828Z`, mới `so-widgets-bundle-20261223T133820Z`.
4. **Runtime vẫn cần (2 phút):** ở Ad Inserter (`ad-inserter-20261222T120308Z`), static không có config cho `dst_ajax_ad-inserter`. Runtime tìm ra hook này cùng các param như `dst_check`, `slug`, `click`.
5. **Mở `summary.md` (1 phút):** bảng "Static so với Zend" cho thấy param nào đã được xác nhận.

### Giới hạn cần nói trước

- **Chưa nhanh hơn:** lợi ích là phủ nhiều param hơn trong cùng thời gian.
- **Param tĩnh chưa chắc được đọc:** trong 8 param tăng thêm ở Cookie Notice, Zend mới xác nhận 3 (`subscriptionID`, `plan`, `method`).
- **5 config static của SiteOrigin chưa được kiểm chứng:** 4 hook đã fuzz nhưng request thử bị trả lỗi, 1 hook không được plugin bật.
- **Không dùng số finding làm kết quả:** các finding chưa được xác minh.
- **Chưa phải A/B sạch:** các run khác commit. Bản mới của Cookie Notice còn chạy song song 4 node; SiteOrigin cũ chạy 120 giây mỗi hook, mới 60 giây.

### Chạy cặp A/B cùng commit

Chỉ đổi static, giữ nguyên AGT. Mỗi lượt khoảng 25 phút. Chạy từ `phuzz-main/code`.

> **Cảnh báo:** `-OnlineStaticPrimary 1` xóa toàn bộ DB WordPress của môi trường test, không sao lưu. Lượt `0` không reset môi trường.

Bản mới:

```powershell
.\phuzz.ps1 -PluginSlug cookie-notice -OnlineStaticPrimary 1 -OnlineAgtAllGateways 1
```

Bản cũ (có thể hỏi so sánh config, bỏ qua được):

```powershell
.\phuzz.ps1 -PluginSlug cookie-notice -OnlineStaticPrimary 0 -OnlineAgtAllGateways 1
```

Khi demo nên mở kết quả đã chạy sẵn. Nếu chạy live, đặt `$env:HOOKPHUZZ_ONLY_HOOK="wp_ajax_cn_api_request"` trước lệnh để chỉ chạy một hook (khoảng 5 phút, chưa tính khởi động).

## 4. Cột "Chỉ static (Zend không thấy PHP đọc)" có được fuzz không

**Có.** Param vẫn nằm trong config và được đổi giá trị như các param khác. Ngoại lệ là nonce, luôn được giữ cố định.

Ở `cn_api_request`, `pass`, `pass2`, `language`, `cn_payment_identifier` thuộc nhóm này. Kiểm tra 265 request của run `cookie-notice-20261222T085716Z`: mỗi param tĩnh ngoài `request` có 16–30 giá trị khác nhau được gửi đi.

**Được gửi đi chưa có nghĩa là có tác dụng.** Code có thể dừng ở một nhánh trước chỗ đọc param:

```text
request=register → email hợp lệ? ──không──> dừng, chưa đọc pass
                         └──có──> đọc pass, pass2
```

Lợi ích của việc giữ param là nếu fuzzer qua được nhánh, param đã có sẵn để fuzz ngay. Bản cũ phải thấy PHP đọc param rồi mới thêm vào.

- **"Zend không thấy" nghĩa là chưa thấy trong run này**, không phải plugin không đọc. `cn_param` ở run trên bị ghi là chỉ static thấy, dù bản cũ đã tự tìm ra lúc chạy.
- **Hook không được plugin bật thì khác:** code của `sowb_vc_widget_render_form` chưa từng chạy, nên không tính là đã fuzz.

## 5. Zend theo vết param thế nào

Đây là theo dõi nguồn gốc dữ liệu lúc chạy (dynamic provenance tracking) ở mức opcode của PHP. Nó gần giống taint tracking nhưng hẹp hơn: chỉ trả lời "param nào được đọc hoặc so sánh, ở dòng nào, thuộc callback nào", không chứng minh dữ liệu đi tới SQL hay lệnh hệ thống. Code: [hookphuzz_opcode.c](../../phuzz-main/code/fuzzer/zend_discovery/extension/hookphuzz_opcode.c).

**Biết param nào được đọc:** `zend_set_user_opcode_handler` chen vào từng lệnh PHP.

```php
$data = $_POST;       // ghi nhớ: (lần gọi này, $data) = POST
$x = $data['email'];  // $data có dấu POST → ghi "đọc POST[email]"
```

Dấu vết đi theo phép gán, `foreach`, `??`, ép kiểu và `return`.

**Biết lần đọc thuộc callback nào:** Zend Observer (`zend_observer_fcall_register`) báo lúc hàm bắt đầu và kết thúc.

- DHRM ghi danh sách callback của plugin vào file registry, extension đọc danh sách đó.
- Khi callback trong danh sách chạy, extension đánh dấu nó là gốc.
- Khi có lần đọc, extension đi ngược call stack tới gốc gần nhất rồi gán lần đọc cho callback đó.

### Chỗ bị sót

Từ extension 0.10.0 (2026-12-24), Zend còn nhận ra chính mảng `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE` khi nó nằm trong biến khác. Từ 0.11.0 (2026-12-25), Zend nhận ra cả bản chép do `stripslashes_deep` (`wp_unslash` gọi hàm này), `array_map`, `array_filter` và `array_merge` tạo ra. Các dòng dưới đã chạy fixture trên các bản, tắt và bật OPcache.

| Code | 0.9.0 | 0.10.0 | 0.11.0 |
| --- | --- | --- | --- |
| Helper tự đọc `$_POST['x']` | Có | Có | Có |
| `helper($_POST)`, bên trong đọc `$d['x']` | Không | Có | Có |
| `$this->d = $_POST`, sau đó đọc `$this->d['x']` | Không | Có | Có |
| `$d = $_POST; isset($d['x'])` | Không | Có | Có |
| `$d = wp_unslash($_POST); $d['x']` | Không chắc chắn, chỉ khi bật OPcache | Chỉ khi bật OPcache: mảng đã bị copy, bắt được nhờ ô nhớ tình cờ được dùng lại nên không chắc chắn | Có |
| `$d = wp_unslash($_POST); isset($d['x'])` | Không | Không | Có |
| `helper($_POST['rows'])`, bên trong đọc `$d['id']` | Không | Không: mảng con | Không; có từ 0.14.0 |
| `helper(wp_unslash($_POST['rows']))`, bên trong đọc `$d['id']` | Không | Không | Có: mảng con đã chép qua hàm |
| `$_POST['x'] ?? ''` | Chỉ có trong trace | Có, từ bản sửa Python ngày 2026-12-25 (trước đó chỉ có trong trace) | Có |

Từ 0.13.0 (2026-12-28), `array_key_exists('x', $_POST)` và `['x' => $v] = $_POST` cũng được ghi; các bản trước bỏ sót. Từ 0.14.0 (2026-12-28), key của mảng con cũng được ghi khi mảng con nằm trong biến, thuộc tính, helper hoặc do hàm trả về.

Từ 0.12.0 (2026-12-26), `$json = $request->get_json_params(); isset($json['x'])` (và `empty`) cũng được ghi, cả với mảng của `get_body_params()`, `get_query_params()` và `get_params()`. Giới hạn: [online-linked-flow.md](../../phuzz-main/code/docs/guides/online-linked-flow.md).

Vì vậy param ở cột "Chỉ static" vẫn có thể đã được plugin đọc, chỉ là Zend không theo được dấu vết.

**Chạy thử plugin thật (2026-12-24, cùng tùy chọn, chỉ khác extension):**

| Plugin | Kết quả |
| --- | --- |
| Email Subscribers, 3 hook dùng helper | Thấy thêm `template_id`, `data`, `campaign_id`, `campaign_type`. Config cuối 2 → 3, probe 3 → 14, thời gian fuzz 160 → 213 giây |
| Cookie Notice, 6 hook | 5 hook giống hệt. `cn-deactivate-plugin` lúc có lúc không thấy `other`, vì phải gửi đúng `option_id = 8`: trong khoảng 50 request đầu, bản cũ chạm 2/8 run, bản mới 1/5 |

### So `HashTable*` hoạt động thế nào

`HashTable*` là địa chỉ của mảng trong bộ nhớ PHP. Khi truyền hoặc gán mảng, PHP chưa copy ngay mà cho các biến dùng chung một địa chỉ:

```text
$_POST ───┐
$d ───────┼──> HashTable 0x7f…
$this->d ─┘
```

Mỗi lần code đọc, `isset`, `empty` hoặc `foreach` một mảng, extension so địa chỉ của nó với bốn mảng request đang sống. Trùng thì ghi như đọc thẳng `$_POST['x']`; không trùng thì dùng cách theo dấu ở trên. Địa chỉ của bốn mảng này không được lưu lại.

Từ 0.11.0, extension còn so với các bản chép đã nhớ trong request (tối đa 64). Nó giữ một tham chiếu tới mỗi bản chép cho đến hết request, nên PHP không dùng lại địa chỉ đó cho mảng khác. Giới hạn: [bản thiết kế](../superpowers/specs/2026-12-25-zend-copied-request-arrays-design.md#giới-hạn).

Bản 0.10.0 cũng bớt ghi nhầm: ở trang chủ WordPress, 29 trong 236 event của bản cũ là sai (ví dụ khóa cache `options.notoptions`) và đã hết. Ghi nhầm vẫn còn và **thường gặp khi bật OPcache**: sau `trim($_POST['a'])`, đoạn `$o = get_option('x'); $o['k']` có thể bị ghi thành param `k`. Bản cũ cũng vậy; bản mới có thêm trường hợp đọc input qua helper hoặc thuộc tính. Giới hạn đầy đủ: [bản thiết kế](../superpowers/specs/2026-12-24-zend-superglobal-identity-design.md#sửa-khi-thực-hiện).

## 6. Tốc độ

Đo ngày 2026-12-23 với extension 0.9.0 trong container `web`, PHP 8.2.10 CLI, `php -n` chỉ nạp extension này (thêm `mysqli` cho WordPress). Trang chủ WordPress chạy 11 lần mỗi cột, vòng lặp chạy 5 lần; ba chế độ chạy xen kẽ, số ghi là trung vị.

| | Không nạp extension | Nạp nhưng tắt | Bật theo vết |
| --- | ---: | ---: | ---: |
| Trang chủ WordPress | 150 ms | 156 ms (+4%) | 223 ms (+49%) |
| Vòng lặp 300.000 lượt, 0 biến mang dấu POST | 11 ms | 19 ms | 34 ms |
| Như trên, 20 biến | 11 ms | 19 ms | 164 ms |
| Như trên, 200 biến | 11 ms | 19 ms | 903 ms |

- Theo vết chỉ bật khi request có header `X-Fuzzer-Covid`. Con số +49% gồm cả ghi file trace.
- **Điểm chậm là cách tra cứu:** `hookphuzz_find_provenance` dò tuần tự danh sách biến mang dấu, nên càng nhiều biến càng chậm. Vòng lặp trên cố tình làm nặng, code plugin thường không đến mức đó.
- Phép đo không có uopz, Xdebug, pcov, OPcache và không có callback đích ở trang chủ, nên đây là chi phí riêng của extension, **không phải tốc độ fuzz thực tế**.
- **Extension 0.10.0, đo ngày 2026-12-24** (15 lần mỗi bản, chạy xen kẽ): trang chủ từ 211 ms xuống 165 ms (nhanh hơn 22%). Riêng vòng lặp 300.000 lượt trên mảng thường thì chậm hơn: đọc từ 8,7 lên 16,8 ms, `isset` từ 5,8 lên 13,7 ms. Muốn nhanh hơn nữa thì đổi danh sách dò tuần tự sang bảng băm.
- **Extension 0.12.0, đo ngày 2026-12-26** (25 lần mỗi bản, chạy xen kẽ): trang chủ (đang bật LearnPress) 277,7 ms với 0.11.0 và 280,0 ms với 0.12.0 (+0,8%), đều 508 event. Vòng lặp 300.000 lượt `isset` trên mảng thường: 10,1 lên 11,1 ms; khi hàm có 10 biến mang dấu: 9,8 lên 14,0 ms.
- **Extension 0.13.0, đo ngày 2026-12-28** (9 lần mỗi bản, chạy xen kẽ, bật OPcache), vòng lặp 300.000 lượt trên mảng thường, so với 0.12.0: `array_key_exists` 3,5 lên 15,7 ms, tách mảng 8,7 lên 19,2 ms, `isset` 13,3 lên 14,6 ms. Chưa đo trang chủ.
- **Extension 0.14.0, đo ngày 2026-12-28** (18 lần mỗi bản, chạy xen kẽ, đổi thứ tự mỗi vòng): trang chủ 166,2 ms với 0.13.0 và 165,7 ms với 0.14.0 (−0,3%, trong mức nhiễu). Bản đầu của 0.14.0 chậm hơn 5,9%; tra tên `$_GET`, `$_POST`… bằng hash tính sẵn đã bù lại. Vòng lặp 200.000 lượt `isset`: mảng riêng của plugin 8,0 xuống 5,5 ms; mảng dùng chung với biến khác 7,8 lên 12,3 / 25,9 / 82,0 ms khi `$_POST` có 5 / 30 / 300 field.
