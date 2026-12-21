# Pha 1: phân tích tĩnh PHUZZ làm nguồn chính, AGT+DHRM bổ trợ

Ngày: 2026-12-18. Trạng thái: **bản nháp lần 3, chờ người dùng duyệt**. Bản này sửa theo hai vòng review "REQUEST CHANGES" ngày 2026-12-18; danh sách đã sửa ở cuối file.

Nhánh: làm tiếp trên phần gợi ý param tĩnh (`feature/static-param-hints`, [spec 2026-12-17](2026-12-17-static-param-hints-design.md)). Người dùng review và commit phần đó trước; nhánh mới (`feature/phase1-static-primary`) cắt từ commit đó. Người dùng chốt ngày 2026-12-18.

## Mục đích

Tài liệu Pha 1 của nhóm mô tả bước đầu của HookPhuzz:

- Chạy phân tích tĩnh của PHUZZ để tìm endpoint và param của endpoint, rồi tạo fuzz config khởi tạo.
- **AGT** (Active Gateway Triggering) gửi request tới mọi gateway của WordPress để plugin đăng ký hook (gọi `add_action`). **DHRM** (Dynamic Handler Registration Monitoring) ghi lại các hook đó và tìm ra endpoint.
- Endpoint nào AGT+DHRM tìm thấy mà khác với endpoint có từ phân tích tĩnh thì tạo một config init. Config này chỉ có HTTP method + URL + tên hook và handler. **HTTP method + URL + tên hook là định danh của endpoint.** Lúc đầu method là GET.
- AGT+DHRM **bổ trợ** cho phân tích tĩnh, để tìm các hook khó mà phân tích tĩnh bỏ sót, **không thay thế** nó.

**Điểm khác biệt chính của HookPhuzz so với PHUZZ tĩnh là những endpoint mà AGT+DHRM ghi nhận lúc chạy nhưng không có trong config đầu ra của phân tích tĩnh.** Khi phân tích tĩnh hoàn tất, nhóm này có `discovery_source = runtime`. Endpoint đã có ở cả hai nguồn thuộc nhóm `static+runtime`.

Ở cấp param, cần phân biệt param chỉ thấy lúc chạy với param tĩnh mang dấu `not_observed`. Param thứ hai đã có trong config tĩnh, nhưng lần chạy này chưa ghi nhận handler đọc nó.

Code hiện tại khác tài liệu ở ba điểm:

- AGT+DHRM là nguồn duy nhất tạo candidate.
- Phân tích tĩnh PHUZZ chỉ dùng để so sánh ở cuối run.
- AGT chỉ ghé 3 gateway.

Spec này sửa cả ba điểm, và thêm yêu cầu của người dùng: ghi lại, cho mỗi param tĩnh, lúc chạy thật có quan sát thấy code đọc param đó hay không. Phần thực nghiệm (mục 10) được thiết kế để tách riêng phần đóng góp của từng thay đổi.

## Thuật ngữ (dùng thống nhất trong spec, code, báo cáo và luận văn)

**Nguồn gốc thông tin về method.** Ba loại có giá trị bằng chứng khác nhau, cộng thêm giá trị mặc định:

| Loại | Nghĩa | Ví dụ |
| --- | --- | --- |
| `inferred` | Suy ra từ mã nguồn, chưa kiểm khi chạy | Phân tích tĩnh PHUZZ: POST nếu callback đọc `$_POST` |
| `declared` | Code khai báo tường minh | `methods` của `register_rest_route` |
| `observed` | Thấy khi chạy: request với method này chạm được handler | Replay hoặc probe method thành công |
| `default` | Giá trị khởi đầu, không phải bằng chứng | GET của config init (AGT+DHRM) |

**Các khái niệm khác:**

| Thuật ngữ | Định nghĩa |
| --- | --- |
| **Endpoint** | Bộ ba (HTTP method, URL, tên hook), đúng như tài liệu Pha 1. URL gồm path và `action` (AJAX) hoặc route (REST). Mỗi endpoint ghi nguồn gốc của method. |
| **Hai endpoint trùng nhau** | Cùng URL, cùng tên hook, và: method bằng nhau, **hoặc** ít nhất một bên có method `default`. Nếu cả hai đều có method khác `default` mà khác nhau thì là hai endpoint. |
| **Candidate** | Một lần online-linked xử lý một endpoint với một handler (`callback_id`). Định danh là `_candidate_identity` hiện có. |
| **Param tĩnh** | Param trong config PHUZZ tĩnh của endpoint (query, body, cookie; bỏ `action`). Chỉ những param này được cam kết luôn có trong config (mục 6). |
| **Tên đọc regex** | Tên mà `static_read_sites` tìm được trong thân handler (spec 2026-12-17). Không phải param tĩnh; chỉ vào config khi Zend xác nhận. Báo cáo ghi riêng. |
| **Đơn vị đếm** | Mọi con số về endpoint đếm theo **endpoint** (định danh ở trên, gộp theo luật trùng), và ghi kèm số **candidate**. Một endpoint có ba handler là 1 endpoint, 3 candidate. |
| **Endpoint được thực thi** | Endpoint có ít nhất một candidate có request chạm được handler (`callback_reached` trong request artifact, hoặc event Zend gán cho handler), ở bất kỳ giai đoạn nào. |
| **Nhóm khác biệt** (chỉ khi phân tích tĩnh hoàn tất) | Endpoint `runtime` chia hai nhóm: `not_in_static_output` (hook `wp_ajax_*`, trong phạm vi PHUZZ tĩnh, nhưng không có trong config đầu ra) và `beyond_static_scope` (hook khác, ngoài phạm vi PHUZZ tĩnh). `added_by_runtime` là tổng hai nhóm. Vì PHUZZ tĩnh không sinh config cho hook không có param, `not_in_static_output` **không** cho biết PHUZZ tĩnh có nhận diện được hook hay không; luận văn không gọi nhóm này là "bỏ sót hook". |
| **Nguồn gốc param không phải param tĩnh** (`param_origin`) | `zend_discovered` (Zend xác nhận và thêm vào version con), `seed` (có sẵn trong config v0 dựng từ seed), `unattributed` (còn lại). Chỉ `zend_discovered` được gọi là "phát hiện lúc chạy". Nhóm này **không** mang `reach` và không phải `not_observed`. |
| **Param được quan sát** (`reached`) | Cặp (endpoint, tên param) có ít nhất một event đọc của **đúng handler** trong trace Zend (định nghĩa chính xác ở mục 7). |
| **`not_observed`** | Chưa quan sát thấy trong phạm vi run. **Không** có nghĩa là không thể chạy tới. |

**Mức khẳng định khi kết luận** (luận văn chỉ dùng đúng các từ này):

| Mức | Từ dùng | Đủ khi |
| --- | --- | --- |
| 1 | Đã quan sát (observed) | Có event đọc của đúng handler |
| 2 | Đã tái hiện (reproduced) | Gửi lại đúng request đó vẫn thấy event đọc |
| 3 | Có bằng chứng đóng góp (evidence of contribution) | Tái hiện được, **và** request baseline (giá trị của config) không thấy event đọc |
| — | Đã xác nhận nhân quả | **Spec này không đạt mức này và không dùng cụm từ này.** Lý do ở mục 10, phần các yếu tố đe doạ. |

## Hiện trạng (đã kiểm trong code và run thật)

| Phần | Hiện nay | Nguồn |
| --- | --- | --- |
| Phân tích tĩnh PHUZZ | `phuzz_generate` chạy `vendor/01-analyze-plugin.py` với `PYTHONHASHSEED=0`, nên cùng ZIP luôn cho cùng config. Chỉ tìm `wp_ajax_*` (priv và nopriv). Method là POST nếu callback đọc `$_POST`. Mỗi hook ra một file `fuzzer-config.<hook bỏ "wp_ajax_">.json`; có `.2.json` khi hook được hai hàm đăng ký. Hook không có param thì không có config. Nonce được đưa vào `fixed` với giá trị `fuzz`. PHUZZ còn ghi cả `cookies`. | `vendor/01-analyze-plugin.py:78,104,110-151,420-425`; `phuzz_generate.py:41,62-64` |
| Khi nào chạy | Chỉ khi `ONLINE_COMPARE_PROMPT=1`, ở vị trí đã nằm trước bootstrap | `scripts/wordpress/run-wordpress-phuzz.ps1:947-952` |
| AGT trong run thật | Container bootstrap chạy config `wordpress/bootstrap-generated` (trang chủ), rồi gửi `?rest_route=/` và `POST admin-ajax.php`. `admin-post` chỉ cho `hp-ap` và `learnpress`. Không đăng nhập. | `scripts/wordpress/run-wordpress-phuzz.ps1:970-982,289-345` |
| AGT đủ 10 gateway | `default_probes()` có 10 gateway; chỉ CLI riêng `hook_energy/bootstrap_entry_discovery.py:61` gọi | `discovery/wordpress/bootstrap_probe_runner.py:38,41,99` |
| Hàng đợi candidate | Không bị cắt: `campaign.py:177` nâng `max_candidates` lên bằng độ dài hàng đợi, tối đa **128**. Thứ tự và hạn của campaign quyết định cái gì được chạy. | `online_linked/coordination/campaign.py:79,177,400-402` |
| DHRM | uopz chặn `add_filter`, `add_action`, `register_rest_route`; ghi `registered_callbacks` kèm `parent_callback`, `source_file`, `source_line` | `web/instrumentation/hook_coverage/uopz_hook_wp.php:469-498,1182-1236` |
| Zend gán lần đọc | Chỉ cho handler có trong `/shared/hookphuzz-callback-registry.json` | `zend_discovery/extension/hookphuzz_opcode.c:380-386` |
| `suggested_seeds` khác registry | `_is_discovery_eligible` bỏ một số callback đã đăng ký | `seed_generation/skeleton/candidate_generator.py:22-27` |
| Zend lúc fuzz | `/shared/opcode-events` có 11.278 file, xấp xỉ 11.285 request artifact | container `web`, 2026-12-18 |
| Báo cáo tĩnh | `static-params.json` schema 1, chỉ AJAX, trạng thái `confirmed`/`touched`/`untouched` của tên đọc regex. Chỉ code ghi báo cáo và test đọc. | `online_linked/static_params.py:113,238` |
| Ngẫu nhiên | `fuzzer.py` lấy seed từ `FUZZER_SEED`; worker online-linked không truyền biến này | `fuzzer/fuzzer.py:1190-1194`; `online_linked/coordination/worker.py:80-91` |
| Trạng thái giữa các run | Không reset DB; container `db` chạy qua nhiều run. Tmpfs 1 GB đầy sau 4 run có `-OnlineKeepRuntimeArtifacts 1`. | container `web`, `db`, 2026-12-18 |
| Thư mục output | `*/output/*` bị git-ignore | `phuzz-main/code/.gitignore:9` |

## Mục tiêu

1. Config PHUZZ tĩnh của mỗi endpoint `wp_ajax_*` là **v0** của candidate: giữ method và mọi param tĩnh.
2. AGT ghé đủ 10 gateway. Tuỳ chọn này **tách riêng** với tuỳ chọn phân tích tĩnh, để đo được từng phần.
3. Gộp hai nguồn theo định nghĩa "hai endpoint trùng nhau".
4. Endpoint chỉ có từ tĩnh: vẫn tạo candidate và chạy, kể cả fuzz; nếu hook được đăng ký về sau thì bắt được.
5. Param tĩnh luôn có trong config: v0, mọi version con, final config đã export.
   **Không thấp hơn PHUZZ cũ (thêm 2026-12-21):** param tĩnh PHUZZ cũ fuzz thì giữ vai trò fuzz ở mọi version (trừ nonce đã fixed ở version cha, vì override cho qua mọi giá trị). Hook tĩnh không có final config của run thì config PHUZZ cũ của nó được copy nguyên byte vào `fallback-configs/`, ghi ở `final-config-summary.json` → `static_fallback` kèm lý do (`terminal_reason`, `NOT_STARTED` hoặc `NOT_RUN`). Config dự phòng không vào `final-configs/`, không tính là run chứng minh được, và không làm tăng `hook_recall` khi so sánh.
6. Báo cáo ghi mỗi param tĩnh ở mức khẳng định nó đạt được (mục 7). Config không chứa dấu này.
7. Chế độ thực nghiệm thu cùng một bộ bằng chứng cho **mọi nhánh** so sánh, và tự ghi run có hợp lệ không (mục 9–10).

## Không làm

- Không viết lại vòng online-linked, trừ các chỗ ghi trong Thiết kế.
- Không mở rộng phân tích tĩnh PHUZZ ra REST, `admin-post`, `admin_action`.
- Không bỏ stage `STATIC_BRANCH` hay `static-params.json`.
- Không đổi cách DHRM nhận hook đăng ký bên trong callback khác.
- Không chứng minh quan hệ nhân quả (xem mức khẳng định ở mục Thuật ngữ).

## Phản mục tiêu

- Một param tĩnh mất khỏi config ở bất kỳ version nào.
- Cùng một endpoint, cùng handler, thành hai candidate.
- Báo cáo ghi `reached` mà không có file trace của đúng handler.
- Báo cáo hoặc luận văn dùng mức khẳng định cao hơn bằng chứng cho phép.
- File Pha 1 ghi ra chứa dữ liệu nhạy cảm chưa che (mục 8).
- So sánh hai run không cùng điều kiện (mục 9), hoặc dùng số liệu của run `invalid`.
- Một candidate có ở nhánh baseline mà không có mặt trong hàng đợi của nhánh có phân tích tĩnh.
- Quy cho phân tích tĩnh một mức cải thiện đến từ thay đổi khác (mục 10).

## Các cách đã cân nhắc

| Cách | Được | Mất | Chọn |
| --- | --- | --- | --- |
| A. Config PHUZZ tĩnh làm v0, param tĩnh giữ nguyên, Zend chỉ đánh dấu | Đúng Pha 1; fuzz param ngay từ v0; đo được param có được đi vào khi fuzz | Config có thể chứa param handler không đọc (WPForms) | **Người dùng chọn** (2026-12-18) |
| B. Param tĩnh chỉ vào config khi Zend xác nhận | Config sạch | Trái Pha 1 | Không |
| C. Bỏ param `not_observed` khỏi config | Config sạch | Không đo được câu hỏi nghiên cứu | Không |

## Thiết kế

### 1. Các tuỳ chọn

| Tuỳ chọn | Mặc định | Bật thì |
| --- | --- | --- |
| `ONLINE_AGT_ALL_GATEWAYS` (`-OnlineAgtAllGateways`) | `0` | Mục 3: AGT ghé đủ 10 gateway |
| `ONLINE_STATIC_PRIMARY` (`-OnlineStaticPrimary`) | `0` | Mục 2, 4–7: phân tích tĩnh làm nguồn chính. Cũng bật `ONLINE_STATIC_PARAMS`. |
| `ONLINE_EXPERIMENT` (`-OnlineExperiment`) | `0` | Mục 7 (phần thu bằng chứng), 8, 9, 10: reset môi trường, seed, thu trace worker, đánh giá validity, và ghi `evaluation.json` **cho mọi nhánh**, kể cả khi hai tuỳ chọn trên tắt |

- Cả ba tắt: run giống hệt hiện nay, kể cả `static-params.json` schema 1.
- *Quyết định của tôi:* tách AGT khỏi phân tích tĩnh để thực nghiệm đo được riêng từng phần (mục 10). Phần đo lường dùng chung cho mọi nhánh, nên cách đo không khác nhau giữa các nhánh.

### 2. Phân tích tĩnh chạy ở đầu run

- Khi `ONLINE_STATIC_PRIMARY=1`, `New-PhuzzOldConfigs` chạy bất kể `ONLINE_COMPARE_PROMPT`.
- Nếu lỗi: run vẫn chạy chỉ với AGT+DHRM, và ghi `STATIC_PRIMARY_UNAVAILABLE: <lý do>` vào log và `batch-state.json`. Run này `invalid` cho thực nghiệm (mục 9).

Đọc mỗi config tĩnh thành một mục:

- **Hook:** `fuzzer-config.<x>.json` hoặc `fuzzer-config.<x>.<n>.json` (bỏ `.<n>`) cho `wp_ajax_<x>`. Priv và nopriv là hai hook riêng.
- **Nhiều file cho cùng một hook:** lấy hợp các param; method là POST nếu có file nào là POST; ghi mọi tên hàm.
- **URL, method, param tĩnh:** từ `target`, `methods`, `query_params`, `body_params`, `cookies`, bỏ `action`. Nguồn gốc method là `inferred`.
- **Tên hàm PHUZZ cho là handler:** sửa `phuzz_generate` để giữ tên thư mục `hook_func` (`vendor/01-analyze-plugin.py:330`).

### 3. AGT đủ 10 gateway

Khi `ONLINE_AGT_ALL_GATEWAYS=1`, thay hai lời gọi `Invoke-ZendRestRouteBootstrap` và `Invoke-ZendAdminAjaxBootstrap` (`scripts/wordpress/run-wordpress-phuzz.ps1:971-972`) bằng 10 request của `default_probes()`:

- Giữ nguyên container bootstrap và `wordpress/bootstrap-generated` (dùng ở `select_v0`, `gate_runner.py:541-543`). Giữ bước riêng cho `hp-ap`, `learnpress`.
- `admin-ajax`: cách hiện nay (POST, không theo chuyển hướng, thử lại tối đa 6 lần).
- `wp-admin/index.php`, `wp-admin/admin.php`: gửi khi đã đăng nhập bằng tài khoản replay dùng, vì request chưa đăng nhập bị chuyển sang `wp-login.php` trước `admin_init`. Việc đăng nhập là một phần của tuỳ chọn này, nên được tính cùng với phần đóng góp của AGT trong thực nghiệm.
- Gateway lỗi không làm dừng run. `agt-report.json` ghi status, có chuyển hướng không, số hook mới; không ghi cookie hay header.
- Chưa kiểm: request không có `X-Fuzzer-Covid` có vào `total_coverage.json` không. Builder kiểm cho cả 10 gateway.

### 4. Gộp hai nguồn thành candidate

Gộp trước khi `campaign.py` đọc `suggested_seeds`. "DHRM thấy đăng ký" tính theo registry callback, không theo `suggested_seeds`.

| Có ở tĩnh | DHRM thấy đăng ký | Kết quả |
| --- | --- | --- |
| Có | Có, endpoint trùng | Một candidate cho mỗi handler. v0 lấy method và param tĩnh, handler từ DHRM. Nguồn: `static+runtime`. |
| Có | Có, method khác nhau và đều không phải `default` | Hai endpoint, `static` và `runtime` |
| Không | Có | Config init GET (`default`) như hiện nay. Nguồn: `runtime`. |
| Có | Không | Nguồn: `static`, xem mục 5 |

- `discovery_source` đi theo state tới báo cáo và `evaluation.json`.
- Hook có nhiều handler: ghép mục tĩnh vào từng candidate. Trùng `_candidate_identity` thì giữ một.
- Param trùng tên (cùng chỗ): giữ dòng runtime (nonce đã mint, `nonce_action`). Param đó vẫn là param tĩnh.
- Không mất hook:
  - Hàng đợi không bị cắt cho tới 128.
  - Tiêu chí là mọi candidate của nhánh baseline phải có mặt trong hàng đợi của nhánh có phân tích tĩnh; kiểm ngay sau bước gộp.
  - Vượt 128: ghi `CANDIDATE_CAP_EXCEEDED` kèm danh sách bị bỏ. Run `invalid`.
- Thứ tự: candidate `static` chạy sau mọi candidate khác.
- `config_comparison/identity.py:48` gộp priv và nopriv. Ngoài phạm vi; ghi lại để dọn sau.

### 5. Endpoint chỉ có từ tĩnh

- Tạo candidate với v0 từ tĩnh, chưa có `callback_id`. Worker vẫn chạy v0 dù replay không chạm handler, với ngân sách riêng bằng `max_seconds` của một version.
- Sau mỗi request: nếu DHRM có callback cho đúng tên hook này thì
  - ghi `registered_during_run` (request, version, giai đoạn);
  - dừng worker, gộp handler vào registry, đồng bộ sang `web`, chạy lại gate;
  - lần đọc chỉ tính từ các request sau khi đồng bộ.
- Không bao giờ đăng ký: kết thúc `STATIC_HOOK_NOT_REGISTERED`, ghi `never_registered`.

### 6. Param tĩnh luôn ở trong config

- v0 của candidate `static`/`static+runtime` chứa mọi param tĩnh (giữ `value` `fuzz`, trừ khi trùng tên ở mục 4).
- Mọi version con kế thừa. Không bước nào được bỏ chúng: dựng version con, chọn version, `_covers_version`, publish `seeds`. Builder đọc `coordinator.py` và `export.py`, rồi viết test chốt điều này.
- Config không có trường mới.

### 7. Bằng chứng và báo cáo

**Thu bằng chứng** (khi `ONLINE_EXPERIMENT=1` hoặc `ONLINE_STATIC_PRIMARY=1`):

- Đọc trace Zend của mọi request của candidate, kể cả worker (`/shared/opcode-events`, gắn version qua `legacy_run_id`). Đọc khi mỗi worker dừng, trước khi dọn artifact. Không phụ thuộc `-OnlineKeepRuntimeArtifacts`.
- Từ đó ghi, cho mỗi candidate: có được thực thi không; mỗi param trong config có được quan sát không (mục Thuật ngữ).

**`reached`** nghĩa là có event đọc (`read`, `isset`, `empty`), với `source` GET/POST/REQUEST (hoặc COOKIE cho param cookie), `path[0]` là tên param, `callback_context.root_callback` là đúng handler (quy tắc `_attributed_to`). Event so sánh không tính.

**`static-params.json` schema 2** (khi `ONLINE_STATIC_PRIMARY=1`), cho mỗi candidate `static`/`static+runtime`:

- `discovery_source`; `registration` (`registered_at_start`, `registered_during_run`, `never_registered`); handler (từ DHRM, hoặc tên hàm PHUZZ);
- `static_params`: mỗi param tĩnh có:
  - `reach`: `reached` hoặc `not_observed`;
  - `first_reached`: giai đoạn (`replay`/`probe`/`fuzz`), version, `request_id`, file trace, dòng;
  - `contribution_check`.
- `regex_reads`: tên đọc regex, giữ trạng thái schema 1 và thêm `reach`. Không tính vào chỉ số của param tĩnh.
- `other_params`: param có trong final config mà không phải param tĩnh, mỗi param có `param_origin`.

Ngoài danh sách candidate, schema 2 còn có:

- `runtime_endpoints`: mỗi endpoint `runtime` một dòng, kèm nhóm khác biệt và danh sách handler; `null` khi phân tích tĩnh không hoàn tất;
- `summary`: các con số theo đơn vị endpoint, kèm số candidate.

**`contribution_check`** (chỉ khi `first_reached.phase = fuzz`, tối đa 20 lần mỗi run, chạy trên cùng version sau khi worker dừng):

1. Gửi lại đúng request fuzz đó.
2. Gửi baseline: cùng request, mọi param lấy giá trị của config version đó.
3. Gửi lại request fuzz lần nữa.

| Kết quả | Khi | Mức khẳng định |
| --- | --- | --- |
| `contribution_evidence` | Lần 1 và 3 thấy event đọc, lần 2 không thấy | 3: có bằng chứng đóng góp của các giá trị đã đổi |
| `reproduced_baseline_also` | Lần 1 hoặc 3 thấy, lần 2 cũng thấy | 2: đã tái hiện; giá trị fuzz không phải điều kiện cần |
| `reproduced_unstable` | Chỉ một trong hai lần 1 và 3 thấy | 1: kết quả phụ thuộc trạng thái |
| `not_reproduced` | Lần 1 và 3 đều không thấy | 1: chỉ quan sát một lần |
| `not_run` | Vượt 20 lần, hoặc không có request artifact | 1 |

- Báo cáo ghi **tên** các param có giá trị khác giữa request fuzz và baseline. Khi nhiều param cùng khác, bằng chứng thuộc về **cả nhóm** đó, không quy cho riêng param nào.
- Thứ tự fuzz, baseline, fuzz giảm ảnh hưởng của trạng thái do request trước để lại, nhưng không loại hết.

**Tương thích:** khi `ONLINE_STATIC_PRIMARY=0` vẫn ghi schema 1. `regex_reads` giữ nghĩa của schema 1. Số liệu trước 2026-12-18 không có `reach` hay `contribution_check`, nên chỉ dùng làm bối cảnh.

### 8. Bảo vệ dữ liệu

**Phạm vi:** mọi file mà Pha 1 hoặc chế độ thực nghiệm **ghi ra hoặc chép ra**: `static-params.json`, `agt-report.json`, `evaluation.json`, `batch-state.json` (phần mới), bằng chứng chép từ trace hoặc request artifact, và log của các bước mới. Log và artifact sẵn có của fuzzer và Docker **nằm ngoài phạm vi**; ghi vào phần các yếu tố đe doạ.

- **Param nhạy cảm:** tên chứa (không phân biệt hoa thường) `pass`, `pwd`, `nonce`, `token`, `secret`, `key`, `auth`, `cookie`, `session`, `email`, `card`, cộng mọi param cookie và mọi header `Cookie`/`Authorization`.
- Giá trị của param nhạy cảm, header và cookie được thay bằng `"<redacted>"`. **Không** ghi độ dài hay hash, vì chúng vẫn lộ thông tin về giá trị gốc.
- Giá trị của param khác chỉ ghi nếu là literal có trong code plugin (ví dụ `request=use_license`). Còn lại cũng ghi `"<redacted>"`.
- **Bằng chứng chép ra là bản đã che.** Trace Zend và request artifact được che **ngay khi chép**, theo các quy tắc trên. File gốc chỉ nằm trong tmpfs của container và bị xoá khi run kết thúc (`-OnlineKeepRuntimeArtifacts 0` trong thực nghiệm).
- `.gitignore` **không** phải biện pháp bảo vệ. Nó chỉ tránh commit nhầm.
- Dữ liệu là của môi trường thử nghiệm cục bộ: tài khoản WordPress và giá trị fuzz đều tự sinh. Rủi ro thực tế thấp, nhưng quy tắc vẫn áp dụng để phụ lục luận văn dùng được ngay.
- Thời hạn lưu: theo cách dọn output hiện có. **Cần người dùng xác nhận** có yêu cầu riêng không.
- Test: request có `pass=secret123` và một nonce thì cả hai giá trị không được xuất hiện trong bất kỳ file nào thuộc phạm vi trên.

### 9. Run hợp lệ và cặp so sánh được

Hai khái niệm tách riêng.

**Run hợp lệ** (`experiment.validity` trong `batch-state.json`: `valid` hoặc `invalid`, kèm `invalid_reasons`). Chỉ xét **chính run đó**:

| Lý do `invalid` | Cách phát hiện |
| --- | --- |
| `STATIC_PRIMARY_UNAVAILABLE` | mục 2 (chỉ khi tuỳ chọn bật) |
| `CANDIDATE_CAP_EXCEEDED` | mục 4 |
| `DISK_FULL` | `No space left on device` trong log PHP, hoặc tmpfs trên 95% ở đầu hay cuối run |
| `REPLAY_INFRA_FAILURE` | `V0_REPLAY_NO_ARTIFACT` hoặc `V0_REPLAY_PROCESS_FAILED` trên 20% candidate |
| `WORKER_START_FAILURE` | Có `CHILD_WORKER_START_FAILED` |
| `PARALLEL_CLEANUP_FAILURE` | Có candidate kết thúc `PARALLEL_CLEANUP_PENDING`: dọn node song song không xong (ví dụ Docker lỗi), campaign dừng khi còn candidate chưa chạy (thêm 2026-12-21 sau run thật Cookie Notice) |
| `AGT_GATEWAY_FAILURE` | Gateway 5xx hoặc timeout (chỉ khi `ONLINE_AGT_ALL_GATEWAYS=1`) |
| `ENVIRONMENT_NOT_RESET` | Không reset DB hoặc tmpfs trước run |

**Cặp so sánh được:** hai run hợp lệ và có cùng:

- hash ZIP;
- commit code;
- `ONLINE_EXPERIMENT=1`;
- **cấu hình ngân sách**: `max_seconds`, `max_versions`, `ONLINE_CAMPAIGN_TIMEOUT_SECONDS`, số node, `ONLINE_PARALLEL`. Ngân sách là **một giá trị cố định cho mỗi plugin**, dùng cho mọi nhánh, không tính theo số candidate.

Hai run chỉ được khác nhau ở hai tuỳ chọn của nhánh (`ONLINE_AGT_ALL_GATEWAYS`, `ONLINE_STATIC_PRIMARY`) và ở seed.

- Script đánh giá kiểm điều kiện này trước khi so sánh, và từ chối cặp không đạt.
- Một run có thể hợp lệ mà vẫn không so được với một run khác.
- Ngưỡng 20% là *quyết định của tôi*.

### 10. Phương pháp thực nghiệm

**Ba nhánh**, mỗi nhánh khác nhánh trước đúng một thay đổi:

| Nhánh | `ONLINE_AGT_ALL_GATEWAYS` | `ONLINE_STATIC_PRIMARY` | Vai trò |
| --- | :---: | :---: | --- |
| A. Baseline | 0 | 0 | Như hiện nay |
| B. AGT đủ | 1 | 0 | A + AGT 10 gateway (gồm đăng nhập `wp-admin`) |
| C. Pha 1 | 1 | 1 | B + phân tích tĩnh làm nguồn chính |

- B so với A đo phần đóng góp của AGT. C so với B đo phần đóng góp của phân tích tĩnh. C so với A đo hiệu quả tổng thể của Pha 1.
- Mọi nhánh chạy với `ONLINE_EXPERIMENT=1`, nên **cùng một bộ đo**: `evaluation.json` tính từ request artifact và trace Zend theo cùng code. Schema 2 của `static-params.json` chỉ có ở C và chỉ dùng cho RQ2.
- Những gì thay đổi **đi kèm** phân tích tĩnh (thứ tự candidate `static`, ngân sách riêng của nó, quy tắc ghép param) là một phần của "phân tích tĩnh làm nguồn chính". Luận văn nêu rõ chúng thuộc phần đóng góp C − B, không tách riêng được.

**Câu hỏi nghiên cứu:**

- **RQ1a:** So với B, C có làm tăng số endpoint **được thực thi** và số param **được quan sát** không, và có giữ được mọi endpoint của B không?
- **RQ1b:** So với A, B có làm tăng số endpoint được thực thi không?
- **RQ2:** Trong các param tĩnh của C chưa được quan sát ở replay và probe, có bao nhiêu được quan sát trong lúc fuzz, và bao nhiêu trong số đó có `contribution_evidence`?

**Giả thuyết** (mỗi plugin, xét trên các cặp so sánh được):

- **H1a** (C so với B):
  - số endpoint được thực thi của C ≥ B ở đa số cặp;
  - số param được quan sát của C ≥ B ở đa số cặp;
  - giữ endpoint 100% ở **mọi** cặp.
- **H1b** (B so với A): số endpoint được thực thi của B ≥ A ở đa số cặp.
- **H2** (chỉ nhánh C): có ít nhất một param tĩnh đạt `contribution_evidence` ở đa số lần lặp.

**Chỉ số** (tử số / mẫu số; mỗi run tính riêng, báo cáo min / trung vị / max qua N lần):

| Chỉ số | Định nghĩa | Vai trò |
| --- | --- | --- |
| Endpoint được thực thi | Số endpoint được thực thi (mục Thuật ngữ), ghi kèm số candidate được thực thi | **Chính** (RQ1) |
| Param được quan sát | Số cặp (endpoint, param) `reached`, trên mọi param của mọi final config | **Chính** (RQ1a) |
| Tỉ lệ quan sát | Param được quan sát / param trong final config | **Chính**. Bắt được trường hợp config phình to mà số quan sát giảm. |
| Giữ endpoint | Candidate của B có mặt trong hàng đợi C / candidate của B. Đếm theo candidate vì chặt hơn: giữ đủ candidate thì giữ đủ endpoint. | Ràng buộc, phải 100% |
| Endpoint trong hàng đợi, param trong final config | Số đã lên kế hoạch hoặc đã cấu hình (endpoint ghi kèm số candidate; param chia theo param tĩnh và `param_origin`) | Phụ: không dùng để kết luận |
| Phần khác biệt (C) | `not_in_static_output`, `beyond_static_scope`, `added_by_runtime`, theo endpoint, kèm số candidate; `null` khi phân tích tĩnh không hoàn tất | Mô tả. Báo cáo trình bày riêng hai nhóm; `added_by_runtime` là tổng số endpoint ghi nhận thêm và không được dùng để kết luận số hook PHUZZ tĩnh bỏ sót. |
| Chạy xong | Candidate có trạng thái kết thúc / candidate trong hàng đợi | Kiểm ngân sách đủ |
| Theo giai đoạn (C) | `reached` theo `first_reached.phase` / `reached` | RQ2 |
| Bằng chứng đóng góp (C) | `contribution_evidence` / số `first_reached.phase = fuzz` (ghi riêng `not_run`) | RQ2 |
| Ổn định | Với mỗi param: số lần `reached` / N | RQ2, H2 |
| Chi phí | Thời gian, số version, số probe, số request | Mô tả |

**Đối tượng:** Cookie Notice 2.4.8, Happy Addons 3.50.0, WPForms (PHUZZ đọc nhầm hàm). ZIP cố định, ghi hash.

**Điều kiện chạy** (ghi vào `run_conditions`):

- Reset DB và tmpfs trước mỗi run; `-OnlineKeepRuntimeArtifacts 0`. Sao lưu DB trước mỗi lần reset, ngoài repo, chỉ user hiện tại đọc được. Bản hợp lệ đầu tiên của project là bản gốc, không bao giờ bị xoá tự động. Chỉ reset khi bản gốc đã được xác nhận là dump hoàn chỉnh của đúng database và compose project này (plan, Task 13).
- Ngân sách cố định cho mỗi plugin, chọn từ **một run thử của nhánh C** (nhánh có nhiều candidate nhất): `ONLINE_CAMPAIGN_TIMEOUT_SECONDS` bằng 1,5 lần thời gian run thử, làm tròn lên 10 phút. Run thử không tính vào kết quả.
- `FUZZER_SEED` cho mỗi worker = seed của run + chỉ số candidate. Ghi seed vào state. Cần sửa `worker.py`.
- Ghi commit, hash ZIP và cấu hình ngân sách.

**Lặp lại:** N = 3 bộ ba (A, B, C) mỗi plugin. Thứ tự đổi vòng: A-B-C, rồi B-C-A, rồi C-A-B. Đây là **thực nghiệm thăm dò**, chỉ báo cáo thống kê mô tả.

- Thời gian ước tính: khoảng 3 × 3 × (24 + 38 + WPForms) phút, tức hơn 9 giờ, chưa tính run thử.

**Các yếu tố đe doạ tính hợp lệ:**

- *Nội tại:*
  - Trạng thái plugin (option, transient) do request trước để lại có thể làm một lần đọc xảy ra. Thứ tự fuzz, baseline, fuzz chỉ giảm được ảnh hưởng này. Vì vậy spec dừng ở mức "có bằng chứng đóng góp", không khẳng định nhân quả.
  - Khi nhiều param cùng khác giữa request fuzz và baseline, bằng chứng thuộc về cả nhóm, không thuộc về từng param.
  - Zend chỉ gán lần đọc cho handler đã có trong registry, nên có thể bỏ sót.
  - Phần đóng góp C − B gồm cả các quy tắc đi kèm phân tích tĩnh (mục 10, ba nhánh).
- *Cấu trúc:* `reached` đo việc **đọc** param, không đo ảnh hưởng của param; `not_observed` không có nghĩa là không thể chạy tới; method `inferred` chưa được kiểm khi chạy.
- *Bên ngoài:* chỉ 3 plugin; chỉ AJAX có phân tích tĩnh; phụ thuộc chất lượng của PHUZZ.
- *Kết luận:* N = 3, chỉ thống kê mô tả, không kiểm định thống kê.
- *Dữ liệu:* log và artifact sẵn có ngoài phạm vi mục 8 có thể chứa giá trị chưa che.

### 11. Những chỗ phải sửa (để lập kế hoạch)

| Chỗ | Thay đổi |
| --- | --- |
| `phuzz.ps1`, `phuzz.env`, `scripts/wordpress/read-phuzz-env.ps1`, `scripts/wordpress/run-wordpress-phuzz.ps1`, `scripts/wordpress/invoke-online-linked.ps1` | Ba tuỳ chọn; phân tích tĩnh; AGT 10 gateway; reset môi trường |
| `config_comparison/phuzz_generate.py` | Giữ tên hàm handler |
| Mới: `online_linked/static_primary.py` (tên do builder chọn) | Đọc config tĩnh, gộp endpoint, `discovery_source`, kiểm không mất hook và cap |
| Mới: module đánh giá (ví dụ `online_linked/evaluation.py`) | Thu trace worker; `evaluation.json`; validity; kiểm cặp so sánh được; tính chỉ số |
| `online_linked/coordination/campaign.py` | Gọi bước gộp; các mã lỗi mới; `experiment` |
| `coordinator.py`, gate, `worker.py` | Luồng candidate `static`; giữ param tĩnh; `FUZZER_SEED`; `contribution_check` |
| `online_linked/export.py` | Không bỏ param tĩnh |
| `online_linked/static_params.py` | Schema 2; che dữ liệu |
| `discovery/wordpress/bootstrap_probe_runner.py` | `agt-report.json` |
| `plugin-test-checklist.md` | Theo AGENTS.md |

## Kiểm chứng bằng test tự động

- Ba tuỳ chọn tắt: hành vi và schema 1 giữ nguyên (các test hiện có vẫn qua). Bật từng tuỳ chọn riêng thì chỉ phần của tuỳ chọn đó thay đổi.
- So khớp endpoint:
  - `inferred` POST + `default` GET → một candidate, method POST;
  - hai method không phải `default` mà khác nhau → hai endpoint;
  - priv và nopriv tách riêng;
  - `.2.json` gộp vào cùng hook;
  - param cookie được giữ;
  - nonce runtime được giữ;
  - hook có trong registry mà không có trong `suggested_seeds` vẫn là `static+runtime`.
- Không mất hook; vượt 128 thì `CANDIDATE_CAP_EXCEEDED`.
- Param tĩnh còn nguyên ở mọi version và trong final config.
- Candidate `static`: ngân sách riêng; đăng ký giữa chừng thì chuyển luồng; không đăng ký thì `STATIC_HOOK_NOT_REGISTERED`.
- Bằng chứng:
  - `reached` chỉ khi có event đọc của đúng handler;
  - endpoint được thực thi tính được từ trace của worker;
  - `contribution_check` ra đủ năm kết quả.
- Che dữ liệu: test ở mục 8, chạy trên mọi file thuộc phạm vi, kể cả bằng chứng chép ra.
- Validity: mỗi lý do ở mục 9 làm run `invalid`. Cặp khác cấu hình ngân sách bị từ chối so sánh, nhưng từng run vẫn `valid`.

## Rủi ro

- **Thời gian:** ba nhánh × N = 3 × ba plugin là hơn 9 giờ chạy.
- **Config có param sai** (WPForms): người dùng chấp nhận; chỉ số "tỉ lệ quan sát" cho thấy rõ.
- **`wp-admin` khi đã đăng nhập** có thể ghi option; reset DB giữa các run giới hạn ảnh hưởng.
- **I/O khi đọc trace worker** (khoảng 11.000 file mỗi run): đọc theo từng worker.

## Để builder quyết

- Cách lấy cookie đăng nhập; cách reset DB và tmpfs; nơi lưu bằng chứng đã che.
- Tên module và tên trường trong state, trừ các tên spec đã ghi: `discovery_source`, `reach`, `not_observed`, `first_reached`, `contribution_check` và năm giá trị của nó, `registration`, `experiment`, `evaluation.json`, `agt-report.json`, các mã `STATIC_HOOK_NOT_REGISTERED`, `STATIC_PRIMARY_UNAVAILABLE`, `CANDIDATE_CAP_EXCEEDED` và các lý do `invalid` ở mục 9.

## Quyết định đã chốt

Người dùng chốt (2026-12-18):

- Phân tích tĩnh PHUZZ là nguồn chính, AGT+DHRM bổ trợ.
- Làm tiếp trên phần gợi ý param tĩnh.
- Param tĩnh luôn ở trong config.
- Dấu chỉ nằm trong báo cáo; config chỉ chứa thông tin cần thiết.
- Endpoint chỉ có từ tĩnh vẫn được tạo candidate và chạy, kể cả fuzz.

Quyết định của tôi, người dùng kiểm khi đọc:

1. Ba tuỳ chọn tách riêng, đều mặc định tắt.
2. Chỉ thay hai lời gọi bootstrap; giữ container bootstrap và gate.
3. Param trùng tên thì giữ dòng runtime; param cookie được giữ.
4. Candidate `static` chạy sau cùng, ngân sách worker bằng `max_seconds` của một version.
5. Quy tắc che dữ liệu ở mục 8 (`"<redacted>"`, không ghi độ dài hay hash).
6. Ngưỡng 20% ở mục 9; ngân sách bằng 1,5 lần run thử của nhánh C.
7. Tối đa 20 lần `contribution_check` mỗi run.
8. Xét đa số lần lặp cho H1 và H2.

## Cần người dùng xác nhận trước khi duyệt

1. **Ba nhánh A, B, C** (mục 10): cô lập được phần đóng góp của phân tích tĩnh, nhưng tốn hơn 9 giờ thay vì hơn 6 giờ.
2. **Phạm vi của phần "đóng góp"** (mục 7, 10): giữ `contribution_check` ở mức nhẹ (tối đa 20 lần × 3 request mỗi run) và không khẳng định nhân quả. Nếu thầy hướng dẫn không yêu cầu, có thể bỏ hẳn `contribution_check`, và RQ2 dừng ở mức "quan sát theo giai đoạn".
3. **Định nghĩa endpoint** (mục Thuật ngữ): GET của config init là `default`, nên khớp với method `inferred` của phân tích tĩnh. Nên được nhóm hoặc thầy xác nhận.
4. **RQ và giả thuyết** (mục 10) có đúng điều bạn muốn chứng minh không.
5. **Thời hạn lưu bằng chứng** (mục 8).

## Đã sửa theo review

**Vòng 1 (2026-12-18):**

| Điểm | Sửa ở |
| --- | --- |
| 🔴 Định nghĩa endpoint | Thuật ngữ, mục 4 |
| 🔴 Hai định nghĩa param tĩnh | Thuật ngữ; `static_params` tách khỏi `regex_reads` |
| 🔴 Quan sát và nhân quả | Mức khẳng định; mục 7 |
| 🟠 Giới hạn số lượng và "không mất hook" | Mục 4 |
| 🟠 Run hoàn thành và hợp lệ | Mục 9 |
| 🟠 Dữ liệu nhạy cảm | Mục 8 |
| 🟡 Schema 1 và 2 | Mục 7, phần Tương thích |
| 🟡 Thiết kế thực nghiệm | Mục 10 |

**Vòng 2 (2026-12-18):**

| Điểm | Sửa ở |
| --- | --- |
| 🔴 RQ1 gộp nhiều thay đổi | Mục 1: tách `ONLINE_AGT_ALL_GATEWAYS` và `ONLINE_EXPERIMENT`. Mục 10: ba nhánh A, B, C; cùng một bộ đo cho mọi nhánh; phần đi kèm phân tích tĩnh nêu rõ là thuộc C − B. |
| 🔴 `confirmed` khẳng định quá mức | Thuật ngữ: bốn mức khẳng định, không dùng "nhân quả". Mục 7: `contribution_check` với năm kết quả; nhiều param cùng khác thì quy cho cả nhóm. |
| 🟠 RQ1 và H1 đo khác nhau | Mục 10: chỉ số chính là endpoint được thực thi, param được quan sát, tỉ lệ quan sát; số trong hàng đợi và trong config chỉ là chỉ số phụ. |
| 🟠 Method "quan sát được" | Thuật ngữ: `inferred` / `declared` / `observed` / `default`. |
| 🟠 Ngân sách và validity mâu thuẫn | Mục 9: tách "run hợp lệ" với "cặp so sánh được". Mục 10: ngân sách cố định cho mỗi plugin, lấy từ run thử. |
| 🟠 Phạm vi bảo vệ dữ liệu | Mục 8: phạm vi là mọi file Pha 1 ghi hoặc chép ra; che ngay khi chép; không ghi độ dài hay hash; `.gitignore` không phải biện pháp bảo vệ. |
| 🟡 H2 phụ thuộc N | Mục 10: xét đa số lần lặp cho cả H1 và H2. |
| Phạm vi luận văn | "Cần người dùng xác nhận", điểm 2: giữ phần đóng góp ở mức nhẹ, hoặc bỏ. |
