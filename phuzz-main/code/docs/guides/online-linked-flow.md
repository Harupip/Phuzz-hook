# Luồng online của HookPhuzz

Cập nhật **2026-11-17** cho Parallel, theo code trên `feature/single-callback-baseline` tại `39ec0808` và các thay đổi đang có trong working tree. Các số liệu kiểm chứng có ngày bên dưới thuộc các lượt chạy lịch sử. Xem [kiến trúc/source map](../reference/architecture.md) và [báo cáo kiểm chứng baseline 2026-11-02](../reports/2026-11-02-callback-baseline-verification.md).

Kế hoạch bổ sung: [Online-linked completion](../../../../docs/superpowers/plans/2026-09-06-online-linked-completion.md). Những phần ghi “còn thiếu” bên dưới là công việc tương lai, không phải tính năng đã hoạt động.

## 1. Workflow được hỗ trợ

`online-linked` là workflow WordPress mặc định. CLI hỗ trợ workflow này, còn các thư viện generated replay/Zend phục vụ các bước nội bộ.

Các đường dẫn source bên dưới tính từ `phuzz-main/code`.

### Method trong Zend runtime discovery

**Zend runtime discovery mặc định probe GET khi chưa có bằng chứng method; chuyển sang POST khi có bằng chứng runtime phù hợp.**

- AJAX chưa biết method dùng GET với `action` trong query; provenance là `bootstrap_probe`, chưa phải `runtime_observed`.
- Method runtime tương quan hoặc REST route đã biết được giữ nguyên. `$_GET` xác định query, `$_POST` xác định form body; nguồn param không ghi đè method runtime.
- Zend thấy key POST còn thiếu trong request thì tạo probe POST riêng. Nếu GET chưa thấy param, thử một probe POST không thêm key giả; các probe tiếp theo vẫn chịu giới hạn số lần và ngân sách hiện có.
- Probe chỉ là replay-only. Key phải có trong request và được Zend ghi nhận ở đúng callback, request ID, run ID và method; config con còn phải qua callback baseline trước khi publish/fuzz.
- Khi đổi method, chỉ nhận param được xác minh lại trên method mới. Không sửa artifact/config cũ hoặc dùng replay GET để chứng minh config POST.

## 2. Luồng đang được nối trong code

```mermaid
flowchart TD
    A[Docker, plugin, instrumentation, run ID] --> B[Bootstrap WordPress và REST]
    B --> C[Snapshot seed và callback registry]
    C --> D[Chọn candidate tiếp theo]
    D --> E[Tạo v0 và kiểm tra cấu trúc]
    E --> F{Replay và provenance gate đạt?}
    F -->|fuzzing_ready + baseline| G[Chạy PHUZZ v0]
    F -->|replay_only hợp lệ| H[Chạy v0 replay-only]
    G --> I[Ghép request và Zend evidence]
    H --> I
    I --> J{Tham số Zend mới hợp lệ?}
    J -->|Có| K[Gom mọi tham số của trace vào một config con bất biến]
    K --> P[Pause parent tại ranh giới request, chờ ACK đúng token]
    P --> M[Một replay parameter_replay_v1 trong parent]
    M -->|Đạt + có field fuzzable mới| L[Dừng parent thành công]
    L -->|Còn ngân sách| G2[Worker con: seed đã xác minh, lượt ưu tiên, rồi queue thường]
    G2 --> I
    M -->|Trượt| R[Ghi lỗi trên child, resume parent, tiếp tục polling]
    J -->|Không| N[Tiếp tục quan sát trong ngân sách]
    N --> I
    I -->|Runtime registration A→B| X[Classify B + identity dedupe]
    X -->|HTTP metadata + replayable method| Y[Queue B with lineage]
    X -->|Internal, ambiguous, setup missing| Z[Blocked with evidence]
    Y --> D
```

Sơ đồ mô tả Discovery với một worker. Khi bật Parallel, coordinator có thêm [vòng chạy song song](#giai-đoạn-fuzz-song-song-n-node-opt-in-2026-11-13) sau cửa sổ yên lặng. Mỗi worker dùng config bất biến của version đang chạy.

## 3. Đối chiếu mục tiêu 10 bước

| Bước | Mục tiêu | Hiện trạng code và giới hạn |
| --- | --- | --- |
| 1 | Khởi tạo Docker, plugin, instrumentation và run ID | Có trong wrapper. HTTP 200 và bật biến môi trường chưa chứng minh Zend/UOPZ đã tạo evidence hợp lệ. |
| 2 | Truy cập entrypoint, thu hook/route đăng ký trong runtime | Có bootstrap và hook đăng ký runtime; online-linked đọc registration trong request artifact, xác minh parent/request ID, cập nhật registry và queue HTTP child. Internal/ambiguous registrations vẫn blocked. |
| 3 | Request khởi đầu đúng endpoint, method, auth | Có chuyển seed thành request/config và các gate. Chưa tự chuẩn bị đầy đủ auth, nonce, dữ liệu ứng dụng cho mọi plugin; replay probe không đồng nghĩa đã xác minh method/ngữ cảnh. |
| 4 | Replay tìm tham số đúng callback, nguồn input | Có ghép exact request ID/run ID/plugin và convergence kiểm tra provenance. Raw direct-argument read giữ provenance từ root `FETCH_FUNC_ARG`; direct `read` hoặc guard `isset`/`empty` có key trong request bucket đều có thể được nhận. |
| 5 | Tạo, kiểm chứng config đầu; xử lý chưa có tham số | Có `replay_only` và `fuzzing_ready`; v0 phải qua replay callback/provenance baseline trước khi fuzz. Seed không có tham số chỉ chạy probe/replay bounded hoặc ghi blocked. |
| 6 | Chạy PHUZZ khi config đủ điều kiện | Có cho candidate đang được xử lý. Worker con phải qua callback baseline và còn ngân sách. |
| 7 | Thu coverage, lỗi, tham số mới, so sánh khi fuzz | Có trong fuzzer và instrumentation; coordinator đọc cặp request/Zend. |
| 8 | CmpLog mutation đúng tham số rồi gửi lại | Có `_ingest_cmplog_hints()` → `ff_mutate()` → `ff_send_request()` → coverage/lỗi. Có test đơn vị; không mặc định mọi phép so sánh đều được hỗ trợ hoặc mọi nhánh đều tới được. |
| 9 | Tạo config khi nhánh/tham số mới, giữ giá trị mở nhánh | Với AJAX, một cặp request/Zend cập nhật config một lần với mọi tham số được gán cho callback (xem [Gom tham số theo trace AJAX](#gom-tham-số-theo-trace-ajax)); giữ evidence/value riêng cho từng parameter và map COOKIE vào bucket `cookies`. Chỉ tạo version khi tập tham số tăng; không tạo config chỉ vì coverage mới. |
| 10 | Chạy config mới; action mới quay về bước 2, tham số mới về bước 3 | Child parameter config giữ request values rồi callback baseline. Runtime HTTP registration và pending probe được queue với lineage/evidence riêng, dedupe theo context/input, candidate cap và campaign budget; internal/ambiguous child có evidence blocked. |

### Callback baseline và giá trị input

Coordinator phục hồi giá trị request bằng `_restore_request_values`, dựng config bất biến và gửi một baseline xác nhận callback trước handoff. Bản baseline giữ giá trị mở nhánh; config fuzz thay giá trị field fuzz bằng `fuzz`, giữ fixed/nonce. Không còn coherent trial, tự điều chỉnh input trước fuzz hoặc verifier Pass 2.

Admission của param vẫn cần bằng chứng runtime đúng request/run/callback/nguồn. Baseline kiểm tra identity, callback execution, HTTP/error và deadline, không yêu cầu toàn bộ param được đọc lại. Policy `callback_baseline_v1` và `baseline_evidence` ghi rõ giới hạn này. Baseline không chứng minh đã phủ hết param/nhánh hay fuzzing PASS.

Lý do gate thất bại phân biệt lỗi hạ tầng với hành vi plugin. `V0_REPLAY_PROCESS_FAILED`: container replay lỗi (`failed`/`runner_error`), ví dụ không liệt kê được artifact. `V0_REPLAY_NO_ARTIFACT`: replay không để lại artifact request nào, ví dụ tmpfs đầy hoặc Docker treo nên request không được gửi. Hai trường hợp này cần kiểm tra môi trường rồi chạy lại. Các trường hợp còn lại vẫn báo `V0_CALLBACK_NOT_REACHED`, gồm có artifact nhưng callback không chạy, runner không trả dòng kết quả, hoặc runner ném lỗi khác.

Proposal tương đương vẫn bị `NO_SEMANTIC_PROGRESS`; fixed value, endpoint, method, auth và transport khác nhau vẫn giữ riêng. CMPLOG mutation trong worker không thay đổi.

Child baseline thất bại ghi `terminal_reason` của version (`REPLAY_ARTIFACT_SAVE_FAILED`, `REPLAY_PROCESS_FAILED`, `CALLBACK_NOT_REACHED`, `CALLBACK_BASELINE_NOT_VERIFIED`, `PARAMETER_REPLAY_NOT_VERIFIED`, `REPLAY_TRANSPORT_NOT_VERIFIED`, `NO_NEW_FUZZABLE_TARGET` hoặc `VERIFIED_FIELD_NOT_IN_CONFIG`). Từ 2026-11-09, khi parent đang pause, thất bại này **không** còn kết thúc candidate: coordinator resume đúng worker cũ (cùng token, container còn chạy) và quay lại polling. `NOT_VERIFIED/CHILD_REPLAY_FAILED` chỉ còn khi không có pause (state lịch sử).

### Handoff do phát hiện param khi đang fuzz (2026-11-09)

Áp dụng khi batch đến từ worker đang fuzz (`evidence_origin = worker_poll`, giữ qua probe và replay-guard descendant). Phát hiện từ gate v0 (`v0_gate`) giữ policy `callback_baseline_v1`.

1. **Pause/ACK.** Mỗi worker có `HOOKPHUZZ_HANDOFF_KEY`. Coordinator ghi `pause.json` (token, run ID, request ID mở nhánh) qua `docker exec … python -m core.online_handoff`, rồi chờ `paused.json` đúng token. Worker chỉ ACK khi không còn request đang gửi và báo `round_id`, `allocated_energy`, `attempts_used`, cùng energy PHUZZ gốc của request mở nhánh nếu worker đã đo được coverage của nó. Thời gian chờ ACK không vượt quá phần ngân sách dành cho baseline. ACK muộn thì batch được giữ (`INSUFFICIENT_VERIFICATION_BUDGET`), worker được resume.
2. **Replay `parameter_replay_v1`.** HTTP status chỉ để chẩn đoán (302/500 vẫn có thể đạt). Mọi field mới so với parent phải có Zend read/guard đúng transport (`$_REQUEST` được tính khi resolve ra đúng transport), dưới đúng root callback, và key phải có trong đúng bucket của request. Không có event thì không tính là bằng chứng. Lỗi gửi hoặc status lệch giữa sender và artifact làm replay trượt (`REPLAY_TRANSPORT_NOT_VERIFIED`). Descendant cuối phải tự chứng minh cả batch; nếu không, ancestor đã đạt được giữ làm đích.
3. **Field đích.** Đích là các field fuzzable ở config con mà parent chưa fuzz, nằm dưới một field đã xác minh (selector lồng `name[...]` được tính). Không còn field đích thì không chuyển config (`NO_NEW_FUZZABLE_TARGET`). Field đã xác minh mà config con không có thì cũng chặn (`VERIFIED_FIELD_NOT_IN_CONFIG`).
4. **Worker con.** Coordinator truyền `HOOKPHUZZ_PRIORITY_SEED`: `replay_slug`, `replay_hash`, `targets`, `mode`, `allocated_energy`, `attempts_used`, và `seed_phuzz_energy` khi request mở nhánh trùng hoàn toàn với seed. Trùng nghĩa là cùng request ID, method, route, query/body/JSON, cookie và mọi header trừ `X-Fuzzer-*`/`X-HookPhuzz-*`. Descriptor không chứa giá trị request. Request đầu là seed đã xác minh. Sau đó là lượt ưu tiên, mỗi lượt đổi đúng một field đích chọn ngẫu nhiên, rồi mới tới seed khởi tạo và queue chung. Descriptor không dùng được (hash, slug, target, kiểu số) làm worker thoát trước request đầu. Mỗi version chỉ nhận lượt ưu tiên ở lần kích hoạt đầu.
5. **Energy.** `HOOKPHUZZ_PRIORITY_ENERGY_MODE`, chốt trong batch checkpoint; checkpoint cũ dùng mặc định. `seed-plus-bonus` (mặc định) = energy PHUZZ gốc của seed + số field đích. `carryover` = `max(1, allocated_energy − attempts_used)` theo ACK. Energy PHUZZ luôn tính bằng công thức gốc (`core/scoring.phuzz_base_energy`), không theo scoring mode đang chạy. Seed thiếu coverage dùng base 1. Log `[priority]` của worker ghi energy, bonus, nguồn energy và số lượt theo field.
6. **Sync và resume.** Candidate sync nằm trong `/sync-tmpfs/<config-hash-16>/`, nên config cũ không nạp được vào worker mới. `vuln_found` giữ ở `/sync-tmpfs/`. Resume một config con dùng lại policy của nó và lưu replay kích hoạt lại trong `readiness`, không ghi đè bằng chứng handoff mà exporter kiểm lại.

### Giai đoạn fuzz song song N node (opt-in, 2026-11-13)

Parallel mặc định **tắt**. Khi bật, coordinator giữ worker Discovery làm node 1 và thêm node cho **cùng config `vN` của candidate hiện tại**. Điều kiện vào phase gồm hết cửa sổ yên lặng hiện tại, worker chính còn chạy, không có pause đang giữ, campaign còn giờ và version chưa từng vào Parallel. Các candidate trong batch vẫn chạy tuần tự.

```
Discovery (1 worker) → hết cửa sổ yên lặng → Parallel (tối đa N node)
  ├─ Param mới → pause hoặc gỡ các node → replay qua node 1
  │    ├─ Đạt → dọn nhóm → khởi chạy 1 worker version con → Discovery
  │    └─ Trượt → release các node đã pause → tiếp tục tới deadline Parallel
  ├─ STOP_ON_VULN → ghi VULN_FOUND → dọn nhóm
  └─ Hết giờ → dọn nhóm → chốt trạng thái theo budget và pending work
Chưa xác nhận dọn xong → PARTIAL / PARALLEL_CLEANUP_PENDING → chặn batch
```

| Setting (`phuzz.env` / CLI wrapper / CLI Python) | Mặc định | Ý nghĩa |
| --- | ---: | --- |
| `ONLINE_PARALLEL` / `-OnlineParallel` / `--parallel` | 0 | Đặt `1` qua env/PowerShell hoặc thêm `--parallel` khi gọi Python. |
| `ONLINE_PARALLEL_NODES` / `-OnlineParallelNodes` / `--parallel-nodes` | 10 | Tổng số node, **tính cả worker đang chạy** (2–50). |
| `ONLINE_PARALLEL_SECONDS` / `-OnlineParallelSeconds` / `--parallel-seconds` | 240 | Cửa sổ fuzz của mỗi phase (1–86400 giây), tính sau bước kiểm tra startup. |

#### Worker, budget và evidence

- Node 1 giữ container, run ID và handoff key của Discovery. Các node bổ sung có tên container và run ID hậu tố `-n{k}`, handoff key riêng, cùng `HOOKPHUZZ_SYNC_NAMESPACE` của config. Lượt `HOOKPHUZZ_PRIORITY_SEED` thuộc lần kích hoạt version trên node 1. Mọi node chia sẻ queue theo config hash và dùng chung web container WordPress. Nếu web bị quá tải, có thể giảm số node.
- Khi bật Parallel, `FUZZER_NODE_ID` của node `k` thuộc `vX` là `1 + X*100 + (k − 1)`. Khi tắt, ID là `1 + version_index`. ID quyết định thư mục `fuzzer/output/workers/fuzzer-<id>` và tên `cookies_node<id>.json`. Gate replay dùng ID `100`.
- Deadline là `min(all_running_at + parallel_seconds, campaign_deadline)`. `all_running_at` được ghi sau bước chờ readiness và xử lý node chưa lên. Coordinator có tối đa 30 giây chờ mỗi lệnh launch và một cửa sổ readiness tối đa 30 giây cho nhóm mới, đều bị giới hạn bởi campaign. Startup dùng thời gian campaign trước khi cửa sổ Parallel bắt đầu. Mỗi version đủ điều kiện có tối đa một cửa sổ Parallel, vẫn chịu deadline campaign.
- Coordinator đọc evidence theo run ID của từng node. Request/Zend pair từ node phụ phải khớp run ID, request ID và callback của evidence đó. Khử trùng lặp theo version và cặp run/request. Một phát hiện từ node phụ có thể mở handoff cho cả nhóm.
- Node phụ start lỗi hoặc chưa `running` sau readiness sinh `PARALLEL_NODE_START_FAILED`. Lý do `NODE_NOT_RUNNING` chỉ dùng khi Docker trả `false` hoặc báo không có container. Nếu `docker inspect` lỗi hoặc timeout thì lý do là `NODE_STATE_UNKNOWN`, `detail` ghi lỗi của inspect. Cả hai trường hợp đều xóa node như nhau. Lý do tách riêng: ngày 2026-11-18, VM Docker hết swap làm inspect lỗi trong khi node vẫn đang fuzz. Coordinator có thể tiếp tục với các node đã lên, kể cả chỉ còn node 1. Node đã thoát sinh `PARALLEL_NODE_EXIT`. Node phụ còn chờ xác nhận cleanup vẫn được theo dõi; `PARALLEL_START.running_nodes` chỉ đếm các node đã xác nhận chạy ở cuối bước startup, gồm node 1.

#### Startup, pause và handoff

1. **Ghi checkpoint trước Docker.** Trước mỗi `docker compose run -d`, coordinator ghi node, tên container và `startup_token` vào `state.json`. Launcher tách riêng có thể hoàn thành sau khi coordinator hết thời gian chờ. Launcher có timeout riêng 120 giây; việc hết timeout tự nó chưa xác nhận cây tiến trình Compose đã dừng.
2. **Xác nhận startup đã kết thúc trước khi xóa container.** Cạnh `state.json`, `parallel-start-<token>.started` ghi claim `launch_guard_v1`, `.json` ghi kết quả launch và `.cancelled` chặn launcher chưa bắt đầu lệnh Compose. Nếu thiếu receipt, guard xác minh cây tiến trình đã kết thúc. Windows dùng Job Object, POSIX dùng file lock kế thừa. Dấu hủy được giữ cho đến khi có receipt hoặc guard xác nhận launcher không thể chạy tiếp. Claim kiểu cũ thiếu cả receipt lẫn guard bị chặn với detail `PARALLEL_START_LEGACY_UNCONFIRMED`.
3. **Pause trước replay.** Sau ACK của node 1, coordinator yêu cầu từng node phụ pause, kiểm tra token/run ID và chờ tối đa 30 giây trong phần budget còn dành cho pause. Node không ACK phải được xác nhận đã gỡ trước replay. Nếu còn node chưa xác nhận gỡ, không gửi replay. Replay hợp lệ chạy trong node 1 theo [policy handoff](#handoff-do-phát-hiện-param-khi-đang-fuzz-2026-11-09).
4. **Kết quả replay.** Replay trượt thì release các node đã ACK và dùng tiếp deadline Parallel cũ. Replay đạt thì dọn các node bổ sung (`PARALLEL_END`, `HANDOFF_TO_vN`), dừng node 1, rồi khởi chạy một worker version con nếu còn ngân sách và chưa có finding. Version con quay về Discovery với cửa sổ riêng.

#### Cleanup, resume và cách đọc kết quả

- **Finding trong lúc dọn.** Coordinator thử đọc mã thoát trước `docker rm`. Mã `STOP_ON_VULN_EXIT_CODE` (`57`) từ bất kỳ node nào đặt `VULN_FOUND`. Khi một worker đạt ngưỡng `-StopOnVulnCount`, nó ghi cờ chung `/sync-tmpfs/vuln_found` để các worker có bật ngưỡng cũng dừng. Mặc định `0` vẫn lưu finding và tiếp tục fuzz. Coordinator tìm artifact theo run ID của node báo mã thoát, gồm cả hậu tố node phụ. Verdict được giữ qua lỗi xóa tạm thời ở pause/handoff, kể cả khi mã thoát được đọc đúng lúc hết budget. Dùng artifact để kiểm tra và tái hiện finding.
- **Cleanup chưa xác nhận.** Khi startup hoặc gỡ worker còn chưa xác nhận, candidate và batch báo `PARTIAL / PARALLEL_CLEANUP_PENDING` và không chạy candidate kế tiếp. Nếu đã có finding, `verdict_before_cleanup` giữ `VULN_FOUND`. Điều này cũng áp dụng cho worker đơn còn sót sau khi một candidate đã chạy Parallel và chuyển version.
- **Resume cùng run.** Dùng [Python `--resume`](#checkpoint-và-resume) với cùng input và Compose context. Coordinator ưu tiên dọn các worker đã lưu. Dọn xong thì khôi phục finding đã ghi, hoặc nếu còn budget, revalidate và tiếp tục Discovery với một worker. Nhóm cũ không được dựng lại, version đã có `parallel` dùng lại checkpoint đó. Claim cũ thiếu receipt có thể cần đối chiếu thủ công cây tiến trình và container. Đọc `stop_error` và giữ nguyên marker/checkpoint trong lúc xác minh.
- **Quan sát.** Mở `batch-state.json`, theo `state_path` tới `state.json` và `events.jsonl`. Xem `parallel_settings`, `versions[].parallel` (`requested_nodes`, `started_at`, `all_running_at`, `deadline`, `ended_at`, `end_reason`) và từng `nodes[]` (`container_name`, `worker_run_id`, `startup_token`, `started`, `exit_code`, `stop_reason`, `stop_error` nếu có). `deadline` là monotonic; dùng `budget.remaining_seconds` cùng `budget.saved_at` để ước lượng thời gian còn lại.
- **Phân biệt trạng thái.** `PARALLEL_START`, `PARALLEL_PAUSE` và `PARALLEL_END` ghi diễn biến phase. `PARALLEL_END / REJECTED / NODE_STOP_FAILED` chỉ ra bước dọn lỗi. Hết cửa sổ với cleanup thành công có thể kết thúc `BOUNDED_ONLINE_COMPLETE / NO_NEW_PROGRESS`. Pending work hoặc campaign hết budget có thể cho trạng thái `PARTIAL`. CLI batch có thể trả 0 sau khi lưu cả trạng thái `PARTIAL`, nên đọc lý do trong `batch-state.json`.

Code chính gồm [ParallelRunner](../../fuzzer/online_linked/coordination/parallel_runner.py), [launcher](../../fuzzer/online_linked/coordination/parallel_start.py), [guard tiến trình](../../fuzzer/online_linked/coordination/launch_guard.py), [handoff](../../fuzzer/online_linked/coordination/worker_runner.py) và [batch](../../fuzzer/online_linked/coordination/campaign.py). Lượt kiểm chứng thay đổi cleanup gần nhất dùng test tập trung và mock trên Windows; chưa có campaign Docker/WordPress thật hoặc kiểm chứng nhánh POSIX.

### Gom tham số theo trace AJAX

Từ commit `350df27b` (2026-11-03). Contract đầy đủ ở [online_linked/README.md](../../fuzzer/online_linked/README.md#ajax-trace-batching).

- Một cặp request/Zend artifact cùng request ID, run ID, callback, plugin và method cập nhật config candidate **một lần**, với mọi `read`, `isset()`, `empty()` và `$_POST['x'] ?? ''` được gán cho callback trên GET/POST, kể cả key request chưa gửi và guard trong helper. Trước đó mỗi tham số đi qua probe riêng.
- Từ extension 0.10.0, `read`/`isset()`/`empty()` được ghi cả khi mảng request được truyền nguyên vào helper, gán vào thuộc tính hoặc biến khác (`helper($_POST)`, `$this->d = $_POST`). Mảng con truyền thẳng qua helper (`helper($_POST['rows'])`) thì từ 0.14.0. `helper($_REQUEST)` được ghi là `GET` khi `$_POST` rỗng và là `POST` khi `$_GET` rỗng (kể cả khi cả hai rỗng), vì khi đó `$_REQUEST` dùng chung mảng với nguồn kia. Khi bật OPcache, đọc một mảng ngay sau lời gọi hàm có thể bị ghi nhầm thành param; lỗi này có từ trước. Plugin dùng nhiều helper sẽ có nhiều param và probe hơn, nên không so trực tiếp số param với run cũ.
- Từ extension 0.11.0, bản chép của mảng request cũng được nhận ra, ví dụ `$d = wp_unslash($_POST); isset($d['x'])`, kể cả khi truyền vào helper, gán vào thuộc tính, hoặc chép một mảng con (`wp_unslash($_POST['rows'])`). Chỉ theo bốn hàm: `stripslashes_deep` (`wp_unslash` gọi hàm này), `array_map` với một mảng, `array_filter`, `array_merge` khi đối số cuối là mảng request (`wp_parse_args` có giá trị mặc định cũng gọi hàm này). Giới hạn:
  - Mỗi request nhớ tối đa 64 bản chép và 8 MiB, tính cả chuỗi và bộ nhớ của mảng. Bản chép có từ 9 cấp mảng, quá lớn (mỗi lần chỉ xét 4096 phần tử, tính cả lúc tìm mảng đầu vào), hoặc chứa object, resource, tham chiếu thì không được nhớ.
  - Không theo được: bản chép bị plugin ghi thêm rồi mới `isset` hoặc truyền vào helper, vòng lặp tự chép, hàm chép riêng của plugin, và `map_deep` gọi trực tiếp. Mảng con lấy ra mà không chép (`$r = $d['rows']; isset($r['x'])`) thì từ 0.14.0.
  - `wp_unslash($_REQUEST['rows'])` ghi các key bên trong là `POST` (`POST rows.x`) khi mảng đó đến từ `$_POST`.
  - Có thể sinh param giả: với `$rows = array_map('get_row', $_POST['ids'])`, đọc `$rows[0]['type']` bị ghi là `POST ids.0.type`. Bản 0.10.0 chỉ ghi vậy khi bật OPcache, 0.11.0 cả khi tắt.
  - REST không đổi: bản chép do `WP_REST_Server` tạo và kết quả `array_merge` trong `WP_REST_Request` không được nhớ. Đầy đủ: [bản thiết kế](../../../../docs/superpowers/specs/2026-12-25-zend-copied-request-arrays-design.md#giới-hạn).
- Từ extension 0.13.0 (2026-12-28), `array_key_exists('x', $_POST)` và `['x' => $v] = $_POST` (cả `list()`, mảng lồng nhau và `foreach ($_POST['rows'] as ['id' => $id])`) cũng được ghi, kể cả khi mảng nằm trong biến, thuộc tính, helper, bản chép hoặc là mảng REST. `array_key_exists` (và `key_exists`, và lời gọi trong namespace) được ghi là `isset`, tách mảng được ghi là `read`. Không theo được:
  - Tách mảng bằng tham chiếu (`['x' => &$v] = $d`).
- Từ extension 0.14.0 (2026-12-28), một phần của mảng request nằm ở chỗ khác cũng được nhận ra: `$r = $_POST['rows']; isset($r['x'])` (cả `?? []`, `isset(...) ? ... : []`, `(array)`, `foreach`), `helper($_POST['rows'])`, `$this->p = $_POST['rows']`, và mảng con do hàm của plugin trả về. Tên được ghi đủ đường dẫn (`rows.x`), Python gửi thành `rows[x]` và bỏ param cha `rows`. Giới hạn:
  - Khi request gửi `rows` là **chuỗi** (`rows=fuzz`), chỉ `isset`/`empty` trên biến được nhận: gán thẳng, `??`, ternary hoặc hàm trả về. `wp_unslash($_POST['rows'])`, `wp_unslash($_POST)` rồi lấy `rows`, helper, thuộc tính, `foreach` và code kiểm `is_array()` trước cần request gửi mảng thật. Từ 2026-12-29 fuzzer tự gửi thử mảng cho AJAX, xem [Thử dạng mảng cho AJAX](#thử-dạng-mảng-cho-ajax-2026-12-29). Key số trên biến chuỗi (`isset($phone[0])`) cố ý không ghi, vì đó là ký tự đầu của chuỗi.
  - Không theo được: mảng con đã bị plugin ghi thêm, mảng rỗng của `?? []` khi request không gửi `rows`, `foreach (... as &$item)` khi không biến nào khác giữ mảng con, và mảng con của mảng REST.
  - Mỗi lần tìm tối đa 256 phần tử. Request lớn hơn thì `$r = $_POST['rows']` vẫn được, còn helper có thể sót. Với `$d = wp_unslash($_POST); $r = $d['rows']; isset($r['x'])` thì sót sớm hơn, từ khoảng 80 field, vì `$_POST` và `$_REQUEST` được tìm trước bản chép.
  - `helper($_REQUEST['rows'])` và `['x' => $v] = f()` với `f()` trả về `$_REQUEST['rows']` được ghi là `POST` (hoặc `GET`) thay vì `REQUEST`.
  - Có thể sinh param giả khi plugin tự đặt mảng của mình vào request: `$_POST['cfg'] = $cfg; isset($cfg['x'])`, hoặc `$_POST = array_merge($this->defaults, $_POST)`.
- Từ extension 0.15.0 (2026-12-30), phép so sánh vẫn được ghi khi giá trị đã đi qua hàm làm sạch, ví dụ `$s = sanitize_text_field($_GET['s']); switch ($s) { case 'taxonomy': ... }`. Trước đó chỉ so sánh thẳng `$_GET['s']` mới được ghi, nên trace không có giá trị mở nhánh. Áp dụng cho `==`, `!=`, `===`, `!==`, `switch` có từ hai `case` chuỗi, `if ($s)`/`!$s`, gọi lồng nhau (`sanitize_text_field(wp_unslash(...))`), ternary, và hàm của plugin trả thẳng giá trị đã làm sạch. `in_array`, `strpos`, `preg_match` trên biến đã làm sạch giờ cũng biết chắc param nào, kể cả khi nhiều param gửi cùng giá trị. Giới hạn:
  - Chỉ theo các hàm `sanitize_text_field`, `sanitize_textarea_field`, `sanitize_key`, `sanitize_title`, `sanitize_email`, `wp_unslash`, `wc_clean`, `esc_attr`, `esc_html`, `wp_kses_post`, `absint`, `trim`, `stripslashes`, `strip_tags`, `strtolower`, `strtoupper`, `intval`. Hàm hoặc method làm sạch riêng của plugin (`LP_Helper::sanitize_params_submitted`) không theo được, vì tham số không mang nguồn gốc vào trong hàm.
  - Không theo được giá trị đã làm sạch cất vào mảng (`$args['type'] = sanitize_key(...)`) hoặc thuộc tính.
  - Nếu hàm làm sạch đổi giá trị (`FUZZ` thành `fuzz`), Zend vẫn ghi phép so sánh, nhưng fuzzer bỏ qua gợi ý vì giá trị không khớp giá trị đã gửi.
  - Worker fuzz chỉ dùng được các gợi ý so sánh này từ 2026-12-30. Trước đó `Fuzzer._ingest_cmplog_hints` mở trace Zend (JSON thường) như file gzip khi `FUZZER_COMPRESS=1` và bỏ qua lỗi im lặng, nên kết quả fuzz của các run cũ không có tác dụng của gợi ý. Giờ worker in `[cmplog] could not read ...` khi đọc trace lỗi; request dùng gợi ý có `mutation_source=cmplog` trong log.
  - Worker cũng nhận gợi ý của param có chỉ số mảng (`product_data[0][variation_id]`) từ 2026-12-30. Trong run `essential-addons-for-elementor-lite-20261230T153654Z`, worker gửi `cart_item_data[0][name]=attribut`, nhờ đó config v5 có thêm `cart_item_data[0][value]`. Chưa làm ở bước khám phá: `_path_parameter_name` trong `online_linked/coordination/gate_replay.py` vẫn bỏ guard của các param này, nên gate không tự gửi giá trị đảo `preg_match`/`in_array`/`strpos` cho chúng.
  - Lỗi có từ trước: với OPcache, biến nhận chuỗi nối (`'a' . $x`) trong vòng lặp có thể còn mang dấu của param ở vòng trước. Fuzzer loại các sự kiện này vì giá trị không khớp.
- Tên đọc ở cả GET và POST giữ ở cả hai nơi. Selector cố định vẫn fixed; nonce được exporter đặt fixed.
- GET bootstrap có trace chạm field POST được gửi **một POST method probe**. Probe này phải chứng minh ít nhất một field POST, sau đó trace POST được nhận nguyên batch.
- Key POST vắng mặt chỉ được nhận từ request form-encoded. Body JSON làm `$_POST` rỗng, nên tên đó được báo `form_transport_required`, không admit và không probe.
- Tập known là hợp của các trace trong cùng candidate/context. Field đã biết mà trace sau không chạm được ghi `unobserved_known_parameters`, không bị xoá (áp dụng cả cho `REPLAY_FAILED` lưu trong checkpoint cũ).
- Chỉ tạo version khi tập tham số tăng; trace lặp lại hoặc resume không tạo thêm version. Probe từng field đã lưu cho field đã được admit sẽ bị bỏ với `ADMITTED_FROM_TRACE`.
- Batch có child baseline lỗi được mang sang lần cập nhật kế tiếp cùng callback/method (`carried_parameters` trong discovery event) để replay lại trong tập hợp.
- Cookie giữ quy tắc key-presence hiện có; REST giữ normalizer riêng.

Guard chỉ chứng minh có truy cập, không chứng minh nhánh đã chạy; baseline chỉ chứng minh request tới được callback.

### Replay-guard discovery

Từ 2026-11-04: `coordinator.py` (`_discover_replay_guards`) và `bridge_cli.py` (`probe_unsent_guards`). Kế hoạch: [2026-11-04-online-linked-replay-guard-discovery.md](../../../../docs/superpowers/plans/2026-11-04-online-linked-replay-guard-discovery.md).

- `??` trong file của chính tool (`/var/www/fuzzer/`) không được tính, vì Zend có thể ghi nhầm mảng của `uopz_hook_wp.php` thành `$_GET`. Đường REST cũng bỏ các guard trong file này.
- REST nhận `isset`, `empty` và `??` từ 2026-12-25 (đã chạy trọn luồng trên `hookphuzz-online-discovery-fixture`):
  - `$json['x'] ?? ''` trên mảng lấy từ `get_json_params()`, `get_body_params()` hoặc `get_query_params()` thành param ở đúng nơi đó, kể cả khi request chưa gửi key.
  - `isset($request['x'])`, `empty($request['x'])` và `$request['x'] ?? ''` được ghi qua hook uopz trên `WP_REST_Request::get_parameter_order`, hàm mà `offsetExists()` gọi đầu tiên; uopz không thấy `offsetExists()` vì PHP tự gọi nó. Với GET, key đã gửi thành param. Với POST, param chỉ được nhận khi plugin đọc giá trị, vì uopz không biết key nằm ở form hay JSON.
  - Key chưa gửi, kể cả key của `get_param()`, được gửi thử khi endpoint chưa có param nào (giá trị mặc định của route không tính là param): một request mang mọi tên (GET vào query, POST vào form). Tên nào được đọc ở đúng nơi đó thì thành param của version con. Tên chỉ được đọc trong `permission_callback` thì không nhận.
  - Giá trị theo kiểu route khai báo trong `args` ([schema.py](../../fuzzer/instrumentation/zend/rest/schema.py)), vì WordPress trả 400 trước khi vào callback nếu sai kiểu: `integer`/`number` là `1` (kẹp theo `minimum`/`maximum`), `boolean` là `1`, `enum` là lựa chọn đầu tiên khác rỗng, `array` theo kiểu của `items`, `object` là chuỗi rỗng, chuỗi có `format` ngày giờ/email/IP/UUID/màu là một giá trị mẫu. Config con cũng công bố giá trị này thay cho `fuzz`. Arg không khai kiểu hoặc là chuỗi thường vẫn dùng `probe`/`fuzz`.
  - Chưa xử lý: `pattern`, `minLength`, `maxLength`, `minItems`, hàm `validate_callback` riêng của plugin, và arg `required` mà request đầu tiên không gửi (WordPress trả 400 nên callback chưa chạy lần nào). Request thử đầu tiên gửi mọi tên cùng lúc, nên endpoint tạo mới đòi `id` trống sẽ từ chối (`Cannot create existing…`, ví dụ LearnPress POST `courses`); config đến từ lượt gửi riêng các tên còn lại.
  - Guard không làm mất param đã đọc: tên thấy ở hai nơi, hoặc guard JSON trong request form (và ngược lại), thì guard bị bỏ.
  - Từ extension 0.12.0 (2026-12-26), `isset($json['x'])` và `empty($json['x'])` khi `$json` là biến giữ mảng của `get_json_params()`, `get_body_params()` hoặc `get_query_params()` cũng thành param ở đúng nơi đó, kể cả khi request không có body JSON (`$json` là `null`) hoặc không có query. Đã chạy trọn luồng trên route `/cases/json` và `/cases/all` của fixture trên.
  - Từ 0.12.0, `isset`, `empty` và `??` trên mảng của `get_params()` được ghi với bucket `ANY`, vì hàm này gộp query, form và JSON. Key đã gửi thì mang bucket thật (`GET`, `POST`, `JSON`) và thành param. Key cấp đầu mang `ANY` (chưa gửi, hoặc plugin đã tự ghi đè) hay `defaults` (đang dùng giá trị mặc định của route) chỉ được gửi thử, khi endpoint chưa có param nào; gửi rồi mà vẫn là `ANY` thì không nhận. Giải thích, các trường hợp và phần còn lại: [2026-12-26-rest-params-review.md](../../../../docs/reports/2026-12-26-rest-params-review.md).
  - Từ 0.12.0, các dạng trên cũng được ghi khi mảng REST được truyền vào helper của plugin (`helper($params)`, kể cả sau khi plugin thêm key).
  - Từ 2026-12-26, request thử REST đạt khi callback đọc **bất kỳ** tên nào nó đã gửi ở cùng nơi (query, form hoặc JSON), không chỉ tên đầu danh sách. Một tên bị `get_param` hai lần (LearnPress: `context`, do bước kiểm tra quyền và WordPress cùng đọc) chỉ mất chính nó, không làm mất các param khác.
  - Từ 2026-12-26, request thử REST đã xác nhận được ít nhất một tên thì sinh ra request thử kế tiếp nếu còn tên chưa rõ (`_next_rest_probe` trong [bridge_cli.py](../../fuzzer/hook_energy/seed_generation/zend_runtime/bridge_cli.py)). Tên mới lộ ra sau một tên đã gửi (`if (page) { if (sort) … }`) được gửi cùng các tên đã xác nhận (`nested: true`), chạy ngay và gộp vào cùng version con. Tên đã gửi mà chưa xác nhận được gửi riêng (`nested: false`), vì gửi chung thì lại bị che. Tên tìm được ở lượt này ra một version riêng: probe và replay của nó do worker của version cha gửi trước khi handoff, đạt thì được export nhưng không nhận worker (`not_started_hidden_names`). Ngân sách không đủ cho cả nó và version chính thì nó bị bỏ (`DEFERRED`, `PROBE_BUDGET_RESERVED_FOR_CHILD`), không nằm lại trong hàng đợi, vì quay lại version cha sẽ dừng worker của version chính. Mỗi tên chỉ là "mới" một lần và request không xác nhận được gì thì không sinh thêm, nên chuỗi luôn dừng.
  - Version con REST luôn được kiểm chứng bằng `callback_baseline_v1`; `parameter_replay_v1` chỉ hiểu `$_GET`, `$_POST`, `$_COOKIE`.
  - Chưa bắt được, và không thấy trong 49 plugin đã quét ngày 2026-12-26: mảng REST gán vào thuộc tính rồi mới `isset`, `get_json_params() ?: []` hoặc `?? []` khi không có body JSON, và `(array) $request->get_json_params()` khi bật OPcache. Cũng chưa theo được: mảng REST qua `array_merge`, `wp_parse_args`, `array_filter`; mảng con lấy ra biến riêng (`$item = $json['item']; isset($item['k'])`); và truyền thẳng kết quả vào hàm ở file hoặc class khác (`X::helper($request->get_params())`).
- Với AJAX, `isset()`/`empty()`/`??` trên field GET/POST mới mà request **không gửi** trong một field probe hoặc child replay trở thành probe pending (`candidate_reason: unsent_guard`) thay vì input được nhận ngay. Method probe vẫn giữ nguyên một batch.
- Sau khi child AJAX qua callback baseline, coordinator đọc trace replay của child, probe các guard chưa gửi ngay trên parent đang chạy và tạo version con cháu. Version con cháu chỉ thay child (`not_started_superseded`, `SUPERSEDED_BY_vN`) sau khi baseline của chính nó đạt; vòng lặp bị chặn bởi deadline, version và probe caps.
- Trong vòng này, child baseline lỗi hoặc chạm version cap chỉ ghi event `REPLAY_GUARD_DISCOVERY` (`REJECTED`/`DEFERRED`), không kết thúc candidate; worker được start một lần cho version cuối đã xác minh.

### Thử dạng mảng cho AJAX (2026-12-29)

Plugin duyệt mảng (`foreach ($_POST['rows'] as $item) isset($item['x'])`) không chạy vòng nào khi fuzzer gửi `rows=fuzz`, nên key con không lộ ra. Stage `ARRAY_RETRY` chạy cuối vòng replay-guard (sau `FUNCTION_GUARD`, `NUMERIC_RETRY`, `STATIC_BRANCH`) và gửi `rows[0][0]=1` **thay cho** `rows=fuzz`. Plan: [2026-12-29-online-array-retry.md](../../../../docs/superpowers/plans/2026-12-29-online-array-retry.md).

- Chọn param giống `NUMERIC_RETRY` (`_text_field_candidates` trong [gate_runner.py](../../fuzzer/online_linked/coordination/gate_runner.py)), chỉ lấy tên không có dấu ngoặc. Candidate mang thêm `probe_name` (`rows[0][0]`); đó là chỗ phân biệt với probe `"1"`.
- Probe chỉ được nhận khi Zend thấy một **key con của chính mảng đó** (`rows[...]`) mà version chưa có. Param khác lộ ra cùng lúc không tính, vì config gửi lại `rows` dạng chuỗi thì không chạm tới nó nữa. Nếu không có key con thì `NUMERIC_PROBE_NO_NEW_PARAMETER` và param đó không được thử dạng mảng nữa trong hook. Plugin trả 500 khi nhận mảng (`trim()` trên mảng) cũng rơi vào đây, config giữ nguyên.
- Mỗi param trong vòng đều được gửi, kể cả khi trace của mảng trước đã đọc param đó (không bị `ADMITTED_FROM_TRACE`).
- Key giả `[0][0]` bị bỏ khỏi kết quả probe nên không vào config. Key con thật (`rows[0][x]`, `rows[x]`) được probe riêng như mọi guard chưa gửi, rồi thay cho `rows`. Code duyệt theo khóa (`$rows[$k]`) mà không đọc key con thì `rows` được thay bằng `rows[0]`.
- `field_covers()` ([priority_descriptor.py](../../fuzzer/online_linked/coordination/priority_descriptor.py)) nhận mọi key cha: plugin đọc `rows[0]` rồi `rows[0][x]` thì config chỉ có `rows[0][x]` vẫn được handoff.
- Giới hạn:
  - Chỉ AJAX, chỉ trên version con. REST, admin-post và hook không sinh version con không được thử.
  - Param thường nằm sau `is_array($_POST['rows'])` hoặc trong `foreach` (`$_POST['mode']`) vẫn sót, vì request sau gửi lại `rows` dạng chuỗi.
  - `foreach ($_POST['ids'] as $id)` dùng thẳng `$id`: Zend không ghi phần tử, probe bị loại, `ids=fuzz` giữ nguyên.
  - Param đã nhận dạng mảng thì các version sau không fuzz dạng chuỗi nữa.
  - Khi có deadline, mỗi key con có thể tốn một version, nên hook nhiều key con có thể chạm `ONLINE_MAX_VERSIONS`.
- Đo trên Essential Addons for Elementor Lite 5.7.1 (run `essential-addons-for-elementor-lite-20261229T153848Z`, so với `…20261228T225526Z` trước khi có bước này):
  - 30 hook có ở cả hai run, không hook nào mất param. Hai hook `eael_product_add_to_cart` có thêm `product_data[0][product_id]`, `product_data[0][variation_id]`, `product_data[0][quantity]`, `cart_item_data[0][name]`; hai hook `woo_checkout_update_order_review` có thêm `orderReviewData[ea_woo_checkout_layout]`.
  - Chi phí trên 29 hook chạy trọn ở cả hai run: 192 → 292 probe, tổng thời gian các hook tăng khoảng 12%. Khoảng 1/3 phần tăng là do mỗi probe của run sau chậm hơn (1,7 → 2,3 giây), nên phần của bước này ước tính khoảng 8%.

### Giới hạn auth và đăng ký hook

Exporter mang theo dữ liệu cookie có trong seed; nó không tự chạy toàn bộ login automation. Môi trường UOPZ có các override liên quan login/capability/nonce, nên callback reachability trong môi trường này không tự chứng minh hành vi auth nguyên bản của plugin.

Một `add_action()` mới có thể chỉ là hook nội bộ, không có URL gọi trực tiếp. Muốn quay về bước 2 phải xác định hook loại nào, parent request nào làm nó xuất hiện và điều kiện để tái lập đăng ký. Không tự suy ra HTTP endpoint từ tên hook bất kỳ.

### Runtime COOKIE

Khám phá COOKIE luôn bật, không có cờ để tắt (cờ `--runtime-cookie-probes` đã bỏ ngày 2026-12-23). `parameter_seeds.py` vẫn block COOKIE tĩnh trên diện rộng.

Chỉ COOKIE có runtime access được gán đúng callback và request artifact cùng `run_id`/`request_id` mới được nhận. Artifact chỉ lưu danh sách tên cookie, không lưu giá trị. `isset`/`empty` không có key tương ứng vẫn là candidate pending; khi probe đã materialize đúng key và giữ exact correlation, guard có thể được admission. Guard không bị đổi tên thành `read`; probe marker synthetic vẫn không phải observed value. COOKIE được giữ ở mapping `COOKIE` → `cookie` → seed/config `cookies`, nên không nhập với POST trùng tên.

Giá trị cookie do setup quản lý, nhất là login cookie, không được lấy từ artifact để fuzz hoặc ghi đè. Cookie `wordpress_*` (trừ `wordpress_test_cookie`) bị loại ngay khi đọc trace, vì hàm lõi WordPress đọc chúng bên trong callback của plugin; probe hoặc fuzz chúng sẽ làm mất phiên đăng nhập. Exporter/request preparation vẫn gửi cookie qua bucket riêng; verifier kiểm tra membership tên cookie cùng callback, raw read và exact artifact IDs.

### Gợi ý param tĩnh cho AJAX (opt-in, 2026-12-17)

Bật bằng `ONLINE_STATIC_PARAMS=1`, `-OnlineStaticParams 1` hoặc `--static-params-zip <plugin.zip>`; mặc định tắt và khi tắt, request, version và config y như cũ. Thiết kế: [2026-12-17-static-param-hints-design.md](../../../../docs/superpowers/specs/2026-12-17-static-param-hints-design.md).

- Với mỗi callback `wp_ajax_*`, `online_linked/static_params.py` đọc thân callback thẳng từ ZIP plugin (file và dòng bắt đầu lấy từ metadata của config) và liệt kê các chỗ đọc `$_GET`/`$_POST`/`$_REQUEST` có tên cố định. So với trace Zend của chính callback, mỗi param thuộc một trong ba trạng thái: **confirmed** (có trong config), **touched** (Zend thấy đọc/`isset`/`empty` nhưng chưa nhận) và **untouched** (Zend chưa thấy).
- Chỉ param **untouched** mới sinh probe. Stage `STATIC_BRANCH` (sau `FUNCTION_GUARD` và `NUMERIC_RETRY`) lấy allowlist của guard `in_array` trong trace, chọn giá trị nằm gần nhất phía trên chỗ đọc và gửi giá trị đó; tối đa 6 probe mỗi vòng, mỗi giá trị một lần mỗi candidate. Probe chỉ được nhận khi Zend thấy callback đọc một param mới (nếu không thì `STATIC_BRANCH_NO_NEW_PARAMETER`). Tên tĩnh không bao giờ tự vào config.
- Version nhận được publish mọi giá trị nhánh đã chứng minh dưới dạng `seeds` (ví dụ `request: [use_license, payment, register]`) để fuzz vẫn đi qua mọi nhánh; replay chỉ gửi một giá trị.
- Kết quả ghi ở `static-params.json` cạnh `batch-state.json`: từng callback, ba nhóm param, dòng code, giá trị đã thử và trạng thái (`accepted`, `rejected`, `not_sent`), `NO_ALLOWLIST_VALUE` hoặc `SOURCE_NOT_FOUND` (callback của core, theme hoặc plugin khác).
- Giới hạn: quét bằng regex, không đi vào hàm con; bỏ qua chuỗi version từ `worker_poll`; resume chỉ được khi bật/tắt và nội dung ZIP giống lần chạy đầu.

### Static primary và đo lường thí nghiệm (Phase 1, opt-in, 2026-12-18)

Thiết kế: [2026-12-18-phase1-static-primary-design.md](../../../../docs/superpowers/specs/2026-12-18-phase1-static-primary-design.md); plan: [2026-12-18-phase1-static-primary.md](../../../../docs/superpowers/plans/2026-12-18-phase1-static-primary.md). Khi cả hai tuỳ chọn tắt, đối số truyền cho campaign và kết quả y như trước (`static-params.json` vẫn schema 1, không có key `reach`, không có `evaluation.json`).

**Trạng thái nối dây (2026-12-21, Task 13 bản rút gọn):**

| Tuỳ chọn | Qua wrapper | Việc wrapper làm |
| --- | --- | --- |
| `ONLINE_STATIC_PRIMARY=1` | Có | Sinh config PHUZZ cũ, reset môi trường, ghi `run_conditions.json`, truyền `--static-primary-configs --experiment --plugin-zip --run-conditions` (thêm `--agt-report` khi AGT bật); tự bật `ONLINE_STATIC_PARAMS`. |
| `ONLINE_AGT_ALL_GATEWAYS=1` | Có | Gửi AGT thay cho request bootstrap REST và ghi `agt-report.json`. |

Không có công tắc thí nghiệm riêng: báo cáo đi kèm static primary. Không có `FUZZER_SEED`, sao lưu DB hay so sánh giữa các run. Khi `ONLINE_STATIC_PRIMARY=0`, đối số truyền cho campaign y như trước (kể cả khi AGT bật).

- **Reset môi trường** (`Reset-PhuzzStaticPrimaryEnvironment`, chỉ khi static primary bật): sau khi sinh config PHUZZ cũ và ngay trước `Start-WordPressWithTheme`, wrapper chạy `docker compose ... rm -s -f -v db` (xoá container `db` cùng volume ẩn danh, tức **toàn bộ DB WordPress, không sao lưu**; `init.sh` cài lại WordPress khi `web` khởi động), rồi `docker compose ... run --rm --no-deps -T --entrypoint sh web -c "find /shared-tmpfs -mindepth 1 -delete"` (xoá hết dữ liệu runtime trong `shared-tmpfs`). Nếu một trong hai lệnh lỗi, run dừng với `ENVIRONMENT_RESET_FAILED`, không chạy tiếp trên DB cũ. Run thường giữ DB như trước.
- **`run_conditions.json`** (`Write-PhuzzRunConditions`, ghi ngay trước campaign, ở `fuzzer/output/online-seed-generation/<run-id>/`): `zip_sha256`, `code_commit` (`git rev-parse HEAD`), `environment_reset`, `tmpfs_percent_start` (`df -P /shared-tmpfs` trong `web`; `null` nếu không đọc được) và `arm` (`agt_all_gateways`, `static_primary`).
- **AGT** (`discovery/wordpress/agt_gateways.py`, chạy từ host): gửi 9 probe mặc định, trừ `admin_ajax_probe` (admin-ajax vẫn đi qua `Invoke-ZendAdminAjaxBootstrap`: POST, không theo chuyển hướng, thử lại). Request không theo chuyển hướng. `wp-admin/index.php` và `wp-admin/admin.php` gửi kèm cookie đăng nhập: CLI đăng nhập qua `wp-login.php` bằng `admin`, user mà `init.sh` tạo và replay đóng vai (user 1). Mật khẩu chỉ đi qua biến môi trường `HOOKPHUZZ_AGT_PASSWORD`. `fuzzer.py` `login()` không có script đăng nhập nào được cài sẵn. Mỗi dòng của `agt-report.json` (cùng thư mục với `run_conditions.json`) có `probe_id`, `status_code`, `redirected`, `error`, `new_hooks` (mức tăng `total_registered_callbacks` trong `total_coverage.json`, `null` nếu không đọc được); không có giá trị cookie hay header. Gateway lỗi chỉ ghi vào report; đăng nhập lỗi thì hai trang wp-admin có `NOT_LOGGED_IN`. Bước AGT lỗi chỉ cảnh báo; campaign coi report thiếu là `AGT_GATEWAY_FAILURE`.

- **Static primary:** config PHUZZ cũ của chính ZIP plugin (sinh trước run, trạng thái ở `<configs>.status.json`) là nguồn candidate chính; AGT+DHRM bổ sung. `online_linked/static_primary.py` gộp hai nguồn theo endpoint và handler: mỗi candidate có `discovery_source` là `static+runtime`, `runtime` hoặc `static`. `action` không bao giờ là param tĩnh (ở query hay body), vì nó định tuyến admin-ajax. Candidate chỉ có từ static xếp cuối hàng đợi và bị cắt trước khi vượt `hard_max_candidates` (ghi ở `batch_state["candidate_cap"]`).
- **Không thấp hơn PHUZZ cũ:** param tĩnh giữ vai trò fuzz của version cha ở mọi version con (nonce fixed thì giữ fixed). Cuối campaign, hook tĩnh nào không có final config thì `export_static_fallback` copy nguyên config PHUZZ cũ vào `static-fallback-configs/` và ghi `static_fallback` (hook, lý do, file) vào `final-config-summary.json`. Khi so sánh với PHUZZ cũ, các hook này hiện là `kept_from_old` (không phải `only_old`) và không tính vào `hook_recall`.
- **Request thử của v0 bị trả 4xx/5xx hoặc redirect chưa đủ bằng chứng:** hook có config tĩnh vẫn được fuzz đủ thời gian như PHUZZ cũ, miễn là request thử đã vào đúng callback. `readiness.passed` vẫn là `false` với lý do `GUARD_SATISFACTION_UNKNOWN`, nên v0 không vào `final-configs/` mà nằm ở `static-fallback-configs/`. Version con bị 4xx không được chạy worker, còn v0 tĩnh tiếp tục fuzz. Param của version con đó được nhớ trong `duplicate_parameters` để worker không bị tạm dừng lại vì chúng; chúng không được coi là đã kiểm chứng, và `summary.md` vẫn ghi là chưa xử lý. Hook không có config tĩnh vẫn bị chặn như cũ.
- **Hook chỉ có từ static:** `coordination/static_only.py` chạy một worker để chờ hook được đăng ký. Nếu hook đăng ký giữa run mà một candidate runtime của cùng handler đã có trong hàng đợi (kể cả khác method, vì method AJAX của runtime chỉ là mặc định), candidate static không chạy lại và có event `STATIC_HOOK_ALREADY_QUEUED`.
- **Static primary không dùng được:** nếu config PHUZZ cũ có trạng thái `failed` hoặc `no_input`, run vẫn chạy bằng AGT+DHRM, stderr in `STATIC_PRIMARY_UNAVAILABLE`, và `batch_state["static_primary"]["status"]` ghi trạng thái đó. Trạng thái `empty` (không có endpoint) vẫn là run hợp lệ.
- **`summary.md`:** đọc file này trước. Mỗi run tự sinh một trang tóm tắt: từng hook kết thúc ra sao, param nào static và Zend cùng thấy, param nào chỉ một bên có, và mục cần chú ý. Hook ghi `(chỉ static tìm ra)` là hook AGT+DHRM không thấy lúc đầu, chỉ thấy đăng ký khi chạy config static (`registration = registered_during_run`). Tạo lại cho run cũ (từ `phuzz-main/code/fuzzer`): `python -m online_linked.summary output/online-linked/<run-id>`.
- **`static-params.json` schema 2:** chỉ ghi khi bật static primary và có ZIP. Mỗi candidate có nguồn, nguồn gốc của từng param (`param_origin`) và các chỗ đọc tìm bằng regex (giá trị đã qua che giấu dữ liệu).
- **Báo cáo (`--experiment`, wrapper tự truyền khi static primary bật):** `--experiment --plugin-zip <plugin.zip>`, thêm `--run-conditions <run_conditions.json>` và `--agt-report <report.json>` nếu có. `--plugin-zip` bắt buộc và phải tồn tại, nếu không campaign dừng ngay trước khi tạo `batch-state.json`. Khi chạy:
  - mỗi trace Zend đọc input được gộp vào `batch_state["reach"]`, theo phase `replay`, `probe`, `contribution` hoặc `fuzz`. Trace có set param được chép, đã che, vào thư mục `evidence/` của candidate. Lỗi khi ghi reach chỉ in `REACH_RECORD_FAILED` và không đổi kết quả của candidate;
  - cuối mỗi candidate có tối đa 20 lượt kiểm tra đóng góp cho cả run (replay fuzz → baseline → fuzz, mỗi lượt tối đa 30 giây). Config replay của từng bước bị xoá ngay sau khi gửi, vì nó chứa giá trị fuzz thật;
  - cuối run ghi `batch_state["experiment"]` (run validity + run_conditions) và `evaluation.json` cạnh `batch-state.json`.
- **`metrics.queued`** đếm candidate đã chạy cộng candidate còn trong `pending_candidates` khi campaign dừng; `finished.ratio` chia cho số này.
- **Run không hợp lệ** khi có một trong các lý do: `STATIC_PRIMARY_UNAVAILABLE`, `CANDIDATE_CAP_EXCEEDED`, `DISK_FULL` (tmpfs > 95%), `REPLAY_INFRA_FAILURE` (> 20% replay lỗi hạ tầng), `WORKER_START_FAILURE`, `PARALLEL_CLEANUP_FAILURE` (có candidate `PARALLEL_CLEANUP_PENDING`: campaign dừng khi còn candidate chưa chạy), `AGT_GATEWAY_FAILURE` (kể cả khi thiếu report AGT), `ENVIRONMENT_NOT_RESET` (khi `run_conditions.json` không có `environment_reset: true`, ví dụ khi gọi campaign trực tiếp).
- **Che giấu dữ liệu:** `online_linked/redaction.py`. Cookie và header `Cookie`/`Authorization` thành đúng `"<redacted>"`; giá trị của param có tên chứa `pass`, `pwd`, `nonce`, `token`, `secret`, `key`, `auth`, `cookie`, `session`, `email`, `card` bị che; giá trị khác chỉ được ghi nếu là literal có trong code plugin. Đường dẫn REST trong URL chưa được che.

### Queue probe và provenance của evidence

Khi một probe chưa đủ điều kiện admission nhưng đã có artifact correlate được, coordinator giữ outcome `pending` gồm `candidate`, convergence report và evidence nguồn. Mỗi queue item có bản sao riêng; không dùng report hoặc request/Zend evidence của probe cuối cho các candidate trước đó.

Ví dụ: probe `a` có thể phát hiện candidate `c`; `c` được chạy với merged seed report và evidence của `a`, trong khi candidate `b` đã có trong queue vẫn giữ report/evidence ban đầu. Candidate mới chỉ được giữ pending cho tới khi có correlated runtime `read` hoặc guard access đúng callback/request/run và bucket; không tự admit `unexpected_parameters`.

Dedupe dùng parent/callback/context, source/location và toàn bộ input request (`query_params`, `body_params`, `json_params`, `cookies`), bỏ qua request ID và metadata. Vì vậy cùng candidate với input mới có thể retry trong `MAX_PROBE_ATTEMPTS`; cycle hoặc cùng input không lặp vô hạn. Deadline probe là phần ngân sách riêng, phần còn lại dành cho export/replay/handoff child; accepted evidence vẫn được giữ nếu probe sau timeout hoặc thất bại.

### Batch artifact reader và evidence gate

`online_linked.evidence.read_runtime_batch()` đọc request/Zend theo một lần `docker compose exec -T web php -r`; PHP trả đúng một envelope `pairs` + `stats`. Reader chỉ nhận JSON object hợp lệ, giữ nguyên kiểu scalar/object/list, kiểm tra `request_id`, tên file, `run_id`/`legacy_run_id` và `target_plugin`; lỗi transport, timeout hoặc payload hỏng đều fail closed. File `.json.tmp.*` không được coi là artifact cuối. Payload được chuyển dưới dạng JSON gốc trong envelope rồi decode bằng Python, tránh mất độ chính xác số nguyên lớn khi PHP encode lại.

Coordinator dùng reader này cho polling worker; production path không còn list/load từng file. `state.json` ghi `evidence_scan` gồm số file, số cặp, missing Zend, invalid payload, thời gian transport và ngân sách còn lại. Cặp chưa có Zend chỉ là `RETRY`; chỉ cặp correlate đầy đủ mới được đánh dấu seen và chuyển vào admission.

Sau khi v0 replay và callback/provenance đã đạt (v0 `replay_only` chỉ được phép probe), cặp request/Zend exact của v0 được giữ với `evidence_origin: v0_gate`. Coordinator khởi động worker trước, kiểm tra parent container, rồi đưa chính cặp gate đó qua `_handle_convergence_result()` trước polling batch đầu tiên. Probe lần đầu ghi `evidence_origin`, `request_id`, `remaining_budget_seconds` và `first_probe_delay_seconds`; origin `worker_poll` chỉ xuất hiện với evidence đọc từ batch sau đó. Parent checks, auth/provenance, deadline, baseline vẫn là điều kiện handoff; gate không thay thế chúng.

### Review và sửa bổ sung ngày 2026-09-14

Bản tối ưu thay việc gọi Docker đọc từng artifact bằng batch reader và tái dùng evidence gate sau worker startup. Review bổ sung đã sửa:

- **Giới hạn version:** gate kiểm tra `max_versions` trước khi xử lý convergence, tránh tạo thêm probe/child qua nhánh bỏ qua giới hạn của polling.
- **Dọn worker khi gate dừng:** nhánh terminal ngay sau gate gọi `_stop_active_worker()`, tránh để container tiếp tục chạy khi coordinator đã trả về.
- **Callback phụ:** evidence gate đi qua `_discover_runtime_candidates()` trước khi đánh dấu đã xử lý, giữ khả năng mở rộng callback từ runtime registry.
- **Độ chính xác payload:** PHP chuyển chuỗi JSON gốc qua `request_json`/`zend_json`; Python decode thành payload. Không encode lại giá trị request bằng kiểu số PHP, tránh làm tròn số nguyên lớn.
- **Kiểm tra parent:** khi caller truyền timeout, `docker inspect` trả nonzero hoặc output không hợp lệ phải báo `ParentInspectionError/PARENT_INSPECT_FAILED`; không coi trạng thái không xác định là parent còn chạy. Giữ hành vi legacy cho caller không truyền timeout.
- **Tên artifact:** host bắt buộc request và Zend có đuôi `.json`, bên cạnh kiểm tra basename, ID và loại file tạm.

Regression mới đã chạy đỏ trước sửa cho worker cleanup, giới hạn version/gate discovery, raw payload transport và parent inspection. Fixture parent đang chạy được sửa để trả `running` thay vì chuỗi rỗng.

Kết quả kiểm chứng tại lần review này:

| Suite | Pass | Fail | Skip |
|---|---:|---:|---:|
| `test_online_linked_coordinator.py` (lần cuối) | 89 | 0 | 0 |
| `test_online_linked_evidence.py` | 3 | 0 | 0 |
| `test_online_linked_export.py` | 6 | 0 | 0 |
| `test_generated_config_runner.py` | 39 | 0 | 0 |
| `test_probe_sender.py` | 15 | 0 | 0 |
| **Tổng test riêng biệt** | **152** | **0** | **0** |

Các suite chạy qua `python -m unittest discover -s tests -p <pattern>` tại `phuzz-main/code/fuzzer`, với outer subprocess timeout 180 giây. Coordinator được chạy lại sau sửa parent inspection: 89 test, 85.258 giây; tổng trên không cộng trùng các lần rerun. Kiểm tra PHP thật trong container với fixture tạm giữ nguyên số `18446744073709551617`, object rỗng và array rỗng. `git diff --check` đạt.

**Giới hạn bằng chứng:** chưa chạy lại campaign guest/auth sau các sửa bổ sung này. Artifact Luna trước review cho guest `cd9e607f2df97986` và auth `af97f05239823e82` có v1 replay Pass 2 `accepted=1,total=1`, nhưng kết thúc lần lượt `BUDGET_EXPIRED` và `RUNTIME_BATCH_READ_FAILED`. Những artifact đó không chứng minh runtime của bản sửa cuối. Verdict runtime vẫn **PARTIAL**, chưa chứng minh fuzz/coverage/CmpLog hoặc vulnerability discovery toàn tuyến.

### Hết budget khi đang đọc evidence (sửa bổ sung 2026-09-14)

Lượt `20260914T163603Z` có guest kết thúc `RUNTIME_BATCH_READ_FAILED` với detail `RUNTIME_BATCH_TIMEOUT`, dù đã tạo v1 và đạt replay Pass 2. Auth kết thúc ngoài bước đọc nên nhận `BOUNDED_ONLINE_COMPLETE`. Số đếm terminal vì vậy phụ thuộc thời điểm hết budget.

Đã tách `RuntimeBatchTimeout` khỏi lỗi transport khác. Chỉ timeout transport khi đồng hồ đã chạm deadline candidate mới được phân loại `BOUNDED_ONLINE_COMPLETE/BUDGET_EXPIRED`. Hết budget trước polling hoặc output đến sau deadline cũng kết thúc bounded; output muộn không được admit. Timeout khi còn budget, lỗi Docker và output hỏng vẫn là `NOT_VERIFIED`. Không đổi một lỗi terminal đã ghi trước đó thành thành công bounded.

Khi dừng do budget, giữ status và bằng chứng của version đã xác minh; worker vẫn được dừng theo lifecycle hiện có. `evidence_scan.last_attempt_complete=false` và `last_reason` ghi lượt đọc chưa hoàn tất; số đếm/thời gian scan trước đó, nếu có, thuộc lượt thành công trước. Bounded chỉ là hết thời gian chạy, không phải bằng chứng fuzz PASS. Không sửa ngược artifact cũ.

Regression bao phủ timeout tại deadline, output muộn, hết giờ trước polling, timeout sớm và lỗi Docker; kiểm tra không admit/mark-seen output muộn và không mất known_parameters. Suite `test_online_linked*.py`: 99 pass / 0 fail / 0 skip, 36.005 giây, outer timeout 180 giây. Regression output muộn và exception timeout cụ thể được kiểm tra lại sau khi siết assertion; `git diff --check` đạt. Chưa chạy lại campaign guest/auth sau thay đổi phân loại này.

### Direct argument và Zend raw-read evidence

Fixture direct-argument dùng lời gọi thật `hookphuzz_runtime_sink($_POST['data'])`, một helper depth riêng, direct/local reads và các control `isset`/`empty`. Với PHP compile thành root `FETCH_FUNC_ARG` rồi `FETCH_DIM_FUNC_ARG`, extension phải giữ provenance từ root fetch tới dimension read; `isset` hoặc `empty` không được đổi thành `read`, nhưng correlated guard có thể được dùng như presence input.

Fresh Docker gate sau rebuild extension ghi đủ `data`, `helper`, `direct`, `nested` và `local` raw `read`, đồng thời giữ `guard` là `isset` và `empty_guard` là `empty`, với `dropped_event_count=0`. Chi tiết version, image/source parity, opcode dump và raw event summary nằm trong `2026-09-13-online-linked-luna-results.md` (report lịch sử không có trong checkout này; chưa xác minh lại số liệu).

## 4. Cách chạy và ngân sách

Hướng dẫn ZIP, batch `-AllPlugins` và prerequisite: [run-wordpress-plugins.md](run-wordpress-plugins.md). Một batch ZIP chạy nhiều campaign riêng, tuần tự; `OnlineCampaignTimeoutSeconds` áp dụng từng plugin, không áp dụng tổng batch ZIP.

Từ 2026-09-21, `online-linked` là workflow duy nhất và là mặc định. Các mode
`default`, `seed-config`, `generated`, `zend`, `online` đã bị bỏ. Không còn menu
chọn mode; gọi không tham số vẫn chọn plugin tương tác. Khi có `-PluginSlug`
hoặc `-DryRun`, lệnh không hỏi tương tác. Zend luôn bật; `-UseZendDiscovery`
và `-NoFollowLogs` vẫn được nhận để các lệnh linked cũ tiếp tục chạy.
Các tùy chọn `-UseEntrypointPipeline`, `-GeneratedConfigTimeoutSeconds`,
`-ZendMaxIterations`, `-KeepDebugArtifacts` và setting `ZEND_MAX_ITERATIONS`
đã được bỏ vì chỉ phục vụ mode cũ.

Từ 2026-09-20, mã riêng của mode nằm trong package `fuzzer/online_linked/`.
Lệnh `phuzz.ps1 -Mode online-linked` vẫn giữ nguyên; wrapper gọi
`scripts/wordpress/invoke-online-linked.ps1`, rồi `python -m online_linked`.
Launcher giữ thư mục làm việc ở `phuzz-main/code` để Docker Compose phân giải
đúng đường dẫn, và chỉ thêm import path cho tiến trình này. Probe trong worker
chạy bằng `python -m online_linked.probe_sender` từ `/app`.

Phần chọn config ban đầu, hash và ghi artifact dùng chung nằm trong
`hook_energy/seed_generation/online_common.py`. Package linked không khởi tạo
coordinator của mode `online` cũ. Zend, CmpLog, convergence và request/auth vẫn dùng các thành phần chung. Gate mới ghi policy `callback_baseline_v1`; thư mục đầu ra giữ nguyên và state lịch sử được đọc theo gate cũ.

Từ `phuzz-main/code`, cần có Docker, `wp-cli.phar`, ZIP plugin và bootstrap config tương ứng. Ví dụ cho plugin đã có sẵn cục bộ:

```powershell
pwsh -NoProfile -File .\phuzz.ps1 -PluginSlug nmedia-user-file-uploader -OnlineTimeoutSeconds 60 -OnlineMaxVersions 3
```

Đây là lệnh chạy, không phải tuyên bố plugin đã PASS trên checkout hiện tại. Nếu tên plugin/config khác, thay bằng slug đã kiểm tra trên máy.

- Các giá trị thay đổi thường xuyên nằm trong [`phuzz.env`](../../phuzz.env). Comment trong file dùng tiếng Anh ngắn; sửa file này trước khi chạy.
- CLI flag vẫn được hỗ trợ và override `phuzz.env`; nếu thiếu key, wrapper dùng default trong loader.
- Bốn flag `Online*` là **ngân sách ban đầu**, không còn là hard cap. Loader defaults lần lượt: candidate `120s`, versions `2`, candidates `32`, campaign `3600s`.
- Snapshot `phuzz.env` ngày 2026-10-09: candidate `30s`, versions `9`, candidates `32`, campaign `3600s`, `HOOKPHUZZ_STOP_ON_VULN=0`. Dùng `-DryRun` để xem giá trị đã resolve; CLI > file > loader defaults.
- Initial ranges: seconds `1–120`, versions `1–20`, candidates `1–128`, campaign `1–86400`. Không có `0=unlimited` cho bốn budget. Version tính cả v0 và child attempt đã tạo dù replay thất bại.
- Initial queue được dedupe theo identity. Effective candidate capacity = `min(128, max(initial_max_candidates, initial_queue_size))`; 60 candidate đã biết với initial 32 có đủ 60 slots, không nhận thêm time/progress credit chỉ vì đã có trong seed.
- Progress được xác minh và dedupe có thể tăng thời gian/version/candidate slots, tối đa hard cap. Duplicate callback/retry không mua thêm budget. AJAX (kể cả nopriv) được ưu tiên bằng stable sort trước mỗi lần lấy queue item.
- `StopOnVulnCount` / `HOOKPHUZZ_STOP_ON_VULN`: `0` không dừng theo số finding; các budget và gate khác vẫn hiệu lực.
- `OnlineStaticParams` / `ONLINE_STATIC_PARAMS`: `1` dùng ZIP của plugin đang chạy để gợi ý giá trị nhánh cho AJAX (mục "Gợi ý param tĩnh cho AJAX"); mặc định `0`.
- Không admit evidence/trial/gate đến sau deadline. Replay child diễn ra khi parent còn chạy; chỉ sau callback baseline đạt mới dừng parent và start child nếu còn ngân sách.
- Các lệnh Docker đang thực thi và cleanup vẫn có timeout riêng; thời gian thực tổng cộng có thể vượt ngân sách fuzz. Không coi `60` là giới hạn wall-clock cứng cho toàn lệnh.
- Coordinator dừng candidate khi nhận exit code `1337 % 256 = 57`. Batch hiện tiếp tục candidate khác; cần kiểm chứng marker vulnerability giữa các candidate trước khi coi từng kết quả là phát hiện độc lập.
- Runtime child cập nhật registry theo batch; coordinator luôn nạp lại file vào web container trước replay candidate kế tiếp. Refresh lỗi chặn child.

### Initial budget và hard cap

| Initial flag / env | Loader default | Hard cap (cố định trong Python coordinator) |
| --- | ---: | --- |
| `-OnlineTimeoutSeconds` / `ONLINE_TIMEOUT_SECONDS` | 120s | Không có; chỉ bị chặn bởi campaign |
| `-OnlineMaxVersions` / `ONLINE_MAX_VERSIONS` | 2 | `max(20, 4 × initial versions)` |
| `-OnlineMaxCandidates` / `ONLINE_MAX_CANDIDATES` | 32 | 128 |
| `-OnlineCampaignTimeoutSeconds` / `ONLINE_CAMPAIGN_TIMEOUT_SECONDS` | 3600s | 86400s |

Mặc định không tự sinh hard candidate time; hard versions với env snapshot là 36, loader default là 20. Không có flag để đổi hard cap. PowerShell wrapper chưa expose `--resume`; muốn dùng phải gọi Python coordinator với context Docker phù hợp. Đọc `budget`, `budget_progress`, `effective_max_candidates`, `pending_candidates` và `stop_reasons`; không chỉ nhìn giá trị initial.

Candidate khởi đầu với cửa sổ `W = max_seconds`. Param mới được admit gia hạn tới `max(deadline, now + W + 3 * sender_seconds)`, chặn bởi campaign. Burst cùng thời điểm không cộng dồn cửa sổ; cùng callback và `(name, source, location)` chỉ nhận credit một lần. Pending name không cấp thời gian; callback mới chỉ cấp campaign work. Sau probe hợp lệ, ưu tiên callback baseline rồi tiếp tục pending trong cùng run; HTTP lỗi có guard thì thử guard với allowance mới. Gate/correlation không đổi.

Hết cửa sổ ghi `NO_NEW_PROGRESS` (khi bật `ONLINE_PARALLEL=1` thì vào [giai đoạn song song](#giai-đoạn-fuzz-song-song-n-node-opt-in-2026-11-13) trước, hết Parallel mới ghi); còn pending thì `PARTIAL` và xuất draft `.partial.json` riêng, `fuzzing_ready=false`. Đây không phải tìm hết param hoặc fuzzing PASS. Count/version và campaign caps vẫn áp dụng.

### Checkpoint và resume

`batch-state.json` lưu queue, registry snapshot/hash, progress keys và remaining budget; state từng candidate lưu config/replay hashes, pending work, lineage và reports. `--resume` dùng lại cùng run ID/output root, bỏ candidate đã hoàn tất và xác minh lại gate bằng request/worker identity mới trước pending probes. Config đã công bố vẫn bất biến.

Checkpoint và batch context dùng `budget_policy=progress_idle_v1`. Checkpoint policy cũ bị từ chối; tạo run mới, không tự migrate.

Resume kiểm tra seed, bootstrap, registry, plugin/service/config root và budget context. Checkpoint tạo trước khi bỏ cờ COOKIE và các cờ `--hard-*` (2026-12-23) có budget context khác nên không resume được; tạo run mới. Không đổi budget hoặc sửa config cũ để ép resume. Thời gian offline bị trừ khỏi budget còn lại; resume không cấp một campaign mới. Hết hard budget thì resume không tạo thêm thời gian.

Từ `phuzz-main/code/fuzzer`, mẫu lệnh cho **run đã có**, thay mọi placeholder bằng input/context ban đầu:

```powershell
# COMPOSE_FILE phải gồm base compose và override của đúng plugin/Zend setup.
python -m online_linked --suggested-seeds <original-seeds.json> --bootstrap-config <original-bootstrap.json> --config-root <original-config-root> --output-root <original-output-root> --plugin-slug <slug> --legacy-run-id <original-run-id> --callback-registry <original-registry.json> --max-seconds <initial-seconds> --max-versions <initial-versions> --max-candidates <initial-candidates> --campaign-seconds <initial-campaign-seconds> --resume
```

Truyền lại service nếu run gốc có. Với run bật Parallel, thêm `--parallel --parallel-nodes <original-nodes> --parallel-seconds <original-seconds>` để giữ cấu hình ban đầu cho phần campaign còn lại. Runner xóa override tạm khi kết thúc, nên khôi phục cùng Compose context trước khi dùng Python `--resume`.

### Discovery từ error response

Pending probe có thể giữ Zend reads sau HTTP 400–599 nếu request/Zend/callback/method/auth được tương quan đầy đủ (`allow_error_responses=True` trên đường probe). Điều này giúp nhận input được đọc trước khi plugin trả lỗi. V0/final child replay không bật nới gate này; final config mới vẫn cần callback baseline hợp lệ, config hash đúng và `fuzzing_ready`; state lịch sử giữ gate Pass 2 đã lưu. HTTP lỗi hay callback reached riêng lẻ chưa đủ export.

## 5. Artifact và cách đọc kết quả

**Gom finding theo candidate (2026-11-23).** Mặc định `HOOKPHUZZ_STOP_ON_VULN=0`: worker vẫn chạy vuln check (XSS, SQLi, PathTraversal…) nhưng không thoát `1337`, nên coordinator không đặt `VULN_FOUND`. Worker ghi finding của chính nó vào `/shared-tmpfs/fuzzer-findings/<worker_run_id>.json`; còn `output/workers/fuzzer-<node_id>` bị worker kế tiếp dùng cùng node ID xóa đi. Vì vậy khi mỗi candidate kết thúc (mọi `terminal_status`), batch đọc các file có tên và `run_id` bên trong bằng run ID của candidate, hoặc bắt đầu bằng run ID đó cộng `-`, chép file có finding vào `<run>/findings/<worker_run_id>.json` và ghi `candidates[].vulnerability_findings` gồm `status` (`done`/`failed`), `count`, `by_type`, `artifacts`, `unreadable`. Bản sao giữ nguyên giá trị JSON của worker (số nguyên lớn, kiểu object như `{}`, Unicode), nhưng host ghi lại file nên byte có thể khác bản gốc. Cuối run in dòng `Online-linked vulnerability findings` kèm số artifact đã lưu, số candidate gom lỗi và số candidate chưa từng được gom (thiếu `vulnerability_findings`, ví dụ candidate kết thúc trước khi có tính năng này). Chạy mới (không `--resume`) với `--legacy-run-id` đã có `batch-state.json` hoặc finding trong `<run>/findings` sẽ bị từ chối, để không báo finding của batch cũ. Vì tmpfs dùng chung cho mọi `--output-root` trong cùng Compose project, và run ID của worker không đủ để phân biệt batch (ví dụ `run-alt-...` hay `run-candidate-001-alt-...` đều trông như candidate của batch `run`), mỗi chạy mới sinh một token ngẫu nhiên (`uuid4`, 32 ký tự hex chữ thường), lưu ở `batch-state.json` → `finding_run_token` trước khi khởi chạy worker và truyền cho mọi worker (node 1 và các node song song, cùng `worker_start_command`) qua `HOOKPHUZZ_FINDING_RUN_TOKEN`. Worker ghi vào `/shared-tmpfs/fuzzer-findings/<token>/<worker_run_id>.json` (token là một thư mục, nên tên file worker giữ nguyên chiều dài) và ghi token vào JSON (`run_token`). Hai batch trùng `--legacy-run-id` và `worker_run_id` vì vậy giữ hai file riêng. Cả hai đường đọc đối chiếu định danh trong JSON: collector chỉ đọc thư mục của token và chỉ nhận file có đúng `run_token` cùng `run_id` thuộc candidate; thư mục token chưa tồn tại cho kết quả rỗng, file hỏng trong thư mục của token được đếm vào `unreadable`, còn file của token khác không ảnh hưởng. Coordinator (đính kèm finding khi worker thoát `1337`) chỉ nhận payload có đúng `run_token` và `run_id` của worker; sai định danh hoặc không đọc được thì không đính kèm và ghi `finding_artifact_error` (`FINDING_ARTIFACT_IDENTITY_MISMATCH` hoặc lỗi đọc), verdict vẫn theo exit code. Caller không có token (ví dụ generated config runner) vẫn dùng file phẳng `<worker_run_id>.json` như cũ. `--resume` giữ nguyên token. Checkpoint đã có token nhưng tạo trước khi có thư mục theo token (worker ghi file phẳng mang token) bật chế độ tương thích: collector và coordinator đọc thêm file phẳng, chỉ khi JSON khớp cả token và run ID, và chỉ khi worker đó chưa có bản hợp lệ trong thư mục token (file phẳng hỏng không bị đếm). Checkpoint chưa có token được cấp token mới; bản đã lưu trong `<run>/findings` không có token vẫn được giữ, bản mang token khác bị loại, còn artifact trong tmpfs chỉ được nhận khi có đúng token mới. Không chặn chạy mới vì tmpfs còn finding, và mọi `--legacy-run-id` (kể cả có `-candidate-`) đều dùng được. Giới hạn: file hỏng còn lại trong tmpfs vẫn bị đếm vào `unreadable` của candidate trùng tên. Không đổi `terminal_status` và không đổi quy tắc purge. Finding là kết quả của vuln check, chưa phải lỗ hổng đã xác minh: PathTraversal có thể là dương tính giả. Khi resume, file đã lưu ở `<run>/findings` vẫn được tính và hợp nhất theo `worker_run_id` với lượt gom mới, nên tmpfs trống sau khi khởi động lại không làm mất finding cũ. Mỗi lượt gom có timeout tối đa 60 giây và không vượt quá thời gian campaign còn lại. Nếu candidate kết thúc khi campaign đã hết ngân sách thì không gom, ghi `status: failed` với `error: FINDING_COLLECT_BUDGET_EXPIRED`; finding vẫn nằm trong tmpfs tới khi Docker khởi động lại. Lỗi đọc hoặc ghi file (`FINDING_WRITE_FAILED`) cũng chỉ được ghi lại, không chặn batch; khi ghi bản mới thất bại, báo cáo vẫn trỏ tới bản đã lưu trước đó. File hỏng, `run_id` không phải chuỗi hoặc `findings` không phải danh sách được đếm vào `unreadable` và làm `status` thành `failed`. Khi resume chỉ mở file trên host có tên bắt đầu bằng run ID của candidate.

**Dọn tmpfs theo candidate (2026-11-19).** Request artifact (`/shared-tmpfs/hook-coverage/requests`) và Zend artifact (`/shared/opcode-events`) nằm chung một tmpfs 1 GB trong RAM của VM Docker. Khi một candidate kết thúc với `BOUNDED_ONLINE_COMPLETE` hoặc `NOT_VERIFIED`, batch xóa các artifact có `run_id` bằng run ID của candidate, hoặc bắt đầu bằng run ID đó cộng dấu `-` (ví dụ `-v0`, `-v2-n3`, `-v1-replay`), và có `target_plugin` khớp plugin. Không xóa request bootstrap, `total_coverage.json`, `fuzzer-findings`, cũng như artifact của candidate `PARTIAL` (còn có thể resume hoặc còn node) và `VULN_FOUND` (giữ để tái hiện). Kết quả ghi ở `batch-state.json` → `candidates[].runtime_artifact_purge`. `status` là `pending` (đã lưu cùng trạng thái cuối, chưa xóa xong), `done` (đã xóa hết, kèm `deleted_requests`, `deleted_zend`, `failed`, `freed_bytes`) hoặc `failed` (lệnh xóa lỗi và có `error`, hoặc còn file không xóa được khi `failed > 0`). `--resume` xóa lại các candidate còn `pending` hoặc `failed` trước khi chạy tiếp hàng đợi. Mỗi lần thử lại có timeout tối đa 60 giây và không vượt quá thời gian campaign còn lại. Khi hết ngân sách, các lần còn lại bị bỏ qua và giữ nguyên trạng thái. Checkpoint lúc đó có `remaining_seconds = 0`, nên `--resume` thường không bao giờ thử lại được nữa. Để dọn phần còn lại, chạy đúng lệnh Python `--resume` của run đó và thêm `--purge-only`. Lệnh này chỉ thử xóa lại các candidate `pending`/`failed` (mỗi candidate tối đa 60 giây, không tính vào ngân sách campaign), lưu checkpoint rồi thoát. Lệnh không chạy hàng đợi, không đổi `campaign_status`, và không đồng bộ callback registry vào container. Mã thoát là `0` khi không còn purge `pending`/`failed`, là `1` khi vẫn còn. Không dùng được `--purge-only` khi thiếu `--resume` hoặc khi có `--keep-runtime-artifacts`. Lỗi khi xóa chỉ được ghi lại, không chặn batch. File Zend chỉ bị xóa khi `run_id` và `target_plugin` của chính nó khớp, kể cả khi trùng tên với request vừa xóa. Exporter chỉ đọc bản copy trên host nên không bị ảnh hưởng. Muốn giữ artifact để phân tích sau run thì đặt `ONLINE_KEEP_RUNTIME_ARTIFACTS=1`, `-OnlineKeepRuntimeArtifacts 1` hoặc `--keep-runtime-artifacts`.

```text
fuzzer/output/online-seed-generation/<run-id>/suggested_seeds.json
fuzzer/output/online-linked/<run-id>/batch-state.json
fuzzer/output/online-linked/<run-id>/final-config-summary.json
fuzzer/output/online-linked/<run-id>/final-configs/*.json
fuzzer/output/online-linked/<run-id>/campaigns/<storage-id>/state.json
fuzzer/output/online-linked/<run-id>/campaigns/<storage-id>/events.jsonl
fuzzer/output/online-linked/<run-id>/campaigns/<storage-id>/versions/vN/
fuzzer/configs/online-linked/<plugin-slug>/<storage-id>/versions/vN/vN-config.json
fuzzer/configs/online-linked/<plugin-slug>/<storage-id>/versions/vN/replay/vN-replay.json
fuzzer/output/online-linked/<batch-run-id>/callback-registry.json
```

`storage-id` của candidate là 16 ký tự đầu SHA-256 của candidate run ID để giảm độ dài đường dẫn Windows. Run ID đầy đủ vẫn nằm trong state/evidence. Lấy `state_path` từ từng dòng `batch-state.json`, không tự ghép tên thư mục từ plugin/hook. Batch state ghi `max_candidates`, `campaign_seconds`, `campaign_status`, expansion events và lineage của candidate runtime. Wrapper in batch state và `state_path` thực tế.

| Trạng thái/lý do | Cách hiểu |
| --- | --- |
| `complete_with_skips` | Batch đã xử lý hết hàng đợi nhưng có candidate lỗi/chưa xác minh hoặc child bị chặn. CLI trả 0 để wrapper hoàn tất; xem trạng thái và mã lỗi từng candidate, không coi đây là xác minh PASS. |
| `BOUNDED_ONLINE_COMPLETE` / `BUDGET_EXPIRED` | Kết thúc phần chạy có giới hạn; không chứng minh discovery đã đầy đủ hay có vulnerability. |
| `PARTIAL` / `PARALLEL_CLEANUP_PENDING` | Batch chờ xác nhận launcher/worker cũ đã dừng. Mở candidate state để xem `stop_error` và `verdict_before_cleanup`, rồi dùng resume cùng run. |
| `NOT_VERIFIED` / `V0_PREREQUISITE_GATE_FAILED` | Chưa có v0 thỏa điều kiện; cần xem seed, method, callback và config. |
| `NOT_VERIFIED` / `WORKER_STOP_FAILED` | Không xác nhận được worker đã dừng; giữ tên container, chặn handoff, trả mã lỗi. Xem `stop_error`. |
| `NOT_VERIFIED` / `CHILD_REPLAY_FAILED` | Chỉ còn ở state lịch sử hoặc khi không có pause: callback baseline của child không đạt, lý do nằm ở `terminal_reason` của version. Từ 2026-11-09, child trượt khi parent đang pause chỉ ghi lỗi trên child; parent được resume và candidate tiếp tục. |
| `PARAMETER_REPLAY_NOT_VERIFIED` / `REPLAY_TRANSPORT_NOT_VERIFIED` | `terminal_reason` của child: replay thiếu bằng chứng Zend cho một field mới (`unverified_parameters`), hoặc lỗi gửi/status lệch. Parent tiếp tục fuzz. |
| `NO_NEW_FUZZABLE_TARGET` / `VERIFIED_FIELD_NOT_IN_CONFIG` | Child đã replay đạt nhưng không có field fuzzable mới so với parent, hoặc config con thiếu field đã xác minh; không chuyển config. |
| `PARENT_PAUSE_NOT_ACKNOWLEDGED` | Event `DEFERRED` của discovery: worker không ACK đúng token kịp (`WORKER_PAUSE` ghi `PAUSE_ACK_TIMEOUT`, `PAUSE_WORKER_EXITED`…). Batch được giữ để thử lại. |
| `NOT_VERIFIED` / `PAUSE_RELEASE_FAILED` | Không gỡ được pause của worker còn chạy; dừng candidate thay vì để worker treo. |
| `NOT_VERIFIED` / `CHILD_WORKER_START_FAILED` hoặc `PARENT_WORKER_RESTART_FAILED` | Lỗi khởi động worker; không được ghi thành hoàn thành bình thường. |
| `not_started_budget_expired` | Config có thể đã được tạo hoặc replay, nhưng worker chưa khởi động vì hết ngân sách. |
| `VERSION_LIMIT_REACHED` | Hết lượt version; xem max_versions và attempts, không nhầm với số file cuối. |
| `TRIAL_INPUT_SET_NOT_VERIFIED` / `TRIAL_MISSING_PARAMETER_READS` | Chỉ có trong state lịch sử trước 2026-11-02 (coherent trial đã bỏ, xem mục 5.1). Code hiện tại không sinh reason này. |
| `NO_SEMANTIC_PROGRESS` | Proposal tương đương bị bỏ qua; không tiêu thêm child version. |
| `ADMITTED_FROM_TRACE` | Probe từng field bị bỏ (`SKIPPED`) vì field đã được nhận từ trace batch cùng method. Không phải lỗi. |
| `GATE_NOT_VERIFIED` | Exporter không thấy callback baseline hợp lệ; khác với lỗi admission ban đầu V0_PREREQUISITE_GATE_FAILED. |
| `NO_NEW_ZEND_PARAMETER` | Quan sát đó không bổ sung tham số; không chứng minh không còn nhánh chưa khám phá. |
| `ACTION_EXPANSION_SETUP_REQUIRED` | Registration có thật nhưng thiếu direct-HTTP mapping, method/route evidence hoặc prerequisite replay; không tạo request suy đoán. |
| `CALLBACK_REGISTRY_REFRESH_FAILED` | Registry child không nạp lại được vào web container; child candidate bị chặn. |
| `CANDIDATE_BUDGET_EXPIRED` / `CAMPAIGN_BUDGET_EXPIRED` | Batch dừng mở rộng theo cap candidate hoặc wall-clock campaign; timeout từng candidate vẫn độc lập. |
| `PARTIAL` | Còn pending work hoặc chạm budget/cap. Có thể vẫn có config đã callback baseline đạt; không phải discovery đầy đủ. |
| `HARD_CANDIDATE_COUNT_CAP` / `HARD_CAMPAIGN_TIME_CAP` / `HARD_VERSION_CAP` | Chạm hard cap; giữ pending/checkpoint. `HARD_CANDIDATE_TIME_CAP` chỉ còn trong kết quả của run cũ. Tăng initial flag không tự sửa prerequisite hay replay failure. |
| `FILESYSTEM_PATH_UNSUPPORTED` | IO preflight không tạo/ghi/replace/đọc/xóa được file thử; xem operation, path length và path. |
| `EXPORT_FAILED` | Lỗi ghi/đọc/archive config cuối; giữ batch-state/source và trả exit 2. Thư mục export có thể mới hoàn tất một phần. |
| `VULN_FOUND` | Worker báo điều kiện dừng vulnerability; đối chiếu run, request và artifact để xác nhận phát hiện tương ứng. |

Lỗi xác minh candidate ghi `NOT_VERIFIED`; budget/cap có thể ghi `PARTIAL` hoặc bounded với reason riêng. Batch tiếp tục candidate khác khi còn ngân sách. Exit 0 còn bao gồm `PARTIAL`/`complete_with_skips`; lỗi input chung hoặc export trả lỗi. Đọc từng state trước khi kết luận.

### 5.1. Lịch sử coherent replay-input trial (đã bỏ 2026-11-02)

Phần này giữ snapshot cũ để đọc artifact lịch sử; các helper/trial/CLI nêu dưới không còn là luồng hiện hành.

Khi convergence phát hiện tham số mới, coordinator dựng một context đầy đủ rồi kiểm tra nó qua parent trước khi công bố child. Các lần kiểm tra nằm riêng dưới:

```text
fuzzer/configs/online-linked/<plugin-slug>/<storage-id>/replay-input-trials/<attempt>/tN.json
fuzzer/output/online-linked/<run-id>/campaigns/<storage-id>/replay-input-trials/<attempt>/tN/{request,zend}/
```

Có tối đa 4 trial cho một attempt: context ban đầu và tối đa 3 điều chỉnh. Trial dùng cùng deadline của candidate, không tiêu hao `OnlineMaxVersions`, không ghi đè parent hay version đã công bố, và không khởi động worker child. Mỗi trial phải có request/Zend pair cùng request ID, run ID, plugin, callback, method, auth context và transport đã chứng minh; callback reached hoặc HTTP status thành công riêng lẻ không đủ. Pass 2 cũng phải đạt `accepted == total > 0` khi toàn bộ expected parameters đã được xác minh.

Chỉ request của trial xác minh đủ toàn bộ expected set mới được dùng làm seed nguyên context cho child. Khi đó coordinator mới ghi `vN-config.json`, tạo replay config, rồi chạy handoff/replay/Pass 2 hiện có. Nếu final gate thất bại, child vẫn `NOT_VERIFIED`; trial thành công không thay thế gate cuối.

CMPLOG chỉ được dùng để điều chỉnh một field đã có transport hợp lệ khi response hợp lệ chỉ thiếu parameter read. Hint sai correlation, transport mơ hồ hoặc field fixed/nhạy cảm bị bỏ qua. Lỗi callback/method/auth/artifact, parent exit/inspection timeout và sender timeout chặn việc tiếp tục thử hint; không được dùng hint để bỏ qua lỗi xác minh. State của trial lưu identity/path/provenance đã lọc; không đưa giá trị cookie/token vào log chẩn đoán. Raw artifact và config có thể chứa dữ liệu request, nên không chia sẻ nguyên gói khi chưa kiểm tra dữ liệu nhạy cảm.

#### Đã sửa gì, và vì sao cần sửa?

Một **probe** là request thử đọc một tham số. Một **trial** là request kiểm tra toàn bộ bộ giá trị định dùng cho config con. Hai tham số đọc được ở hai probe riêng chưa chắc cùng đọc được khi ghép vào một request.

Ca lỗi thực tế trên Show All Comments 7.0.0:

| Bước | Input đáng chú ý | Kết quả |
| --- | --- | --- |
| Probe riêng | `post_id=probe`, không gửi `post_type` | Có đọc `post_id`; CMPLOG ghi so sánh với `1`. |
| Bộ ghép cũ cho v1 | `post_category=probe`, `post_id=probe`, `post_type=probe` | Chỉ đọc `post_category` và `post_type`; mất nhánh đọc `post_id` trong vòng lặp bài viết. |
| Trial điều chỉnh | Dùng hint `post_type: probe → post` từ CMPLOG của request đã tương quan | Phải gửi request mới và xác minh lại cả ba tham số; hint tự nó không chứng minh thành công. |

Trước sửa, coordinator ghép giá trị từ từng probe rồi tạo v1 ngay. Final replay thiếu `post_id`, Pass 2 đạt `0/1`, v1 bị từ chối. Sau sửa, coordinator kiểm tra và điều chỉnh bộ ghép trước khi tạo v1:

```text
Probe riêng → bộ input ghép → trial t0
    ├─ Đủ bằng chứng cho toàn bộ tham số → lấy nguyên request này làm seed
    └─ Thiếu lần đọc tham số → hint CMPLOG → trial kế tiếp, tối đa t3
Seed đã xác minh → tạo child immutable → final replay + Pass 2 → start worker
```

Các giá trị `post` và `1` ở ví dụ là dữ liệu runtime của ca này, không được hardcode trong discovery. CMPLOG trong worker vẫn phục vụ mutation như trước; helper mới sử dụng CMPLOG cho bước chuẩn bị input replay, không tự thêm tham số hoặc thay điều kiện export.

Mỗi proposal chỉ được ghép từ các probe có cùng request/run/input context. Nếu trial của proposal mới nhất thất bại, coordinator bỏ proposal đó nhưng giữ các candidate runtime độc lập còn pending và thử lại qua cùng admission/provenance/replay/Pass 2 gates. Không lấy union field/value từ các request không cùng xuất hiện; khi không còn pending work hợp lệ, parent chết hoặc hết deadline thì kết thúc fail-closed.

Ba điều chỉnh sau review:

- Trial thất bại không sinh hint mới vẫn phải thử phương án đã có trong queue; chỉ hết queue hoặc hết giới hạn mới dừng tìm kiếm.
- Không ép response phải là HTTP 200. HTTP 201 không bị loại chỉ vì status; vẫn cần callback, correlation và Pass 2 đạt.
- Với event `REQUEST`, kiểm tra bucket thực tế thay vì chỉ đếm transport được phép chỉnh. Trùng tên ở query/body phải bị từ chối khi chưa xác định được nguồn duy nhất.

#### Người chạy cần đọc gì khi vẫn bị chặn?

1. Mở `batch-state.json`, lấy `state_path` của đúng candidate guest/auth; không dùng state của lượt khác.
2. Trong state, đọc `replay_input_trials`: mỗi attempt có `trials`, `missing_parameters`, `pass2_verification`, `queued_adjustments` và đường dẫn artifact. Khi đã chọn được input, xem `selected_trial`.
3. Đối chiếu request và Zend cùng request/run ID. Có `comparison_events` chỉ chứng minh đã ghi so sánh; cần trial kế tiếp chứng minh giá trị được thử và đủ parameter reads.
4. Nếu có v1, xem `replay_input_trial` để biết seed đến từ trial nào, rồi kiểm tra `replay_result` và worker status riêng. Trial đạt chưa chứng minh worker đã chạy.

| Reason | Ý nghĩa / bước kiểm tra |
| --- | --- |
| `TRIAL_INPUT_SET_NOT_VERIFIED` | Input thiếu lần đọc và không còn phương án trong queue. Xem missing parameters và hint bị loại. |
| `REPLAY_INPUT_TRIAL_LIMIT_REACHED` | Đã dùng hết tối đa 4 trial; chưa xác minh được bộ input. |
| `TRIAL_ARTIFACT_CORRELATION_FAILED` / `TRIAL_IDENTITY_CORRELATION_FAILED` | Sai/thiếu bằng chứng tương quan request, run hoặc identity; không chữa bằng đổi giá trị. |
| `TRIAL_PASS2_VERIFICATION_FAILED` | Verifier chưa xác nhận đầy đủ; không được hạ expected set để ép đạt. |
| `PARENT_CHECK_TIMEOUT` / `BUDGET_EXPIRED` | Không đủ bằng chứng parent còn hoạt động hoặc đã hết thời gian; không reset budget để chạy tiếp ngầm. |
| `GATE_NOT_VERIFIED` khi export | Phiên bản không đạt gate/Pass 2 để xuất. v0 `replay_only` có thể đã qua gate khởi động nhưng không có Pass 2, nên vẫn bị bỏ qua. |

#### Chỉ dẫn cho agent bảo trì

| Việc cần lần theo | File / hàm |
| --- | --- |
| Ghép input và chỉ công bố child sau trial | [coordinator.py](../../fuzzer/online_linked/coordinator.py): `_handle_convergence_result` |
| Queue, deadline, sender, ghi artifact và xác minh trial | Cùng file: `_verify_replay_input_trials`, `_trial_identity_complete`, `_trial_parameter_verified` |
| Chọn điều chỉnh một field từ evidence, không IO | `replay_inputs.py` (đã xóa): `propose_replay_inputs` |
| Handoff và gate cuối giữ nguyên vai trò | Coordinator: `handoff_to_next_worker`; [export.py](../../fuzzer/online_linked/export.py): `_verified_config` |
| Regression queue/HTTP/correlation và vòng đời child | [test_online_linked_coordinator.py](../../fuzzer/tests/test_online_linked_coordinator.py) |
| Regression lọc hint và xung đột REQUEST | `test_online_linked_replay_inputs.py` (đã xóa) |

Giữ các bất biến: tối đa 4 trial mỗi attempt, dùng chung deadline candidate, không tính trial thành version; không sửa config đã công bố; không thay auth/fixed field bằng CMPLOG; không thu nhỏ tập expected parameters; không start child trước final gate. Helper phải chọn từ bằng chứng runtime, không đọc source plugin để đoán giá trị. Phạm vi sửa này không thay cờ CLI, default budget hoặc chính sách dừng khi gặp vulnerability.

#### Bằng chứng kiểm chứng ngày 16/09/2026

- **Trước sửa:** batch `show-all-comments-in-one-page-20260916T094450Z`; cả guest/auth `CHILD_REPLAY_FAILED`, v1 Pass 2 `0/1`, thiếu `post_id`.
- **Runtime sau thêm coherent trial, trước ba điều chỉnh review:** batch `show-all-comments-in-one-page-20260916T113544Z`; guest storage ID `0c51379561f0da05`, auth `ed0dfed029c14162`. Cả hai t0 thiếu read, t1 Pass 2 `1/1`; final v1 replay `1/1`, worker đã khởi động, xuất 2 final config. Campaign ghi `CANDIDATE_BUDGET_EXPIRED`; tín hiệu `VULN_FOUND` không tự chứng minh vulnerability hoặc coverage đầy đủ.
- **Sau ba điều chỉnh review:** chạy lại 5 suite replay-inputs/coordinator/probe-sender/CMPLOG/exporter: **128 pass, 0 fail, 0 skip**; `git diff --check` đạt. Chưa chạy lại Docker/runtime sau ba điều chỉnh; không dùng batch trước đó làm bằng chứng runtime của bản cuối.
- Bản tái hiện: ZIP 7.0.0 SHA256 `adc03dffa9192759cf81ecb3599abce19051207fed76d1117cfbbbda1bbb4924`, PHP `b3b65877f6fb0a936edc6efbe1e1cf5dbdbbeedb6b588fa0be6f216f846ca593`. Bản 7.0.1 chưa được chạy lại trong patch này. Cùng Git commit chưa đảm bảo hai máy dùng cùng ZIP plugin.

Artifact nằm dưới `fuzzer/output/online-linked` và không được commit cùng code. Nếu artifact không còn, trạng thái là thiếu bằng chứng để kiểm tra lại, không phải PASS.

## 6. Final configs

Cuối batch, config được gom vào thư mục phẳng:

```text
fuzzer/output/online-linked/<batch-run-id>/final-configs/fuzzer-config.<hook>.<identity-hash>.json
```

Exporter xét **mọi version hợp lệ** theo thứ tự số giảm dần (`v10` trước `v2`). Mỗi version mới cần `fuzzing_ready`, gate `passed=true`, baseline evidence/identity và config hash đúng. Theo từng policy:
- `callback_baseline_v1` chấp nhận HTTP 2xx hoặc redirect `301/302/303/307/308` đủ bằng chứng. Redirect phải cùng origin, tránh `wp-login.php`, có guard quyền và nonce dưới cùng callback trong harness, có Zend read/isset input nghiệp vụ sau lần đọc nonce xác định từ referer guard, và có `Location` khớp artifact. Replay con còn so status và `Location` của sender với artifact. Với `wp_verify_nonce()` gọi trực tiếp, override chỉ ghi lượt đọc nonce khi đúng một field trong `$_REQUEST` mang giá trị được kiểm (ví dụ `nonce` của Ninja Forms OAuth); nhiều field trùng giá trị hoặc nonce không lấy từ request thì vẫn chặn. [Redirect gate](../../fuzzer/online_linked/redirect_gate.py).
- `parameter_replay_v1` bỏ điều kiện 2xx nhưng kiểm lại Zend proof của từng `verified_parameters`. Callback trong proof phải trùng `canonical_callback` của version (coi `->` và `::` là như nhau), và proof phải phủ đủ field mà version thêm so với `parent_version`.
- State lịch sử không có policy vẫn cần Pass 2 `accepted == total > 0`.

Probe/replay-only bị loại. Version mới lỗi không làm mất bản cũ hợp lệ.

Context khác fixed value, method, auth, transport hoặc field không tương thích được giữ riêng. Hai config tương đương chỉ xuất một file; provenance request/run tạm không tạo duplicate. Bản tăng tham số `{a}` → `{a,b}` chỉ thay thế bản cũ khi known-parameter set và mọi field/selector cũ được giữ tương thích; không merge hai nhánh thành một request.

File đầu giữ tên không có version suffix; bản bổ sung dùng `.vN.json`, collision khác bytes dùng hash suffix. `final-config-summary.json` ghi `exported_configs`, `equivalent_versions`, `superseded_versions`, `skipped_versions`, `state_path` và observed/verified/pending parameters. `selected_version`/`config_path` chỉ giữ đại diện mới nhất để tương thích, không phải danh sách đầy đủ.

Export copy nguyên byte. Export lại/resume tái dùng file cùng bytes, không ghi đè bytes cũ; export trước đã bị bản mới bao phủ được chuyển vào `final-configs/superseded/`. Chọn file flat `final-configs/*.json` theo summary hiện tại; archive không thuộc tập active. Lỗi IO trả `EXPORT_FAILED`, giữ state/source nhưng folder có thể chứa kết quả một phần.

Đây là tổng hợp evidence đã lưu, không chạy lại replay/fuzzing. Không có config vẫn là kết quả hợp lệ; summary `PARTIAL` hay `NOT_ASSESSED` không tuyên bố khám phá đủ mọi nhánh. Chi tiết [export contract](../../fuzzer/online_linked/README.md).

## 7. Source map và kiểm chứng

| Thành phần | Source |
| --- | --- |
| CLI, chọn plugin/batch và load env | [phuzz.ps1](../../phuzz.ps1), [read-phuzz-env.ps1](../../scripts/wordpress/read-phuzz-env.ps1) |
| Docker, bootstrap, export seed/registry | [run-wordpress-phuzz.ps1](../../scripts/wordpress/run-wordpress-phuzz.ps1) |
| Launcher riêng của linked | [invoke-online-linked.ps1](../../scripts/wordpress/invoke-online-linked.ps1) |
| Vòng phiên bản, handoff, deadline, state | [coordinator.py](../../fuzzer/online_linked/coordinator.py) |
| Batch request/Zend evidence reader | [evidence.py](../../fuzzer/online_linked/evidence.py) |
| Probe, callback baseline, final export | [probe_sender.py](../../fuzzer/online_linked/probe_sender.py), [coordinator.py](../../fuzzer/online_linked/coordinator.py), [export.py](../../fuzzer/online_linked/export.py) |
| Chọn v0, kiểm tra config, hash và artifact helpers dùng chung | [online_common.py](../../fuzzer/hook_energy/seed_generation/online_common.py) |
| Windows long-path IO và preflight | [filesystem_paths.py](../../fuzzer/filesystem_paths.py) |
| Convergence | [bridge_cli.py](../../fuzzer/hook_energy/seed_generation/zend_runtime/bridge_cli.py) |
| Materialization và exporter | [convergence.py](../../fuzzer/seed_generation/convergence/convergence.py), [config_exporter.py](../../fuzzer/seed_generation/config/config_exporter.py) |
| Root fetch provenance và raw events | [hookphuzz_opcode.c](../../fuzzer/zend_discovery/extension/hookphuzz_opcode.c), [direct-argument fixture](../../fuzzer/tests/fixtures/hookphuzz-direct-argument-fixture.php) |
| CmpLog và mutation | [fuzzer.py](../../fuzzer/fuzzer.py), [hints.py](../../fuzzer/fuzz_guidance/cmplog/hints.py) |

Kiểm tra hồi quy coordinator/runner/wrapper từ `phuzz-main/code`, timeout toàn tiến trình test 180 giây:

```powershell
python -c "import subprocess,sys; r=subprocess.run([sys.executable,'-m','unittest','fuzzer.tests.test_online_linked_coordinator','fuzzer.tests.test_online_common','fuzzer.tests.test_phuzz_wrapper_contract','fuzzer.tests.test_generated_config_runner','fuzzer.tests.test_cmplog','fuzzer.tests.test_cmplog_extension'],timeout=180); sys.exit(r.returncode)"
```

Fresh validation ngày 2026-09-13: focused online-linked/Zend/exporter/probe suite đạt `234 tests OK`; full discovery đạt `542 tests`, còn `2 errors` và `1 skipped`. Hai lỗi full-suite được ghi nguyên văn và không được tự phân loại baseline trong `2026-09-13-online-linked-luna-results.md` (report lịch sử không có trong checkout này; chưa xác minh lại số liệu). Đây là unit/contract và fixture gates; chưa thay thế real-plugin end-to-end run có đủ auth/nonce/selector setup.

Khi nghiệm thu phải báo riêng: đăng ký → request đúng ngữ cảnh → callback executed → tham số/provenance → config tạo được → callback baseline → worker đã chạy → coverage/CmpLog → vulnerability. Không gộp HTTP 200, callback reachability hoặc test mock thành PASS toàn tuyến.

## 8. Snapshot kiểm chứng Imsanity và phần còn thiếu (2026-09-22)

Run `imsanity-20260922T143226Z` có 3 final configs. `get_images` có `resume_id`, `remove_original` có `id`, `resize_image` có `id`. `bulk_complete` không export vì chưa có fuzz field; fixed-only export đã bỏ theo scope người dùng. Không cần cố đạt 4 file như experiment.

Snapshot cũ `imsanity-20260922T143226Z` ghi `resize_image.resumable` bị trial từ chối vì verifier đối chiếu helper depth lịch sử. Fresh run `imsanity-20260922T163751Z` đã xác nhận attempt-005: `_locale`/`wp_lang` có request key, raw read attributed dưới root `imsanity_ajax_resize` ở depth 2 dù parameter history ở depth 1; coherent t0 `verified`, Pass 2 `1/1`, và final config có `resumable=fuzz`. Depth check, source/callback/auth/request gates vẫn giữ nguyên.

P2 selector parity đã review offline: 128 tests pass, 0 fail, 0 skip; không chạy lại campaign sau patch này. Runtime run trên có trước patch P2. Chưa chứng minh full fuzzing PASS hoặc parity đầy đủ với experiment. Chi tiết: [results](../../../../docs/superpowers/plans/2026-09-22-imsanity-branch-replay-results.md).
