# Pha 1: phân tích tĩnh làm nguồn chính — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Đưa luồng online-linked về đúng Pha 1:

- config PHUZZ tĩnh là v0;
- AGT ghé đủ 10 gateway;
- gộp hai nguồn thành candidate;
- ghi bằng chứng `reached` / `contribution_check` cho từng param tĩnh;
- có chế độ thực nghiệm ba nhánh A/B/C với `evaluation.json` và kiểm tính hợp lệ.

**Điểm khác biệt chính với PHUZZ tĩnh** (spec mục Mục đích): những endpoint mà AGT+DHRM ghi nhận lúc chạy nhưng **không có trong config đầu ra** của một lần phân tích tĩnh PHUZZ **đã hoàn tất**. Báo cáo (Task 11) và `evaluation.json` (Task 12) phải cho đọc được con số này trực tiếp.

## Cách đọc trạng thái trong báo cáo

`discovery_source` là trạng thái của **endpoint**, chỉ có khi `ONLINE_STATIC_PRIMARY=1`. `reach` là trạng thái của **param tĩnh**. Hai trường này không được trộn lẫn.

| Trạng thái | Thuộc về | Ý nghĩa |
| --- | --- | --- |
| `static` | endpoint | Chỉ có trong kết quả phân tích tĩnh; DHRM chưa thấy hook được đăng ký |
| `static+runtime` | endpoint | Cả hai nguồn đều ghi nhận |
| `runtime` | endpoint | Chỉ AGT+DHRM ghi nhận, **khi phân tích tĩnh đã hoàn tất** (`static_primary.status` là `ok` hoặc `empty`). Đây là phần khác biệt chính của HookPhuzz. |
| `reached` | param tĩnh | Đã quan sát thấy đúng handler đọc param |
| `not_observed` | param tĩnh | Param đã có trong config tĩnh, nhưng run này chưa quan sát thấy handler đọc nó |
| `param_origin` | param không phải param tĩnh | Nguồn của param, xem bảng dưới. **Không** phải `not_observed`. |

**Nguồn gốc của param có trong final config mà không phải param tĩnh** (`param_origin`). Chỉ `zend_discovered` được gọi là "phát hiện lúc chạy".

| `param_origin` | Khi | Cách xác định |
| --- | --- | --- |
| `zend_discovered` | Zend xác nhận handler đọc param, và nó được thêm vào một version con | Có trong `known_parameters` của version được chọn, so bằng `_parameter_key` (`coordinator.py:1208`; v0 có `known_parameters = []` ở `:469`) |
| `seed` | Đã có trong config v0, dựng từ seed của AGT+DHRM (template, nonce đã mint, `action`…) | Có trong config v0 và không phải `zend_discovered` |
| `unattributed` | Không thuộc hai nguồn trên (ví dụ do probe hoặc bước khôi phục giá trị thêm vào) | Còn lại |

**Đơn vị đếm.** Báo cáo luôn ghi **cả hai** đơn vị, kèm nhãn:

- **endpoint**: bộ ba (method, URL, tên hook) theo luật trùng endpoint của spec;
- **candidate**: endpoint × handler.

Một endpoint có ba handler là 1 endpoint và 3 candidate. Mọi con số dùng để kết luận về phần khác biệt đều đếm theo **endpoint**. `endpoint_key` (Task 4) là khoá đếm.

**Phạm vi của PHUZZ tĩnh.** PHUZZ tĩnh chỉ tìm hook `wp_ajax_*` (cả priv lẫn nopriv). Endpoint `runtime` được chia thành hai nhóm, đều đếm theo endpoint:

| Nhóm | Endpoint `runtime` có hook | Nghĩa | Được nói là |
| --- | --- | --- | --- |
| `not_in_static_output` | `wp_ajax_*` | Trong phạm vi PHUZZ tĩnh hỗ trợ, nhưng **không có trong config đầu ra** của PHUZZ tĩnh | "không xuất hiện trong kết quả config của PHUZZ tĩnh" |
| `beyond_static_scope` | mọi loại khác (`rest_route:`, `admin_post_`, `admin_action_`, `heartbeat_received`…) | Nằm ngoài phạm vi PHUZZ tĩnh hỗ trợ | "HookPhuzz mở rộng phạm vi", **không** được nói là "không có trong kết quả tĩnh" theo nghĩa thiếu sót |
| `added_by_runtime` | tổng của hai nhóm trên | Số endpoint HookPhuzz ghi nhận thêm so với kết quả config của PHUZZ tĩnh | "ghi nhận thêm" |

Báo cáo trình bày **riêng** `not_in_static_output` và `beyond_static_scope`. Trường `added_by_runtime` là tổng số endpoint được ghi nhận thêm, và chỉ được dùng với nghĩa đó. **Không** dùng tổng này để kết luận số hook mà PHUZZ tĩnh bỏ sót.

**Giới hạn của bằng chứng.** Bằng chứng đối chiếu chỉ là danh sách config đầu ra. PHUZZ tĩnh không sinh config cho hook không có param (spec, mục Hiện trạng), nên một endpoint `not_in_static_output` có thể thuộc một trong hai trường hợp, mà plan này **không** phân biệt:

- PHUZZ tĩnh không nhận diện được hook;
- PHUZZ tĩnh nhận diện được hook nhưng không sinh config, vì không thấy param.

Vì vậy báo cáo và luận văn **không** được viết "PHUZZ tĩnh bỏ sót hook" hay "không nhận diện được hook" dựa trên chỉ số này. `static-params.json` và bảng so sánh ghi kèm câu `"not_in_static_output: absent from PHUZZ static config output; hook detection not checked"`.

Luật:

- Khi phân tích tĩnh **không** hoàn tất (`failed` hoặc `no_input`), không gán `runtime` cho candidate nào, vì không biết endpoint có nằm trong kết quả tĩnh hay không. Báo cáo ghi "không xác định được phần khác biệt", và cả ba chỉ số `not_in_static_output`, `beyond_static_scope`, `added_by_runtime` là `null`.
- `runtime` (endpoint) và `not_observed` (param) là hai câu trả lời cho hai câu hỏi khác nhau. Test ở Task 11 chốt rằng không bao giờ dùng giá trị này thay cho giá trị kia.

## Môi trường chạy lệnh

| Nhóm lệnh | Chạy ở đâu |
| --- | --- |
| Test Python và các lệnh có `timeout`, `tail`, `grep`, `sed` trong plan | **Git Bash** của Git for Windows (shell mà agent dùng), **không** phải WSL. Thư mục: `phuzz-main/code/fuzzer`. `python` là Python cài trên Windows. |
| Cùng các test đó, khi chạy tay trong PowerShell | `python -B -c "import subprocess,sys; sys.exit(subprocess.run([sys.executable,'-B','-m','unittest','<module>','-v'],timeout=<giây>).returncode)"` (cùng dạng với `online_linked/README.md:177`) |
| Test của script `.ps1` | Test Python gọi `pwsh` hoặc `powershell`, như `tests/test_zend_admin_ajax_bootstrap.py` |
| Run thật (`phuzz.ps1`) | Windows PowerShell 5.1 hoặc PowerShell 7, thư mục `phuzz-main/code` |
| `docker compose ...` | Từ host Windows (Docker Desktop, backend WSL2), thư mục `phuzz-main/code`. Không chạy từ trong distro WSL. |
| Lệnh PHP và MySQL | Bên trong container, qua `docker compose exec -T web ...` hoặc `docker compose exec -T db ...` |

**Architecture:**

- Ba tuỳ chọn độc lập, mặc định tắt, đi từ `phuzz.env` qua PowerShell vào `online_linked.coordination.campaign`.
- Logic mới nằm trong các module mới:
  - `online_linked/static_primary.py`: đọc config tĩnh, gộp nguồn, chép lại param tĩnh vào version con;
  - `online_linked/redaction.py`: che dữ liệu;
  - `online_linked/evaluation.py`: bằng chứng `reach`, `contribution_check`, `evaluation.json`, validity, so sánh cặp;
  - `online_linked/coordination/static_only.py`: candidate chỉ có từ tĩnh;
  - `discovery/wordpress/agt_gateways.py`: AGT đủ 10 gateway.
- Code cũ chỉ thêm điểm gọi vào các module trên.

**Tech Stack:** Python 3 (stdlib, `unittest`, `requests`), PowerShell 5.1/7, Docker Compose, PHP Zend extension sẵn có.

**Spec:** `docs/superpowers/specs/2026-12-18-phase1-static-primary-design.md` (bản nháp lần 3)

**Điều kiện trước khi bắt đầu:** người dùng đã review và commit phần gợi ý param tĩnh (`feature/static-param-hints`; hiện chưa commit: `online_linked/static_params.py`, `tests/test_online_linked_static_params.py` và các file sửa khác). Cắt nhánh `feature/phase1-static-primary` từ commit đó. **Không commit hay push khi người dùng chưa duyệt** (CLAUDE.md); mỗi bước "Commit" dưới đây chỉ chạy khi người dùng đã cho phép commit trong phiên thực thi.

Mọi lệnh Python chạy từ `phuzz-main/code/fuzzer`, có `timeout` (xem mục "Môi trường chạy lệnh").

## Global Constraints

- Ba tuỳ chọn, mặc định `0`:
  - `ONLINE_AGT_ALL_GATEWAYS` / `-OnlineAgtAllGateways`;
  - `ONLINE_STATIC_PRIMARY` / `-OnlineStaticPrimary`;
  - `ONLINE_EXPERIMENT` / `-OnlineExperiment`.
  - Backup DB (chỉ dùng khi `ONLINE_EXPERIMENT=1`): `ONLINE_DB_BACKUP_DIR` (mặc định `%USERPROFILE%\phuzz-db-backups`, phải nằm ngoài repo), `ONLINE_DB_BACKUP_KEEP` (mặc định 3, áp cho bản `run-*`; bản gốc `baseline-*` không bao giờ bị xoá tự động). Xem Task 13.
- Cả ba tắt thì run giống hệt hiện nay, kể cả `static-params.json` schema 1. `ONLINE_STATIC_PRIMARY=1` thì cũng bật `ONLINE_STATIC_PARAMS`.
- Tên cố định (spec "Để builder quyết"):
  - trường và file: `discovery_source` (`static` / `runtime` / `static+runtime`), `reach` (`reached` / `not_observed`), `first_reached`, `contribution_check`, `registration`, `experiment`, `evaluation.json`, `agt-report.json`;
  - mã: `STATIC_HOOK_NOT_REGISTERED`, `STATIC_PRIMARY_UNAVAILABLE`, `CANDIDATE_CAP_EXCEEDED`.
- Năm kết quả của `contribution_check`: `contribution_evidence`, `reproduced_baseline_also`, `reproduced_unstable`, `not_reproduced`, `not_run`. Tối đa 20 lần mỗi run.
- Nguồn gốc method: `inferred`, `declared`, `observed`, `default`.
- Lý do `invalid`: `STATIC_PRIMARY_UNAVAILABLE`, `CANDIDATE_CAP_EXCEEDED`, `DISK_FULL` (log có `No space left on device`, hoặc tmpfs > 95%), `REPLAY_INFRA_FAILURE` (> 20% candidate), `WORKER_START_FAILURE`, `AGT_GATEWAY_FAILURE`, `ENVIRONMENT_NOT_RESET`.
- Cap candidate là `hard_max_candidates` của campaign (mặc định 128).
- Kết quả phân tích tĩnh (`static_primary.status`) có bốn giá trị:

  | status | Khi | Run |
  | --- | --- | --- |
  | `ok` | PHUZZ chạy xong và có ít nhất một config | hợp lệ |
  | `empty` | PHUZZ chạy xong nhưng không sinh config nào (không tìm thấy hook `wp_ajax_*`, hoặc tìm thấy mà không thấy param; plan không phân biệt hai trường hợp này) | hợp lệ; mọi endpoint của AGT+DHRM là `runtime` |
  | `failed` | PHUZZ lỗi hoặc hết 300 giây, hoặc config ra bị hỏng | `STATIC_PRIMARY_UNAVAILABLE`, `invalid` |
  | `no_input` | Không có ZIP plugin để phân tích | `STATIC_PRIMARY_UNAVAILABLE`, `invalid` |
- Che dữ liệu: tên param chứa (không phân biệt hoa thường) `pass`, `pwd`, `nonce`, `token`, `secret`, `key`, `auth`, `cookie`, `session`, `email`, `card`, cộng mọi param cookie và header `Cookie`/`Authorization`. Giá trị thay bằng đúng chuỗi `"<redacted>"`, không ghi độ dài hay hash. Giá trị khác chỉ ghi khi là literal có trong code plugin.
- Ngân sách thực nghiệm: `ONLINE_CAMPAIGN_TIMEOUT_SECONDS` = 1,5 × thời gian run thử của nhánh C, làm tròn lên bội số của 600 giây.
- Run thực nghiệm dùng `-OnlineKeepRuntimeArtifacts 0`.
- Không đổi cách DHRM nhận hook; không mở rộng PHUZZ ra REST, `admin-post`, `admin_action`.

## Review Focus

1. **Seed runtime có nonce đã mint, cùng tên với param `fixed` của PHUZZ ở chỗ khác** (ví dụ runtime có ở `body`, PHUZZ có ở `query`). Đúng là giữ dòng runtime ở `body` và **thêm** dòng PHUZZ ở `query`, vì "trùng tên" chỉ tính khi cùng chỗ. Test: Task 4.
2. **Version con do Zend dựng lại bỏ một param tĩnh mà Zend chưa thấy đọc.** Đúng là param đó vẫn có trong config con với giá trị của version cha. Test: Task 6.
3. **Request fuzz có `pass=secret123` và nonce thật, và nó thành `first_reached`.** Không file nào Task 9–13 ghi ra được chứa hai giá trị đó. Test: Task 8 (hàm che), Task 9 (bằng chứng chép ra), Task 12 (quét mọi file đầu ra).
4. **Hook tĩnh được đăng ký giữa lúc worker chạy, nhưng tên hook trùng với một hook khác đã là candidate.** Đúng là chỉ chuyển candidate `static` của chính hook đó sang luồng thường; không tạo candidate trùng `_candidate_identity`. Test: Task 7.
5. **Run có `STATIC_PRIMARY_UNAVAILABLE`.** Đúng là run vẫn chạy hết với AGT+DHRM, `experiment.validity = invalid`, và `compare` từ chối dùng run đó. Ngược lại, run có `static_primary.status = empty` vẫn hợp lệ. Test: Task 5 và Task 12.

---

### Task 1: Ba tuỳ chọn đi từ `phuzz.env` tới campaign

**Files:**
- Modify: `phuzz-main/code/phuzz.env`, `phuzz-main/code/phuzz.ps1`, `phuzz-main/code/scripts/wordpress/read-phuzz-env.ps1`, `phuzz-main/code/scripts/wordpress/run-wordpress-phuzz.ps1`, `phuzz-main/code/scripts/wordpress/invoke-online-linked.ps1`
- Modify: `fuzzer/online_linked/coordination/campaign.py` (`build_argument_parser`)
- Test: `fuzzer/tests/test_online_linked_phase1_options.py` (mới)

**Interfaces:**
- Produces:
  - Cờ của campaign: `--static-primary-configs DIR` (mặc định `""`), `--experiment` (store_true), `--experiment-seed INT` (mặc định `None`), `--plugin-zip PATH` (mặc định `""`; bắt buộc khi có `--experiment`), `--agt-report PATH` (mặc định `""`).
  - Settings PowerShell: `OnlineAgtAllGateways`, `OnlineStaticPrimary`, `OnlineExperiment` (int 0/1).
  - `Invoke-OnlineLinked` nhận thêm `-StaticPrimaryConfigsDir [string]`, `-Experiment [bool]`, `-ExperimentSeed [int]`, `-PluginZip [string]`, `-AgtReportPath [string]`.

- [ ] **Step 1: Viết test hỏng**

  Theo mẫu `tests/test_zend_admin_ajax_bootstrap.py`: nạp hàm bằng PowerShell AST, bỏ qua test nếu không có `pwsh`/`powershell`.

  ```python
  class CampaignArgumentTests(unittest.TestCase):
      def test_phase1_flags_default_off(self):
          args = build_argument_parser().parse_args(REQUIRED_ARGS)
          self.assertEqual(args.static_primary_configs, "")
          self.assertFalse(args.experiment)
          self.assertIsNone(args.experiment_seed)

  class PhuzzEnvTests(unittest.TestCase):
      def test_three_options_default_zero(self):
          settings = read_settings(env_file_with(""))          # Get-PhuzzRuntimeSettings on an empty env file
          for key in ("OnlineAgtAllGateways", "OnlineStaticPrimary", "OnlineExperiment"):
              self.assertEqual(settings[key], 0)

      def test_static_primary_turns_on_static_params(self):
          settings = read_settings(env_file_with("ONLINE_STATIC_PRIMARY=1\nONLINE_STATIC_PARAMS=0\n"))
          self.assertEqual(settings["OnlineStaticParams"], 1)
  ```

  `REQUIRED_ARGS` là các cờ bắt buộc hiện có của `build_argument_parser` (`--suggested-seeds`, `--config-root`, `--output-root`, `--plugin-slug`, `--legacy-run-id`, `--callback-registry`).

- [ ] **Step 2: Chạy, phải hỏng**

  Run: `timeout 300 python -B -m unittest tests.test_online_linked_phase1_options -v`
  Expected: FAIL. `AttributeError: 'Namespace' object has no attribute 'static_primary_configs'`, và `KeyError` cho settings.

- [ ] **Step 3: Thêm tuỳ chọn theo đúng mẫu của `ONLINE_STATIC_PARAMS`**

  - `phuzz.env`: thêm ba key mặc định `0`, mỗi key một dòng chú thích.
  - `read-phuzz-env.ps1:103`: thêm ba `Get-PhuzzIntSetting` (cùng dạng). Nếu `OnlineStaticPrimary -eq 1` thì đặt `OnlineStaticParams = 1`.
  - `phuzz.ps1`: thêm param, dòng help (`:79`), các dòng `$runtimeSettings[...]` và `$runnerParams[...]`.
  - `run-wordpress-phuzz.ps1`: thêm param, đọc settings (`:63`), truyền vào `Invoke-OnlineLinked` (`:1016`).
  - `invoke-online-linked.ps1`: chỉ thêm cờ vào `$onlineLinkedArgs` khi giá trị khác rỗng hoặc khác 0. Như vậy run với cả ba tuỳ chọn tắt có đúng các đối số như hiện nay.
  - `campaign.py` `build_argument_parser`: thêm 5 cờ ở trên.

- [ ] **Step 4: Chạy, phải qua**

  Run: `timeout 300 python -B -m unittest tests.test_online_linked_phase1_options -v`
  Expected: PASS (hoặc skipped kèm lý do "no PowerShell", phải báo ra).

- [ ] **Step 5: Commit** (chỉ khi người dùng cho phép)

  `git add` đúng các file trên, rồi `git commit -m "feat(phase1): three default-off options for AGT, static primary and experiment"`

### Task 2: `phuzz_generate` giữ tên hàm handler

**Files:**
- Modify: `fuzzer/config_comparison/phuzz_generate.py` (`generate`)
- Test: `fuzzer/tests/test_phuzz_generate.py`

**Interfaces:**
- Produces: `generate()` ghi thêm `handlers.json` trong `output_dir`, dạng `{"<tên file config>": "<tên thư mục hook_func>"}` cho mọi config đã chép (kể cả `.2.json`). Giá trị trả về giữ nguyên (số config).

- [ ] **Step 1: Đọc `vendor/01-analyze-plugin.py:330`** để biết thư mục `hook_func` là cha trực tiếp hay cha cấp mấy của `fuzzer-config.*.json`. Ghi kết quả vào docstring của test.

- [ ] **Step 2: Viết test hỏng**

  Giả lập `subprocess.run`, giống các test hiện có trong file: tạo `configs/<plugin>/<hook>/<hook_func>/fuzzer-config.x.json` theo đúng cấu trúc đã đọc ở Step 1.

  ```python
  def test_handlers_json_keeps_function_of_each_config(self):
      # two callbacks of one hook: Demo::a and Demo::b
      count = generate(zip_path, out)
      self.assertEqual(count, 2)
      handlers = json.loads((out / "handlers.json").read_text())
      self.assertEqual(handlers, {"fuzzer-config.x.json": "Demo::a", "fuzzer-config.x.2.json": "Demo::b"})
  ```

- [ ] **Step 3: Chạy, phải hỏng**

  Run: `timeout 300 python -B -m unittest tests.test_phuzz_generate -v`
  Expected: FAIL, `FileNotFoundError ... handlers.json`.

- [ ] **Step 4: Ghi `handlers.json`**

  Ghi trong vòng chép config ở `generate`, cùng lúc với `target`, vào thư mục `partial` trước khi `rename`.

- [ ] **Step 5: Chạy lại, phải qua**

  Run: `timeout 300 python -B -m unittest tests.test_phuzz_generate tests.test_online_linked_config_comparison -v`
  Expected: PASS. Công cụ so sánh chỉ đọc `fuzzer-config.*.json`, nên `handlers.json` không làm nó lỗi. Nếu nó glob `*.json` thì test so sánh sẽ hỏng và phải đổi sang glob `fuzzer-config.*.json`.

- [ ] **Step 6: Commit**

  `feat(phuzz-generate): keep each config's handler function in handlers.json`

### Task 3: Đọc config tĩnh thành endpoint

**Files:**
- Create: `fuzzer/online_linked/static_primary.py`
- Test: `fuzzer/tests/test_online_linked_static_primary.py`

**Interfaces:**
- Produces:

  ```python
  @dataclass(frozen=True)
  class StaticEndpoint:
      hook_name: str                    # "wp_ajax_x" | "wp_ajax_nopriv_x"
      target_path: str                  # "/wp-admin/admin-ajax.php"
      method: str                       # "GET" | "POST"
      method_origin: str                # always "inferred"
      params: tuple[tuple[str, str, bool], ...]  # (location, name, fixed); location in {"body","query","cookie"}; no "action"
      handler_functions: tuple[str, ...]

  @dataclass(frozen=True)
  class StaticResult:
      status: str                       # "ok" | "empty" | "failed" | "no_input" (Global Constraints)
      reason: str                       # "" for ok/empty
      endpoints: tuple[StaticEndpoint, ...]

  def load_static_result(config_dir: Path) -> StaticResult
  ```

- `load_static_result` đọc trạng thái từ `<config_dir>.status.json`, do `New-PhuzzOldConfigs` ghi (Task 5): `{"status": "ok" | "failed" | "no_input", "reason": str}`.

  | Trường hợp | `StaticResult` |
  | --- | --- |
  | Không có file trạng thái | `failed`, reason `NO_STATUS_FILE` |
  | File ghi `failed` hoặc `no_input` | giữ nguyên status và reason |
  | File ghi `ok`, có thư mục, 0 file `fuzzer-config.*.json` | `empty` |
  | File ghi `ok`, có ít nhất 1 config | `ok` |
  | File ghi `ok` nhưng thiếu thư mục | `failed`, reason `NO_OUTPUT_DIR` |
  | Có config JSON hỏng | `failed`, reason `BROKEN_CONFIG:<tên file>` |

- Hàm không raise khi gặp ba trường hợp này. Người gọi đọc `status`.
- Tên param của mỗi chỗ là hợp của `fixed`, `fuzz` và tên trong `data` (ví dụ Cookie Notice có `option_id` chỉ nằm trong `fuzz`).

- [ ] **Step 1: Viết test hỏng**

  ```python
  def test_suffix_file_merges_into_same_hook(self):
      write(d / "fuzzer-config.x.json", ajax_config("POST", body=["a"], fixed=["nonce"]))
      write(d / "fuzzer-config.x.2.json", ajax_config("GET", query=["b"]))
      write(d / "handlers.json", {"fuzzer-config.x.json": "f1", "fuzzer-config.x.2.json": "f2"})
      write_status(d, "ok")
      result = load_static_result(d)
      self.assertEqual(result.status, "ok")
      [ep] = result.endpoints
      self.assertEqual(ep.hook_name, "wp_ajax_x")
      self.assertEqual(ep.method, "POST")
      self.assertEqual(ep.method_origin, "inferred")
      self.assertEqual(set(ep.params), {("body", "a", False), ("body", "nonce", True), ("query", "b", False)})
      self.assertEqual(ep.handler_functions, ("f1", "f2"))

  def test_priv_and_nopriv_stay_apart(self):            # files x.json and nopriv_x.json -> two endpoints
  def test_cookie_params_kept(self):                     # cookies section -> ("cookie", name, ...)
  def test_name_only_in_fuzz_list_is_a_param(self):      # "option_id" in fuzz, not in data
  def test_action_is_not_a_static_param(self):
  def test_ok_with_no_configs_is_empty_not_failed(self):    # status file "ok", empty dir -> "empty", reason ""
  def test_failed_status_file_keeps_reason(self):            # {"status":"failed","reason":"no result after 300 seconds"}
  def test_no_input_is_its_own_status(self):                 # {"status":"no_input"} -> "no_input"
  def test_missing_status_file_is_failed(self):              # -> "failed", "NO_STATUS_FILE"
  def test_broken_config_is_failed(self):                    # -> "failed", "BROKEN_CONFIG:fuzzer-config.x.json"
  ```

- [ ] **Step 2: Chạy, phải hỏng**

  Run: `timeout 300 python -B -m unittest tests.test_online_linked_static_primary -v`
  Expected: FAIL, `ModuleNotFoundError: online_linked.static_primary`.

- [ ] **Step 3: Cài `load_static_result`**

  - Hook lấy từ tên file bằng regex `^fuzzer-config\.(?P<x>.+?)(?:\.(?P<n>\d+))?\.json$`, thành `wp_ajax_<x>`.
  - `target_path` là path của `target`.
  - Thiếu `handlers.json` (output cũ) thì `handler_functions = ()`.

- [ ] **Step 4: Chạy, phải qua.** Cùng lệnh. Expected: PASS.

- [ ] **Step 5: Commit**

  `feat(phase1): read PHUZZ static configs as endpoints`

### Task 4: Gộp hai nguồn thành seed

**Files:**
- Modify: `fuzzer/online_linked/static_primary.py`
- Test: `fuzzer/tests/test_online_linked_static_primary.py`

**Interfaces:**
- Consumes: `StaticEndpoint` (Task 3).
- Produces:

  ```python
  @dataclass
  class MergeResult:
      items: list[dict]          # suggested_seeds rows to queue, each with "discovery_source", "method_origin", "static_params"
      unmatched_runtime: list[str]   # always [] unless a bug; every input runtime item must be in items

  def merge_sources(static: Sequence[StaticEndpoint], runtime_items: Sequence[Mapping],
                    registry: Mapping, *, plugin_slug: str) -> MergeResult
  def static_param_keys(item: Mapping) -> list[tuple[str, str]]   # [(location, name)] from item["static_params"]
  STATIC_SCOPE_PREFIX = "wp_ajax_"                                  # PHUZZ static only finds these (priv and nopriv)
  def endpoint_key(item: Mapping) -> tuple[str, str, str]
      # (method, url, hook_name); url = target path + action (AJAX) or route (REST); the counting unit
  def in_static_scope(hook_name: str) -> bool                       # hook_name.startswith(STATIC_SCOPE_PREFIX)
  ```

**Luật** (spec mục 4 và mục Thuật ngữ):

- **Method origin:**
  - seed runtime của AJAX: `method_origin = "default"`;
  - seed REST có `methods` từ `register_rest_route`: `"declared"`;
  - endpoint tĩnh: `"inferred"`.
- **Trùng endpoint:** cùng `target_path`, cùng `hook_name`, và method bằng nhau hoặc một bên là `default`.
- **"DHRM thấy" một hook tĩnh** khi `registry["registrations"]` (hoặc seed runtime) có `hook_name` đó. Có trong registry mà không có trong `runtime_items` thì vẫn tạo item `static+runtime`:
  - `callback_id` lấy từ registry;
  - seed dựng từ endpoint tĩnh.
- **Item `static+runtime`:** lấy seed runtime, ghi đè `method` bằng method tĩnh.
  - Thêm mỗi param tĩnh chưa có **ở cùng chỗ** vào `seed.body` / `seed.query_params` / `seed.cookies` với giá trị `"fuzz"`.
  - Param `fixed` của PHUZZ vào `seed.fixed_params`; param còn lại vào `seed.fuzzable_params`.
  - Param đã có ở cùng chỗ thì giữ dòng runtime.
- **Item `static`:**
  - `callback_id = ""`, `discovery_source = "static"`;
  - `seed = {path, method, body: {...}, query_params: {"action": <x>, ...}, cookies, fixed_params, fuzzable_params, auth_mode, method_status: "resolved"}`;
  - `auth_mode` là `"unauth-capable"` nếu hook có `nopriv_`, còn lại `"authenticated"`.
- **Nhiều handler cho cùng hook:** ghép mục tĩnh vào từng item runtime của hook đó.
- **Thứ tự:** item `static` đứng cuối.

- [ ] **Step 1: Viết test hỏng** (mỗi luật một test, kèm tên)

  ```python
  def test_inferred_post_and_default_get_become_one_candidate(self):
      r = merge_sources([ep("wp_ajax_x", "POST", body=["a"])], [rt("wp_ajax_x", "GET", cb="cb1")], REG, plugin_slug="p")
      [item] = r.items
      self.assertEqual(item["discovery_source"], "static+runtime")
      self.assertEqual(item["seed"]["method"], "POST")
      self.assertEqual(item["callback_id"], "cb1")
      self.assertEqual(static_param_keys(item), [("body", "a")])

  def test_two_non_default_methods_are_two_endpoints(self):   # runtime REST declared POST vs static GET same hook/path
  def test_runtime_nonce_row_wins_same_location(self):        # runtime body nonce="abc" stays "abc"
  def test_same_name_other_location_is_added(self):           # runtime body nonce, static query nonce -> both
  def test_registry_only_hook_is_static_plus_runtime(self):
  def test_static_only_has_empty_callback_and_goes_last(self):
  def test_each_runtime_handler_gets_static_params(self):     # two runtime callbacks, one static -> two items, both carry static params
  def test_three_handlers_one_endpoint_key(self):             # same hook/path/method, callbacks cb1..cb3 -> 1 distinct endpoint_key
  def test_static_scope_is_wp_ajax_only(self):                # wp_ajax_x, wp_ajax_nopriv_x in scope; rest_route:/a, admin_post_x out
  def test_every_runtime_item_is_kept(self):                  # 7 REST + 1 AJAX runtime, 14 static -> all 8 runtime identities in items; unmatched_runtime == []
  ```

- [ ] **Step 2: Chạy, phải hỏng**

  Run: `timeout 300 python -B -m unittest tests.test_online_linked_static_primary -v`
  Expected: FAIL, `ImportError: cannot import name 'merge_sources'`.

- [ ] **Step 3: Cài `merge_sources` và `static_param_keys`**

  - Dùng `_batch_candidate_identity` của `campaign.py` để bỏ item trùng định danh sau khi ghép.
  - Nếu không import được mà không bị vòng import, chuyển nó sang `candidate_identity.py` và import lại ở `campaign.py`.

- [ ] **Step 4: Chạy, phải qua.** Cùng lệnh. Expected: PASS.

- [ ] **Step 5: Commit**

  `feat(phase1): merge static endpoints with runtime seeds into one candidate per endpoint`

### Task 5: Campaign gọi bước gộp; cap; `STATIC_PRIMARY_UNAVAILABLE`

**Files:**
- Modify: `fuzzer/online_linked/coordination/campaign.py` (`run_online_linked`, khối dựng `queue` ở `:158-180`, sort ở `:401-403`)
- Modify: `scripts/wordpress/run-wordpress-phuzz.ps1` (`:947-952`)
- Test: `fuzzer/tests/test_online_linked_static_primary.py` (lớp `CampaignMergeTests`, chạy `run_online_linked` với coordinator giả như `tests/test_online_linked_static_params.py:253` `StaticParamsCampaignTests`)

**Interfaces:**
- Consumes: `load_static_result`, `merge_sources`.
- Produces:
  - Trong `batch-state.json`:
    - `static_primary: {"status": "ok" | "empty" | "failed" | "no_input", "reason": str, "static_endpoints": int, "lost_runtime_candidates": [identity...]}`;
    - `candidate_cap: {"cap": int, "queued": int, "dropped": [identity...]}`;
    - mỗi `candidates[]` có `discovery_source`, nhưng **chỉ khi** status là `ok` hoặc `empty`.
  - PowerShell: `New-PhuzzOldConfigs` luôn ghi `<OutputDir>.status.json` = `{"status", "reason"}`:
    - `no_input`: không tìm thấy file ZIP; không gọi Python;
    - `failed`: exit code khác 0 hoặc có exception; `reason` là dòng cuối của output;
    - `ok`: còn lại.

- [ ] **Step 1: Viết test hỏng**

  ```python
  def test_static_primary_queues_merged_items_static_last(self):
      # runtime: one REST, one AJAX; static: same AJAX + one static-only
      state = run_campaign(static_dir=good_dir)
      self.assertEqual([c["discovery_source"] for c in state["candidates"]], ["static+runtime", "runtime", "static"])

  def test_empty_static_result_is_ok_and_marks_runtime(self):
      state = run_campaign(static_dir=empty_ok_dir)
      self.assertEqual(state["static_primary"]["status"], "empty")
      self.assertNotIn("STATIC_PRIMARY_UNAVAILABLE", stderr)
      self.assertEqual({c["discovery_source"] for c in state["candidates"]}, {"runtime"})

  def test_failed_static_runs_runtime_only_without_runtime_label(self):
      state = run_campaign(static_dir=failed_dir)
      self.assertEqual(state["static_primary"]["status"], "failed")
      self.assertIn("STATIC_PRIMARY_UNAVAILABLE", stderr)
      self.assertEqual(len(state["candidates"]), 2)
      self.assertTrue(all("discovery_source" not in c for c in state["candidates"]))

  def test_no_input_is_reported_apart_from_failed(self):    # status file "no_input" -> status "no_input"

  # in tests/test_online_linked_phase1_options.py (PowerShell, skipped without pwsh):
  def test_new_phuzz_old_configs_writes_no_input_status(self):   # missing ZIP -> <dir>.status.json {"status":"no_input"}

  def test_over_cap_records_dropped_identities(self):        # hard_max_candidates=2, 3 items
      self.assertEqual(state["candidate_cap"]["dropped"], [identity_of_third])

  def test_option_off_queue_is_unchanged(self):              # no --static-primary-configs -> no static_primary key, same order as today
  ```

- [ ] **Step 2: Chạy, phải hỏng.** Lệnh như Task 4. Expected: FAIL (`KeyError: 'static_primary'`).

- [ ] **Step 3: Cài**

  - **Gộp nguồn:** sau khi đọc `items` (`campaign.py:82-85`), nếu `args.static_primary_configs` khác rỗng thì gọi `load_static_result`.
    - `failed` hoặc `no_input`: in `STATIC_PRIMARY_UNAVAILABLE: <status>: <reason>` ra stderr, ghi `static_primary`, rồi chạy tiếp với `items` gốc và **không** gán `discovery_source`.
    - `ok` hoặc `empty`: `items = merge_sources(result.endpoints, ..., registry=json(registry_source), ...).items`. Với `empty`, mọi item là `runtime`.
    - Thêm `static_primary_configs_hash` (sha256 của danh sách file và nội dung) vào `context`, **chỉ khi bật**. Như vậy checkpoint cũ vẫn resume được.
  - **Cap:** sau vòng dựng `queue`, phần vượt `hard_max_candidates` bỏ khỏi `queue` và ghi vào `candidate_cap.dropped`.
  - **Không mất hook:** `lost_runtime_candidates` là danh sách identity của item runtime gốc không có trong `queue` (kỳ vọng rỗng).
  - **Sort:** thêm khoá `entry[1].get("discovery_source") == "static"` ngay sau khoá `cleanup_blockers`.
  - **`candidate_record`:** chép `discovery_source`.
  - **PowerShell:**
    - Khi `OnlineStaticPrimary -eq 1`, chạy `New-PhuzzOldConfigs` bất kể `$comparePrompt` và truyền `-StaticPrimaryConfigsDir $phuzzOldConfigsDir`.
    - `New-PhuzzOldConfigs` ghi file trạng thái như trong Interfaces. Hành vi khi chỉ dùng cho so sánh không đổi: nó vẫn không bao giờ làm dừng run.

- [ ] **Step 4: Chạy, phải qua**

  Run: `timeout 600 python -B -m unittest tests.test_online_linked_static_primary tests.test_online_linked_phase1_options tests.test_online_linked_static_params tests.test_online_linked_coordinator -v`
  Expected: PASS.

- [ ] **Step 5: Commit**

  `feat(phase1): campaign queues merged static/runtime candidates, static-only last`

### Task 6: Param tĩnh ở lại qua mọi version

**Files:**
- Modify: `fuzzer/online_linked/static_primary.py`
- Modify: `fuzzer/online_linked/coordinator.py` (`_run_candidate` khi tạo v0 ở `:455-470`; `_build_and_hand_off_child` ngay sau `child_config = json.loads(...)` ở khoảng `:1155`)
- Test: `fuzzer/tests/test_online_linked_static_primary.py`, `fuzzer/tests/test_online_linked_coordinator.py`, `fuzzer/tests/test_online_linked_export.py`

**Interfaces:**
- Produces:
  - `restore_static_params(child_config: dict, parent_config: Mapping, keys: Sequence[tuple[str, str]]) -> list[tuple[str, str]]`:
    - với mỗi key thiếu trong `child_config`, thêm dòng `data` của cha (giữ `value`) và tên vào `fuzz` hoặc `fixed` như ở cha;
    - trả về các key đã thêm.
  - Version record có `static_params: [[location, name], ...]`, chép từ item ở v0 rồi từ cha sang con.
  - Map location sang section của config: `body` → `body_params`, `query` → `query_params`, `cookie` → `cookies`.

- [ ] **Step 1: Viết test hỏng**

  ```python
  def test_restore_adds_missing_static_param_with_parent_value(self):
      child = cfg(body=[("seen", "1")]); parent = cfg(body=[("seen", "1"), ("never_read", "fuzz")])
      self.assertEqual(restore_static_params(child, parent, [("body", "never_read")]), [("body", "never_read")])
      self.assertIn({"name": "never_read", "value": "fuzz"}, child["body_params"]["data"])
      self.assertIn("never_read", child["body_params"]["fuzz"])
  ```

  - Trong `test_online_linked_coordinator.py`, dùng harness có sẵn để dựng một version con: config con vẫn có param tĩnh mà báo cáo Zend giả không nhắc tới.
  - Trong `test_online_linked_export.py`: final config đã export vẫn có param đó.
  - Test không bật tuỳ chọn (item không có `static_params`) giữ nguyên kết quả cũ.

- [ ] **Step 2: Chạy, phải hỏng**

  Run: `timeout 600 python -B -m unittest tests.test_online_linked_static_primary tests.test_online_linked_coordinator tests.test_online_linked_export -v`
  Expected: FAIL ở ba test mới.

- [ ] **Step 3: Cài**

  - Gọi `restore_static_params(child_config, parent_config, parent.get("static_params") or [])` ngay sau khi đọc `child_config`, **trước** `_restore_request_values`. Nhờ vậy giá trị request thật vẫn thắng giá trị mặc định.
  - Đọc `_covers_version` (`export.py:315`). Nếu nó có thể chọn một version thiếu param tĩnh thì sửa sao cho test export qua. Nếu test export qua mà không cần sửa thì ghi điều đó vào ledger.

- [ ] **Step 4: Chạy, phải qua.** Cùng lệnh. Expected: PASS.

- [ ] **Step 5: Commit**

  `feat(phase1): static params survive every child version and export`

### Task 7: Candidate chỉ có từ tĩnh

**Files:**
- Create: `fuzzer/online_linked/coordination/static_only.py`
- Modify: `fuzzer/online_linked/coordination/campaign.py` (vòng `while queue`, trước khi dựng `OnlineLinkedCoordinator` ở `:451`)
- Test: `fuzzer/tests/test_online_linked_static_only.py`

**Interfaces:**
- Consumes:
  - `build_config_for_seed_item` (`seed_generation/config/config_exporter.py:19`);
  - `worker_start_command`, `container_running`, `remove_container` (`coordination/worker.py`);
  - `read_runtime_batch` (`online_linked/evidence.py:343`);
  - `merge_registry_callback` (`coordination/runtime_discovery.py:56`);
  - `_sync_callback_registry_to_web` (`campaign.py:41`).
- Produces:

  ```python
  def find_registration(request_payload: Mapping, hook_name: str) -> dict | None
      # request["hook_coverage"]["registered_callbacks"] value whose hook_name == hook_name (any parent), else None

  def run_static_only_candidate(item: Mapping, *, run_id: str, config_root: Path, output_root: Path,
                                plugin_slug: str, service: str, max_seconds: int, registry: dict,
                                run_command=subprocess.run, clock=time.monotonic,
                                read_batch=read_runtime_batch, poll_seconds: float = 5.0) -> dict
      # returns {"registration": "registered_during_run", "callback": {...}, "version": "v0",
      #          "request_id": str, "phase": "fuzz"}
      #      or {"registration": "never_registered", "terminal_status": "NOT_VERIFIED",
      #          "terminal_reason": "STATIC_HOOK_NOT_REGISTERED"}
  ```

**Luật:**

- Worker chạy config v0 trong đúng `max_seconds`, theo đồng hồ của hàm.
- Đăng ký được thấy ở request nào thì dừng worker ngay. Gộp callback vào `registry` bằng `merge_registry_callback`. Phía campaign ghi registry ra file và gọi `_sync_callback_registry_to_web`.
- Sau đó campaign đưa item trở lại `queue`, kèm `callback_id` mới và `registration = registered_during_run`, giữ `discovery_source = "static"`. Item này chạy qua `OnlineLinkedCoordinator` như thường.
- Item có `callback_id` thì không vào `run_static_only_candidate` lần hai.
- Kết thúc bằng `STATIC_HOOK_NOT_REGISTERED` không tính là `skipped`: `campaign_status` vẫn là `complete` nếu không có lý do khác.

- [ ] **Step 1: Viết test hỏng**

  ```python
  def test_registration_seen_stops_worker_and_returns_callback(self):
      batches = [{"pairs": []}, {"pairs": [pair(registered={"cb9": {"callback_id": "cb9", "hook_name": "wp_ajax_x"}})]}]
      out = run_static_only_candidate(item("wp_ajax_x"), ..., read_batch=fake(batches), run_command=recorder)
      self.assertEqual(out["registration"], "registered_during_run")
      self.assertEqual(out["callback"]["callback_id"], "cb9")
      self.assertTrue(recorder.stopped)                      # docker rm -f issued
      self.assertIn("cb9", registry["callback_map"])

  def test_other_hook_registration_is_ignored(self):
  def test_budget_ends_with_static_hook_not_registered(self):    # fake clock passes max_seconds
  def test_campaign_requeues_registered_item_once_and_not_as_skip(self):   # campaign-level, fake coordinator
  def test_no_duplicate_candidate_when_hook_already_queued(self):          # Review Focus 4
  ```

- [ ] **Step 2: Chạy, phải hỏng**

  Run: `timeout 300 python -B -m unittest tests.test_online_linked_static_only -v`
  Expected: FAIL, `ModuleNotFoundError`.

- [ ] **Step 3: Cài**

  - Đặt tên container bằng `worker_container_name(run_id, "v0")`.
  - Ghi config bằng cùng đường dẫn mà coordinator dùng: `config_root / "online-linked" / run_id / "versions" / "v0"`.
  - `FUZZER_CONFIG` là runtime slug của config đó. Đọc `OnlineLinkedCoordinator._write_config` để lấy đúng quy ước.

- [ ] **Step 4: Chạy, phải qua**

  Run: `timeout 600 python -B -m unittest tests.test_online_linked_static_only tests.test_online_linked_static_primary -v`
  Expected: PASS.

- [ ] **Step 5: Commit**

  `feat(phase1): static-only candidates fuzz v0 and switch to the normal flow once the hook registers`

### Task 8: Che dữ liệu

**Files:**
- Create: `fuzzer/online_linked/redaction.py`
- Test: `fuzzer/tests/test_online_linked_redaction.py`

Task này đứng **trước** mọi task ghi bằng chứng ra đĩa (Task 9–12). Nhờ vậy không có phiên bản trung gian nào, kể cả một commit, ghi trace hay request chưa che.

**Interfaces:**
- Produces:

  ```python
  REDACTED = "<redacted>"
  SENSITIVE_PARTS = ("pass", "pwd", "nonce", "token", "secret", "key", "auth", "cookie", "session", "email", "card")
  def is_sensitive(name: str, *, location: str = "") -> bool        # location "cookie" or header Cookie/Authorization -> True
  def plugin_literals(plugin_zip: Path) -> frozenset[str]            # every '...'/"..." literal in the ZIP's .php files
  def redact_value(name: str, value: Any, literals: frozenset[str], *, location: str = "") -> Any
  def redact_request(request: Mapping, literals: frozenset[str]) -> dict   # params, headers, cookies, raw body
  def redact_trace(zend_payload: Mapping, literals: frozenset[str]) -> dict  # event values, comparison operands
  ```

- `plugin_literals` cache theo đường dẫn ZIP.
- Không có ZIP thì `literals = frozenset()`, tức mọi giá trị đều bị che.

- [ ] **Step 1: Viết test hỏng**

  ```python
  def test_sensitive_values_never_written(self):
      req = request(body={"pass": "secret123", "_wpnonce": "a1b2c3", "request": "use_license", "free": "zzz"})
      out = json.dumps(redact_request(req, frozenset({"use_license"})))
      self.assertNotIn("secret123", out); self.assertNotIn("a1b2c3", out)
      self.assertIn("use_license", out); self.assertNotIn("zzz", out)
      self.assertEqual(out.count(REDACTED), 3)

  def test_no_length_or_hash_left(self):      # redacted value is exactly "<redacted>"
  def test_cookie_and_auth_header_redacted(self):
  def test_trace_operands_redacted(self):
  def test_without_literals_everything_is_redacted(self):
  ```

- [ ] **Step 2: Chạy, phải hỏng**

  Run: `timeout 300 python -B -m unittest tests.test_online_linked_redaction -v`
  Expected: FAIL, `ModuleNotFoundError`.

- [ ] **Step 3: Cài** theo Interfaces.

- [ ] **Step 4: Chạy, phải qua**

  Run: `timeout 300 python -B -m unittest tests.test_online_linked_redaction -v`
  Expected: PASS.

- [ ] **Step 5: Commit**

  `feat(phase1): redact sensitive values in every phase-1 output`

### Task 9: Ghi bằng chứng `reach` cho mọi giai đoạn

**Files:**
- Create: `fuzzer/online_linked/evaluation.py`
- Modify: `fuzzer/online_linked/coordination/evidence_runner.py` (`_read_run`, sau `correlate_runtime_pair` ở `:166`)
- Modify: `fuzzer/online_linked/coordinator.py` (thêm `_record_reach`; `state["reach"]`)
- Test: `fuzzer/tests/test_online_linked_evaluation.py`

**Interfaces:**
- Consumes:
  - `_attributed_to`, `_canonical_callback_name` (`online_linked/static_params.py`);
  - `redact_trace`, `redact_request`, `plugin_literals` (Task 8).
- Produces:

  ```python
  READ_OPERATIONS = {"read", "isset", "empty"}
  def reached_inputs(zend_payload: Mapping, handler: str) -> dict[tuple[str, str], int | None]
      # (SOURCE, path[0]) -> first line, only READ_OPERATIONS events attributed to handler,
      # SOURCE in {"GET","POST","REQUEST","COOKIE"}; comparison events never count
  def handler_executed(zend_payload: Mapping, handler: str) -> bool     # any event attributed to handler
  def record_reach(reach: dict, zend_payload: Mapping, handler: str, *, phase: str, version: str,
                   request_id: str, trace_file: str) -> list[tuple[str, str]]
      # updates reach = {"executed": bool, "params": {"SOURCE:name": first_reached}}; first write wins;
      # returns newly reached keys
  def phase_of_trace(relative_path: str) -> str      # "replay" | "probe" from versions/<v>/<dir>/.../zend/<file>
  ```

- Coordinator ghi `state["reach"]`:
  - worker: trong `_read_run`, giai đoạn `fuzz`;
  - replay và probe: khi candidate kết thúc, quét `run_dir/versions/*/**/zend/*.json` như `_zend_traces`, giai đoạn lấy từ `phase_of_trace`.
- Thứ tự ghi: replay và probe trước, rồi tới fuzz, vì `first_reached` phải là lần sớm nhất theo thời gian. Mỗi trace có `timestamp`, lấy theo trường thời gian mà Zend payload có; nếu không có thì dùng mtime của file. Cách chọn ghi vào ledger.
- Bằng chứng chép ra `run_dir/evidence/<request_id>.json` luôn đi qua `redact_trace` / `redact_request` (Task 8) **ngay từ lần ghi đầu tiên**. Không có đường nào ghi trace hay request chưa che ra đĩa.
  - `literals = plugin_literals(--plugin-zip hoặc --static-params-zip)`.
  - Không có ZIP nào thì `literals = frozenset()`, tức mọi giá trị đều bị che.
- Ghi reach chỉ khi `--experiment` hoặc `--static-primary-configs` được bật.

- [ ] **Step 1: Đọc** `gate_runner.py:167`, `probe_runner.py:702`, `worker_runner.py:215` để lấy tên các thư mục mà replay và probe lưu trace. Viết bảng ánh xạ tên thư mục sang giai đoạn vào docstring của `phase_of_trace`. Ví dụ thấy trong output thật: `versions/v1/replay/zend` → `replay`; `versions/v0/probe/p1/zend` → `probe`.

- [ ] **Step 2: Viết test hỏng**

  ```python
  def test_read_by_right_handler_counts(self):
      z = zend([ev("POST", ["plan"], "read", "Demo::run"), ev("POST", ["x"], "in_array", "Demo::run"),
                ev("POST", ["y"], "read", "Other::run")])
      self.assertEqual(set(reached_inputs(z, "Demo::run")), {("POST", "plan")})

  def test_first_reached_keeps_earliest_phase(self):   # record replay then fuzz -> phase stays "replay"
  def test_fuzz_only_trace_gives_phase_fuzz(self):
  def test_phase_of_trace_names(self):                 # table from Step 1
  def test_worker_poll_records_reach_in_state(self):   # EvidenceRunner with fake batch -> state["reach"]["params"]["POST:plan"]["phase"] == "fuzz"
  def test_options_off_no_reach_key(self):
  def test_evidence_copy_is_redacted(self):            # fuzz request with pass=secret123 -> evidence/<id>.json has no "secret123"
  ```

- [ ] **Step 3: Chạy, phải hỏng**

  Run: `timeout 300 python -B -m unittest tests.test_online_linked_evaluation -v`
  Expected: FAIL, `ModuleNotFoundError: online_linked.evaluation`.

- [ ] **Step 4: Cài** theo Interfaces.

- [ ] **Step 5: Chạy, phải qua**

  Run: `timeout 900 python -B -m unittest tests.test_online_linked_evaluation tests.test_online_linked_coordinator -v`
  Expected: PASS.

- [ ] **Step 6: Commit**

  `feat(phase1): record first reach of each param per phase, worker traces included`

### Task 10: `contribution_check`

**Files:**
- Modify: `fuzzer/online_linked/evaluation.py`
- Modify: `fuzzer/online_linked/coordinator.py` (sau khi worker của version dừng, trước khi dọn trạng thái version; đọc `_run_candidate` để lấy điểm gọi)
- Test: `fuzzer/tests/test_online_linked_evaluation.py`

**Interfaces:**
- Produces:

  ```python
  CONTRIBUTION_LIMIT = 20
  def classify_contribution(first: bool, baseline: bool, second: bool) -> str
  def changed_param_names(fuzz_request: Mapping, config: Mapping) -> list[str]
  ```

  Coordinator method `_run_contribution_checks(version) -> None`:

  - Với mỗi param có `first_reached.phase == "fuzz"` thuộc version đó, khi bộ đếm `state["contribution_checks_used"]` của **campaign** còn dưới 20, gửi ba replay theo thứ tự:
    1. request fuzz: config của version + `_restore_request_values` từ request artifact;
    2. baseline: config của version;
    3. request fuzz lần nữa.
  - Gửi bằng `self.replay_runner(...)` như `gate_v0`. Lưu trace vào `versions/<v>/contribution/<n>/{request,zend}`.
  - Ghi vào `reach.params[key].contribution_check = {"result", "changed_params": [names]}`.
  - Hết lượt, hoặc thiếu request artifact: `result = "not_run"` kèm `reason`.
  - Bộ đếm là của campaign (truyền vào qua tham số mới `contribution_budget` của `OnlineLinkedCoordinator`, là một `list[int]` dùng chung) để giới hạn 20 áp cho **cả run**.

Bảng kết quả (spec mục 7):

| first | baseline | second | result |
| --- | --- | --- | --- |
| T | F | T | `contribution_evidence` |
| T hoặc second T | T | | `reproduced_baseline_also` |
| đúng một trong first/second là T | F | | `reproduced_unstable` |
| F | | F | `not_reproduced` |

- [ ] **Step 1: Viết test hỏng**

  ```python
  def test_classification_table(self):
      self.assertEqual(classify_contribution(True, False, True), "contribution_evidence")
      self.assertEqual(classify_contribution(True, True, False), "reproduced_baseline_also")
      self.assertEqual(classify_contribution(False, True, True), "reproduced_baseline_also")
      self.assertEqual(classify_contribution(True, False, False), "reproduced_unstable")
      self.assertEqual(classify_contribution(False, False, False), "not_reproduced")
      self.assertEqual(classify_contribution(False, True, False), "not_reproduced")

  def test_order_is_fuzz_baseline_fuzz(self):         # fake replay_runner records 3 calls in order
  def test_limit_twenty_per_run_then_not_run(self):   # 21 fuzz-first params across two candidates -> 1 "not_run"
  def test_changed_param_names_names_only(self):      # values never in the result
  ```

- [ ] **Step 2: Chạy, phải hỏng.** Lệnh như Task 9. Expected: FAIL, `ImportError: classify_contribution`.

- [ ] **Step 3: Cài.**

- [ ] **Step 4: Chạy, phải qua**

  Run: `timeout 900 python -B -m unittest tests.test_online_linked_evaluation tests.test_online_linked_coordinator -v`
  Expected: PASS.

- [ ] **Step 5: Commit**

  `feat(phase1): fuzz-baseline-fuzz contribution check, at most 20 per run`

### Task 11: `static-params.json` schema 2

**Files:**
- Modify: `fuzzer/online_linked/static_params.py` (`write_static_params_report`)
- Modify: `fuzzer/online_linked/coordination/campaign.py` (`:640-644`)
- Test: `fuzzer/tests/test_online_linked_static_params.py`

**Interfaces:**
- Produces: `write_static_params_report(batch_state_path, plugin_zip, *, schema: int = 1) -> Path`.
  - Schema 1 giữ nguyên.
  - Schema 2: `{"schema_version": 2, "plugin_zip", "static_primary": {status, reason}, "summary": {...}, "runtime_endpoints": [...], "candidates": [...]}`.
    - `candidates[]` (chỉ `static` và `static+runtime`) có:
      - `hook_name`, `discovery_source`, `registration`, `handler`;
      - `static_params: [{"location", "name", "reach", "first_reached", "contribution_check", "in_final_config"}]`;
      - `other_params: [{"location", "name", "param_origin"}]`: param có trong final config nhưng không phải param tĩnh.
        - `param_origin` là `zend_discovered`, `seed` hoặc `unattributed` (mục "Cách đọc trạng thái").
        - Danh sách này tách khỏi `static_params` và **không** mang `reach`.
      - `regex_reads`: các dòng schema 1 (`confirmed`/`touched`/`untouched`) cho handler đó, thêm `reach`.
    - `runtime_endpoints`: mỗi endpoint `runtime` **một dòng**, gộp theo `endpoint_key`:
      - `{endpoint_key, hook_name, target, method, method_origin, scope: "not_in_static_output" | "beyond_static_scope", handlers: [callback...]}`;
      - nhiều handler cùng endpoint nằm chung một dòng.
      - Khi `static_primary.status` là `failed` hoặc `no_input`: trường này là `null`, kèm `runtime_endpoints_note: "static analysis did not complete; difference unknown"`.
      - Khi có ít nhất một dòng `not_in_static_output`: thêm `not_in_static_output_note: "absent from PHUZZ static config output; hook detection not checked"`.
    - `summary`, mỗi số ghi rõ đơn vị (`endpoints` hoặc `candidates`) và mẫu số:
      - theo `discovery_source` và theo `registration`: `{"endpoints": n, "candidates": m}`;
      - `not_in_static_output`, `beyond_static_scope`, `added_by_runtime`: số endpoint, kèm `candidates` để đối chiếu;
      - số param tĩnh `reached` / `not_observed`;
      - số param theo `param_origin`.
- Param tĩnh `(location, name)` là `reached` khi `reach.params` có khoá tương ứng:
  - `body` → `POST:name` hoặc `REQUEST:name`;
  - `query` → `GET:name` hoặc `REQUEST:name`;
  - `cookie` → `COOKIE:name`.
- Campaign gọi `schema=2` khi `--static-primary-configs` bật. `registration` lấy từ item:
  - `registered_at_start` cho `static+runtime`;
  - `registered_during_run` (kèm version, request_id, phase) hoặc `never_registered` cho `static`.

- [ ] **Step 1: Viết test hỏng**

  ```python
  def test_schema2_only_for_static_sources(self):        # runtime candidate absent; static+runtime and static present
  def test_static_params_are_the_denominator(self):      # regex-only name appears in regex_reads, not static_params
  def test_not_observed_when_no_read(self):
  def test_schema1_unchanged_when_option_off(self):      # existing tests keep passing
  def test_never_registered_static_hook(self):
  def test_runtime_endpoints_list_the_difference(self):  # one runtime candidate -> in runtime_endpoints, not in candidates
  def test_runtime_endpoints_null_when_static_failed(self):
  def test_runtime_endpoints_count_endpoints_not_candidates(self):
      # E1 with handlers H1..H3 and E2 with H4, all runtime -> 2 rows; summary added_by_runtime == {"endpoints": 2, "candidates": 4}
  def test_rest_is_beyond_scope_ajax_is_not_in_static_output(self):
      # runtime rest_route:/a and wp_ajax_b -> not_in_static_output.endpoints == 1, beyond_static_scope.endpoints == 1
  def test_not_in_static_output_carries_detection_note(self):   # note present; no field or text says "missed"
  def test_param_origin(self):
      # param in a child version's known_parameters -> zend_discovered; param already in v0 (minted nonce) -> seed;
      # param in neither -> unattributed
  def test_runtime_is_not_not_observed(self):
      # a Zend-only param lands in other_params with no "reach" key; a static param never read is
      # reach == "not_observed"; no other_params row has reach, no static_params row has discovery_source
  ```

- [ ] **Step 2: Chạy, phải hỏng.**

  Run: `timeout 300 python -B -m unittest tests.test_online_linked_static_params -v`
  Expected: FAIL ở các test mới.

- [ ] **Step 3: Cài.** Đọc `reach` từ state của từng candidate. Mọi giá trị đi qua `redaction`.

- [ ] **Step 4: Chạy, phải qua.** Cùng lệnh. Expected: PASS.

- [ ] **Step 5: Commit**

  `feat(phase1): static-params.json schema 2 with reach and contribution per static param`

### Task 12: `evaluation.json`, validity và so sánh cặp

**Files:**
- Modify: `fuzzer/online_linked/evaluation.py`
- Modify: `fuzzer/online_linked/coordination/campaign.py` (cuối `run_online_linked`, sau export)
- Test: `fuzzer/tests/test_online_linked_evaluation.py`

**Interfaces:**
- Produces:

  ```python
  def write_evaluation(batch_state_path: Path, *, run_conditions: Mapping, agt_report: Path | None) -> Path
      # evaluation.json: per candidate {identity, endpoint_key, discovery_source, executed,
      #   observed_params: [keys], final_config_params: [{key, param_origin}]}, and run metrics.
      # Every count of endpoints is {"endpoints": n, "candidates": m}; endpoints are distinct endpoint_key:
      #   executed (an endpoint is executed when any of its candidates is), queued, finished/queued,
      #   not_in_static_output / beyond_static_scope / added_by_runtime (runtime endpoints split by
      #     in_static_scope; all three null unless static_primary.status in {ok, empty}; null when
      #     ONLINE_STATIC_PRIMARY is off),
      # param counts: observed_params, observation_ratio, final_config_params, params_by_origin
      #   {static, zend_discovered, seed, unattributed}, by_phase, contribution counts,
      # cost {seconds, versions, probes, requests}
  def run_validity(batch_state: Mapping, *, php_log_text: str, tmpfs_percent: tuple[float, float],
                   agt_report: Mapping | None, environment_reset: bool) -> dict
      # {"status": "completed", "validity": "valid"|"invalid", "invalid_reasons": [...]}
  def comparable(a: Mapping, b: Mapping) -> tuple[bool, list[str]]
      # same zip_sha256, code_commit, experiment, budget {max_seconds, max_versions, campaign_seconds,
      #   parallel, parallel_nodes}; both valid; only arm options and seed may differ
  def compare_runs(paths: Sequence[Path]) -> dict   # refuses non-comparable pairs; min/median/max per metric per arm
  ```

  - CLI: `python -m online_linked.evaluation compare <evaluation.json>...`, in bảng và ghi JSON.
  - `batch-state.json` có thêm `experiment = run_validity(...) | {"run_conditions": ...}`.
  - `run_conditions` do PowerShell truyền vào qua file JSON (Task 13).

Luật validity (spec mục 9):

| Lý do | Khi |
| --- | --- |
| `STATIC_PRIMARY_UNAVAILABLE` | `static_primary.status` thuộc {`failed`, `no_input`}; `empty` **không** làm run `invalid` |
| `CANDIDATE_CAP_EXCEEDED` | `candidate_cap.dropped` khác rỗng |
| `DISK_FULL` | log có `No space left on device`, hoặc tmpfs > 95 ở đầu hay cuối |
| `REPLAY_INFRA_FAILURE` | số candidate có `terminal_reason` thuộc {`V0_REPLAY_NO_ARTIFACT`, `V0_REPLAY_PROCESS_FAILED`} > 20% |
| `WORKER_START_FAILURE` | có event hoặc reason `CHILD_WORKER_START_FAILED` |
| `AGT_GATEWAY_FAILURE` | `agt_report` có gateway 5xx hoặc timeout |
| `ENVIRONMENT_NOT_RESET` | `environment_reset` là False |

- [ ] **Step 1: Viết test hỏng.** Mỗi lý do một test, và:

  ```python
  def test_twenty_percent_is_not_invalid_but_above_is(self):     # 1/5 -> valid, 2/5 -> invalid
  def test_comparable_rejects_budget_difference_but_runs_stay_valid(self):
  def test_compare_refuses_invalid_run(self):                    # Review Focus 5
  def test_empty_static_is_valid_and_counts_runtime_endpoints(self):
      # status empty; runtime: wp_ajax_a (2 handlers), rest_route:/b -> valid;
      # not_in_static_output == {"endpoints": 1, "candidates": 2}; beyond_static_scope == {"endpoints": 1, "candidates": 1};
      # added_by_runtime == {"endpoints": 2, "candidates": 3}
  def test_difference_metrics_null_when_static_failed_or_off(self):
  def test_compare_reports_endpoint_and_candidate_units(self):   # compare output keeps both units per metric and the not_in_static_output note
  def test_observation_ratio_catches_bloated_config(self):       # 150 params/70 observed < 100/80
  def test_no_secret_in_any_phase1_output(self):                 # Review Focus 3: fake run with pass=secret123 and a nonce;
      # walk the batch dir: static-params.json, evaluation.json, batch-state.json, agt-report.json, evidence/*
      # -> neither value appears in any file
  ```

- [ ] **Step 2: Chạy, phải hỏng.** Lệnh như Task 9. Expected: FAIL.

- [ ] **Step 3: Cài.**

- [ ] **Step 4: Chạy, phải qua.** Cùng lệnh. Expected: PASS.

- [ ] **Step 5: Commit**

  `feat(phase1): evaluation.json, run validity and comparable-pair check`

### Task 13: AGT đủ 10 gateway, reset môi trường, `FUZZER_SEED`

**Files:**
- Create: `fuzzer/discovery/wordpress/agt_gateways.py`
- Modify: `fuzzer/online_linked/coordination/worker.py` (`worker_start_command`), `worker_runner.py:441`, `parallel_runner.py:175`, `coordinator.py` (`__init__` nhận `fuzzer_seed_base`)
- Modify: `scripts/wordpress/run-wordpress-phuzz.ps1` (`:970-972`; trước `Start-WordPressWithTheme` cho reset)
- Test: `fuzzer/tests/test_agt_gateways.py`, `fuzzer/tests/test_online_linked_worker.py` (hoặc file test worker hiện có)

**Interfaces:**
- Consumes: `default_probes`, `run_probe` (`discovery/wordpress/bootstrap_probe_runner.py`).
- Produces:

  ```python
  def run_agt(base_url: str, report_path: Path, *, admin_cookies: Mapping[str, str] | None,
              count_hooks: Callable[[], int], http_client=None) -> dict
      # every default probe except admin_ajax_probe (sent by Invoke-ZendAdminAjaxBootstrap as today);
      # wp_admin_index / wp_admin_admin with admin_cookies; report rows {probe_id, status_code, redirected,
      # error, new_hooks}; no cookie or header values in the report
  ```

  - CLI: `python -m discovery.wordpress.agt_gateways --base-url ... --report ... --login-user ... --login-password-env VAR`. Lấy cookie bằng POST tới `wp-login.php`, dùng đúng tài khoản mà `fuzzer.py` `login()` dùng (đọc `login()` để biết nguồn). Mật khẩu chỉ đi qua biến môi trường, không qua đối số dòng lệnh.
  - `worker_start_command(..., fuzzer_seed: int | None = None)`: thêm `-e FUZZER_SEED=<n>` khi khác `None`.
  - Seed = `experiment_seed + 1000 * candidate_index + fuzzer_node_id`. *Ruling của plan:* spec ghi "seed của run + chỉ số candidate", nhưng các node song song của cùng candidate cần seed khác nhau, nếu không chúng fuzz giống hệt nhau. Ghi ruling này vào ledger.

- [ ] **Step 1: Viết test hỏng**

  ```python
  def test_agt_sends_nine_probes_admin_pages_logged_in(self):     # fake http client records calls
  def test_gateway_error_does_not_raise_and_is_reported(self):
  def test_report_has_no_cookie_values(self):
  def test_worker_command_has_seed_only_when_given(self):
  def test_parallel_nodes_get_distinct_seeds(self):
  ```

- [ ] **Step 2: Chạy, phải hỏng**

  Run: `timeout 300 python -B -m unittest tests.test_agt_gateways -v`
  Expected: FAIL, `ModuleNotFoundError`.

- [ ] **Step 3: Cài phần Python**

  `count_hooks` đọc số callback đã đăng ký trong `total_coverage.json` của container `web`. Đọc `Initialize-ZendCallbackRegistry` trong `run-wordpress-phuzz.ps1` để lấy đường dẫn file, rồi đọc qua `docker compose exec -T web php -r`.

- [ ] **Step 4: Sửa PowerShell**

  - Khi `OnlineAgtAllGateways -eq 1`: thay `Invoke-ZendRestRouteBootstrap` bằng lời gọi CLI `agt_gateways`, giữ `Invoke-ZendAdminAjaxBootstrap` (spec mục 3). Ghi `agt-report.json` vào `fuzzer/output/online-linked/<run>/` và truyền `-AgtReportPath`.
  - Khi `OnlineExperiment -eq 1`, trước `Start-WordPressWithTheme`:
    - reset DB và xoá `/shared-tmpfs/hook-coverage`;
    - ghi `run_conditions.json` gồm `zip_sha256`, `code_commit` (`git rev-parse HEAD`), `experiment_seed` (tự sinh nếu không có), ngân sách, `environment_reset`, tmpfs % lúc đầu;
    - truyền `--experiment`, `--experiment-seed`, `--plugin-zip`.
  - **Reset DB là thao tác phá dữ liệu.** Người thực thi **dừng lại và hỏi người dùng** trước khi viết hay chạy lệnh reset đầu tiên, và nêu đúng các điểm dưới đây.
    - **Phạm vi:**
      - Service `db` (`docker-compose.yml:59`, image `mysql`) không khai báo volume có tên. Dữ liệu nằm trong volume ẩn danh (anonymous volume) của container `db` thuộc compose project này.
      - Reset xoá toàn bộ database `db`: bản cài WordPress, user, option, dữ liệu của plugin và theme.
      - **Không** đụng tới: ZIP plugin, `fuzzer/output/`, config trong `fuzzer/configs/`, file của container `web`, và các compose project khác.
      - Xoá `/shared-tmpfs/hook-coverage` cũng xoá artifact runtime mà các run trước giữ lại bằng `-OnlineKeepRuntimeArtifacts 1`.
    - **Sao lưu trước mỗi lần reset:** hàm PowerShell mới `Backup-PhuzzDatabase -BackupDir -LegacyRunId -Keep -ComposeArgs` chạy `mysqldump` qua `docker compose exec -T db`, với tài khoản đã khai trong `docker-compose.yml`.
      - **Ghi qua file tạm:** dump ghi vào `<tên>.sql.partial`. Chỉ khi file qua bước xác nhận bên dưới mới được đổi tên thành `.sql`. File `.partial` không bao giờ được coi là backup. Lần chạy sau gặp `.partial` thì xoá nó và báo trong log.
      - **Xác nhận một file backup** (`Test-PhuzzDatabaseBackup`). File hợp lệ khi đủ cả 4 điều kiện:
        1. lệnh dump trả exit code 0 và file khác rỗng;
        2. dòng cuối là `-- Dump completed on …` (mysqldump chỉ ghi dòng này khi dump xong);
        3. phần đầu có `Database: db`, đúng database của service `db`;
        4. có `CREATE TABLE` của bảng `options` của WordPress (theo `$table_prefix` đọc từ `wp-config.php` trong container `web`).
      - **Định danh:** mỗi file `.sql` hợp lệ có một file đi kèm `<tên>.json` ghi:
        - `compose_project`: lấy từ `docker compose config --format json` (trường `name`);
        - `compose_file`: đường dẫn tuyệt đối của `docker-compose.yml`;
        - `database`: `db`; `table_prefix`;
        - `siteurl`: đọc từ bảng `options` trước khi dump;
        - `sha256` và `size` của file `.sql`; `created_at`.
      - **Mỗi project một thư mục con:** `<BackupDir>/<compose_project>/`. Backup của project khác không bao giờ nằm chung thư mục.
      - Bất kỳ bước nào ở trên lỗi: **không** reset, run dừng kèm thông báo nêu điều kiện bị trượt.
    - **File backup là dữ liệu nhạy cảm.** Nó chứa user WordPress, email, password hash, cấu hình và dữ liệu của plugin. Quy tắc riêng cho nó:
      - **Nơi lưu:** `ONLINE_DB_BACKUP_DIR`, mặc định `%USERPROFILE%\phuzz-db-backups`.
        - Thư mục này nằm **ngoài** repo và ngoài mọi thư mục output của run, nên các bước gom output, bằng chứng, báo cáo hay phụ lục luận văn không bao giờ chạm tới nó.
        - `Backup-PhuzzDatabase` **từ chối** một thư mục nằm trong repo. `.gitignore` không được coi là biện pháp bảo vệ.
      - **Quyền truy cập:** lần đầu tạo thư mục, bỏ quyền kế thừa và chỉ cấp cho user hiện tại: `icacls <dir> /inheritance:r /grant:r "$env:USERNAME:(OI)(CI)F"`. Nếu `icacls` lỗi thì không sao lưu, và cũng không reset.
      - **Bản backup gốc:** bản backup hợp lệ đầu tiên của project được ghi thành `baseline-<thời điểm>.sql` (kèm `.json`).
        - Đây là bản duy nhất chứa database ban đầu của người dùng. Script **không bao giờ** tự xoá hay ghi đè nó; quy tắc luân phiên bên dưới bỏ qua mọi file `baseline-*`.
        - **Bản gốc chỉ được công nhận** khi có đúng một cặp `baseline-*.sql` + `.json` trong thư mục của project, và:
          - `.json` khớp `compose_project`, `compose_file`, `database` hiện tại;
          - `sha256` và `size` của file `.sql` khớp `.json`;
          - file `.sql` vẫn qua `Test-PhuzzDatabaseBackup`.
        - Kiểm lại các điều kiện này **trước mỗi lần reset**, không chỉ lần đầu. Có file `baseline-*.sql` thôi thì không đủ.
        - Các trường hợp còn lại:

          | Tình huống | Hành động |
          | --- | --- |
          | Chưa có `baseline-*` nào | Ghi bản gốc, xác nhận, rồi mới cho reset |
          | Có bản gốc nhưng không khớp định danh, hash sai, thiếu `.json`, hoặc không qua xác nhận | **Không** reset, **không** ghi đè. Dừng và báo người dùng tên file cùng điều kiện bị trượt. Người dùng tự xử lý |
          | Có nhiều hơn một `baseline-*` | Như dòng trên |

        - Đã có bản gốc được công nhận thì không tạo bản gốc mới, kể cả khi người dùng chạy lại từ đầu.
        - Chỉ người dùng xoá bản gốc, bằng tay, khi đã xong thực nghiệm.
      - **Thời gian lưu các bản còn lại:** các bản `run-<legacy_run_id>.sql` chỉ giữ `ONLINE_DB_BACKUP_KEEP` file mới nhất (mặc định 3). File cũ hơn bị xoá ngay sau khi backup mới ghi xong. Người dùng xoá cả thư mục khi xong thực nghiệm.
      - **Không lan ra ngoài:** `run_conditions.json` và log chỉ ghi tên file backup, không ghi nội dung. Không chép file backup vào thư mục run hay `evidence/`. Không commit, không đính kèm.
      - Khi hỏi người dùng trước lần reset đầu tiên, nêu cả nơi lưu, quyền truy cập, tên bản gốc và số bản `run-*` giữ lại để người dùng xác nhận hoặc đổi.
    - **Reset:** gỡ container `db` cùng volume ẩn danh của nó (`docker compose rm -s -f -v db`), rồi `Start-WordPressWithTheme` dựng lại như bình thường.
    - **Phục hồi:** muốn về database ban đầu thì dùng `baseline-*.sql`; muốn về trạng thái trước một run thì dùng `run-<legacy_run_id>.sql`. Nạp file `.sql` vào database `db` qua `docker compose exec -T db mysql ... db < <file>`. Ghi cách phục hồi (tên file, không có nội dung) vào `run_conditions.json` (`db_backup`) và vào log.
    - **Test** (trong `tests/test_online_linked_phase1_options.py`, gọi PowerShell, giả lập lệnh dump bằng một hàm thay thế):
      - `test_backup_refuses_dir_inside_repo`;
      - `test_backup_keeps_latest_n` (4 lần backup với `Keep 3` → còn bản gốc và 3 file `run-*` mới nhất);
      - `test_baseline_is_first_backup_and_never_rotated` (5 lần backup với `Keep 1` → bản gốc vẫn là file của lần đầu, nội dung không đổi);
      - `test_existing_baseline_is_not_replaced` (đã có bản gốc được công nhận → lần backup sau ghi `run-*`, không tạo bản gốc mới);
      - `test_empty_dump_blocks_reset`;
      - `test_truncated_dump_is_not_a_backup` (thiếu dòng `-- Dump completed`: không đổi thành `.sql`, không ghi bản gốc, không reset);
      - `test_failed_first_backup_does_not_count_as_baseline` (lần đầu dump lỗi để lại `.partial`; lần sau xoá `.partial` và ghi bản gốc mới);
      - `test_baseline_of_other_project_blocks_reset` (`.json` có `compose_project` khác → dừng, không reset, file không đổi);
      - `test_baseline_hash_mismatch_blocks_reset` (sửa một byte của `baseline-*.sql` → dừng, không reset);
      - `test_wrong_database_dump_is_rejected` (phần đầu ghi `Database: other` → không hợp lệ);
      - `test_run_conditions_has_backup_name_only` (nội dung dump giả không xuất hiện trong `run_conditions.json`).
    - **Cần kiểm ở Task 14:** sau khi reset, WordPress có tự cài lại và plugin có được kích hoạt lại không. Nếu không, dừng lại và hỏi người dùng, không tự viết bước cài đặt.
    - Reset chỉ chạy khi `OnlineExperiment -eq 1`.

- [ ] **Step 5: Chạy, phải qua**

  Run: `timeout 600 python -B -m unittest tests.test_agt_gateways tests.test_bootstrap_probe_runner tests.test_zend_admin_ajax_bootstrap tests.test_online_linked_phase1_options -v`
  Expected: PASS.

- [ ] **Step 6: Commit**

  `feat(phase1): AGT over all ten gateways, experiment reset and per-worker FUZZER_SEED`

### Task 14: Cả bộ test và chạy thật

**Files:**
- Modify: `plugin-test-checklist.md` (chỉ các dòng config mà lượt chạy thật tạo ra, theo AGENTS.md)

- [ ] **Step 1: Chạy cả bộ test**

  Run: `timeout 3600 python -B -m unittest discover -s tests -t . > ../../../.superpowers/phase1-suite.log 2>&1; tail -5 ../../../.superpowers/phase1-suite.log`
  Expected: dòng cuối là `OK` (hoặc `OK (skipped=N)`, và phải liệt kê test bị bỏ qua). Test hỏng sẵn từ trước cũng phải ghi tên.

- [ ] **Step 2: Kiểm `X-Fuzzer-Covid`**

  Với cả 10 gateway, request không có header này có xuất hiện trong `total_coverage.json` không (spec mục 3)? Ghi kết quả vào ledger.

- [ ] **Step 3: Chạy thật Cookie Notice 2.4.8**

  - Chạy nhánh A, rồi nhánh C (`-OnlineExperiment 1`), mỗi lần trên môi trường đã reset.
  - Kiểm:
    - `cn_api_request` có `subscriptionID`, `plan`, `method` là `reached`;
    - không param tĩnh nào thiếu trong final config;
    - mọi `reached` có file trace;
    - `experiment.validity = valid`;
    - trong Git Bash, `grep -rF` không thấy giá trị `pass` hay nonce đã gửi trong các file đầu ra của run.

- [ ] **Step 4: Chạy thật Happy Addons 3.50.0, nhánh C**

  - 14 hook AJAX tĩnh được gộp, không có candidate trùng;
  - 7 route REST và `submit-uninstall-reason` có nguồn `runtime`. Trong `summary`, mỗi nhóm đếm theo endpoint, có kèm số candidate:
    - REST nằm ở `beyond_static_scope`;
    - `wp_ajax_happy-elementor-addons_submit-uninstall-reason` nằm ở `not_in_static_output`;
    - báo cáo trình bày riêng hai nhóm; `added_by_runtime` chỉ là tổng số endpoint ghi nhận thêm, và không dòng báo cáo nào dùng nó hay một trong hai nhóm để nói "bỏ sót".
  - `lost_runtime_candidates` rỗng;
  - `agt-report.json` có đủ 10 dòng.

- [ ] **Step 5: Chạy thật WPForms, nhánh C**

  `wpforms` và `__amp_form_verify` có trong final config và là `not_observed`.

- [ ] **Step 6: Cập nhật `plugin-test-checklist.md`** cho các config đã kiểm, giữ riêng phần sinh config, runtime, replay và fuzz như AGENTS.md yêu cầu.

- [ ] **Step 7: Commit**, chỉ khi người dùng cho phép.

  Thực nghiệm đầy đủ (N = 3 bộ ba A/B/C cho mỗi plugin, hơn 9 giờ) **không** thuộc plan này. Đó là một lần chạy riêng, sau khi người dùng duyệt kết quả Task 14.
