# Kế hoạch dừng sớm gate replay khi response lỗi không chạm callback

> **Dành cho người thực hiện:** BẮT BUỘC dùng `superpowers:subagent-driven-development` (khuyến nghị) hoặc `superpowers:executing-plans` để làm theo từng task. Các bước dùng checkbox (`- [ ]`) để theo dõi.

**Mục tiêu:** Ở gate replay (`GateRunner.gate_v0`), khi đã nhận response hoàn chỉnh (HTTP 200–599) của một artifact chắc chắn thuộc run hiện tại mà callback đích không chạy, dừng ngay thay vì chờ hết timeout 30 giây.

**Kiến trúc:** Sửa ba chỗ.
- `run_generated_configs` nhận keyword mới `stop_on_error_response` (mặc định `False`). Chỉ gate bật cờ này; CLI giữ nguyên mặc định.
- Khi cờ bật và artifact xác minh được thuộc run hiện tại, `_stop_reason_for_request_artifact` trả `"request_completed"` cho cả status khác 200.
- Khi cờ bật, trước khi dừng với lý do `request_completed`, `_run_until_callback` kiểm tra tiến trình replay. Nếu tiến trình đã thoát thì dùng mã thoát đó làm kết quả, để lỗi tiến trình không bị che. Khi cờ tắt (CLI), hành vi giữ nguyên hoàn toàn, kể cả với HTTP 200.

**Công nghệ:** Python 3.12, `unittest`.

**Căn cứ:** Phân tích ngày 25/11/2026 trong phiên rà soát commit `46d11576`. Có 50 candidate `V0_CALLBACK_NOT_REACHED` với `validation_status=not_observed`: 48 ở astra-sites và 2 ở premium-addons. Mỗi candidate gửi 1 request, nhận HTTP 400, callback không chạy, và chờ khoảng 30 giây (`window_elapsed`). Điều kiện `== 200` được đưa vào ở commit `b858ceea` (07/10) để giữ hành vi của commit `26caa567` (22/08). Plan đã qua hai vòng review của người dùng ngày 25/11/2026, và mọi điểm review đều đã được đưa vào.

## Ràng buộc chung

- Không commit hay push cho tới khi người dùng review xong (CLAUDE.md).
- **Phạm vi chỉ là gate replay.** Gate ép config sang `replay_only` (`gate_runner.py:110`), nên mỗi lần replay chỉ gửi một request. CLI (`generated_config_runner.py:602-611`) chạy config lấy thẳng từ summary, có thể gửi nhiều request, nên status khác 200 vẫn phải chờ như cũ. Không thêm tham số CLI hay biến môi trường. Khi cờ tắt, CLI không đổi hành vi nào, kể cả với HTTP 200 kèm tiến trình đã thoát.
- **Gate bao gồm cả reactivation.** `gate_v0` được gọi ở hai nơi:
  - lần gate đầu của `v0` (`coordinator.py:394`);
  - khi kích hoạt lại version cha của một pending probe (`probe_runner.py:203`); version cha này có thể không phải `v0`.

  Cả hai nơi dùng chung một lệnh gọi `replay_runner` (`gate_runner.py:135`). Config replay luôn bị ép sang `replay_only` (`gate_runner.py:110`), nên lý do "chỉ gửi 1 request" vẫn đúng. Vì vậy cờ được bật vô điều kiện ở lệnh gọi này.
- **Artifact được coi là thuộc run hiện tại** khi cả ba điều kiện đều đúng:
  - `legacy_run_id` của run khác rỗng;
  - payload có ít nhất một trong hai trường `legacy_run_id` hoặc `run_id`;
  - mọi key có mặt (bỏ khoảng trắng), kể cả khi giá trị rỗng hoặc `None`, đều bằng `legacy_run_id` của run. Vì vậy một key có mặt nhưng rỗng sẽ làm artifact không được xác minh.

  Tiêu chí này chặt hơn `_artifact_matches_run` (dòng 170). Hàm đó chỉ đọc `legacy_run_id` khi trường này có giá trị, nên bỏ qua trường hợp `run_id` lệch, trong khi diagnostics ở dòng 457 lại coi đó là xung đột.
- Kết quả của gate không đổi: candidate 3xx/4xx/5xx không có callback vẫn ra `V0_CALLBACK_NOT_REACHED`, chỉ nhanh hơn. Tiến trình replay lỗi vẫn ra `V0_REPLAY_PROCESS_FAILED`.
- 3xx cũng dừng sớm. Lý do: fuzzer gửi với `allow_redirects=False` (`fuzzer.py:778`).
- Chạy test bằng mẫu `subprocess.run(..., timeout=...)` của repo. Không dùng lệnh `timeout`, vì trong PowerShell đó là `timeout.exe` của Windows.

## Điểm cần chú ý khi review

1. **Tiến trình đã thoát khi thấy artifact:** artifact 400 hoặc 200 xuất hiện khi tiến trình đã thoát với mã 1 phải ra `failed`, không được thành `stopped_on_request`. Mã `STOP_ON_VULN_EXIT_CODE` phải ra `vuln_found`. Test ở bước 3.
2. **Không xác minh được run** (run ID của run rỗng, artifact thuộc run khác, hoặc `run_id` và `legacy_run_id` mâu thuẫn): status khác 200 vẫn chờ. Test ở bước 1 và bước 4.
3. **CLI hoặc lệnh gọi không bật cờ:** status khác 200 vẫn chờ, kể cả khi có run ID. Test ở bước 4.
4. **Callback chạy rồi trả lỗi:** vẫn chỉ dừng với `callback_reached` khi log Zend khớp. Test có sẵn `test_error_response_stops_reached_callback_only_with_matching_zend` giữ nguyên.
5. **Response chưa hoàn chỉnh** (thiếu status, status 0, 100, 600 hoặc giá trị không phải số): vẫn chờ. Test có sẵn `test_callback_stop_waits_for_final_response_status` giữ nguyên.

---

### Task 1: Gate dừng sớm với response lỗi không chạm callback, giữ đúng kết quả khi tiến trình lỗi

**File:**
- Sửa: `phuzz-main/code/fuzzer/hook_energy/seed_generation/generated_config_runner.py`, gồm `_artifact_matches_run` (thêm hàm mới ngay sau), `run_generated_configs` (dòng 333–351 và lệnh gọi ở dòng 391), `_run_until_callback` (dòng 667–718) và `_stop_reason_for_request_artifact` (dòng 721–730)
- Sửa: `phuzz-main/code/fuzzer/online_linked/coordination/gate_runner.py:135-141`
- Test: `phuzz-main/code/fuzzer/tests/test_generated_config_runner.py` và `phuzz-main/code/fuzzer/tests/test_online_linked_coordinator.py`

**Interface:**
- Hàm mới `_artifact_owned_by_run(payload: Any, run_id: str) -> bool`, áp dụng đúng tiêu chí ở phần Ràng buộc chung.
- `run_generated_configs(..., stop_on_error_response: bool = False)` truyền cờ xuống `_run_until_callback(..., stop_on_error_response: bool)`.
- `_stop_reason_for_request_artifact(candidate, name, payload, list_zend_artifacts, *, stop_on_error_response: bool = False) -> str | None`:
  - callback không chạy, status 200 → `"request_completed"`, như cũ;
  - callback không chạy, status 201–599 → `"request_completed"` nếu cờ bật, ngược lại trả `None`;
  - nhánh `callback_reached` và nhánh artifact chưa sẵn sàng giữ nguyên.
- `_run_until_callback` truyền `stop_on_error_response=stop_on_error_response and _artifact_owned_by_run(payload, legacy_run_id)` cho từng artifact.
- Khi `stop_on_error_response` bật và lý do dừng là `request_completed`, `_run_until_callback` gọi `process.poll()` trước khi terminate. Nếu tiến trình vẫn chạy thì chờ thêm bằng `process.wait(timeout=...)`, với thời gian chờ là số nhỏ hơn giữa `REQUEST_COMPLETED_EXIT_GRACE_SECONDS = 0.5` giây và thời gian còn lại của lượt replay. Nếu lượt replay đã hết thời gian thì bỏ qua bước chờ. Nếu hết thời gian chờ mà tiến trình chưa thoát thì coi là vẫn chạy. Test tương ứng là `test_exit_grace_wait_never_exceeds_replay_deadline`. Bước chờ này được bổ sung sau final review ngày 25/11/2026: PHP có thể ghi artifact trước khi fuzzer xử lý xong response, nên một crash ngay sau đó vẫn phải ra `failed`. Test tương ứng là `test_completed_response_keeps_exit_during_grace_verdict`. Nếu kết quả khác `None`, trả `(_process_status(returncode), returncode, None)` và không gọi `_terminate_process`. Áp dụng cho mọi status kể cả 200, nhưng chỉ khi cờ bật. Khi cờ tắt, nhánh dừng giữ nguyên như code hiện tại.
- Gate gọi `replay_runner(..., stop_on_callback=True, stop_on_error_response=True)`.

- [ ] **Bước 1: Sửa test ở mức hàm và thêm test cho hàm xác minh run**

Đổi tên `test_error_response_without_target_callback_keeps_waiting` (dòng 85) thành `test_completed_response_without_target_callback_stops_only_when_enabled`. Thêm docstring giải thích: gate replay chỉ gửi 1 request và không đi theo redirect, nên chờ thêm không thu được gì; còn CLI có thể gửi nhiều request, nên mặc định phải chờ.
```python
for status_code in (200, 302, 400, 403, 500):
    for enabled in (True, False):
        ...
        kwargs = {"stop_on_error_response": True} if enabled else {}
        self.assertEqual(_stop_reason_for_request_artifact(
            generated_config(), "request-one.json", payload, lambda: {"request-one.json"}, **kwargs,
        ), "request_completed" if enabled or status_code == 200 else None)
```
Ca `enabled=False` **không truyền keyword**, để kiểm tra giá trị mặc định và để chạy được trên code hiện tại.
Thêm `test_artifact_owned_by_run_requires_every_present_id_to_match`:
```python
cases = (
    ({"legacy_run_id": "r"}, "r", True),
    ({"run_id": "r"}, "r", True),
    ({"legacy_run_id": "r", "run_id": "r"}, "r", True),
    ({"legacy_run_id": " r ", "run_id": "r"}, "r", True),
    ({"legacy_run_id": "r", "run_id": "other"}, "r", False),
    ({"legacy_run_id": "other"}, "r", False),
    ({}, "r", False),
    ({"legacy_run_id": "r"}, "", False),
    ("not-a-mapping", "r", False),
)
for payload, run_id, expected in cases:
    with self.subTest(payload=payload, run_id=run_id):
        self.assertIs(_artifact_owned_by_run(payload, run_id), expected)
```

- [ ] **Bước 2: Thêm test đi qua toàn bộ runner với response 400, đúng dạng dữ liệu của astra-sites**

Tên test: `test_stop_on_error_response_stops_after_completed_400_without_expected_callback`.
- Payload: `{"legacy_run_id": "current-run", "run_id": "current-run", "response": {"status_code": 400}, "hook_coverage": {"registered_callbacks": {}, "executed_callbacks": {}, "blindspot_callbacks": {}}}`. Callback không được đăng ký và hook không chạy, nên kết quả phân loại là `not_observed` (`seed_validator.py:538-553`).
- Gọi `run_generated_configs` với `legacy_run_id="current-run"`, `stop_on_callback=True`, `stop_on_error_response=True`, `timeout_seconds=0.001` và `FakeProcess()` chưa thoát.

Các assertion:
```python
self.assertEqual(row["process_status"], "stopped_on_request")
self.assertEqual(row["stop_reason"], "request_completed")
self.assertEqual(row["validation_status"], "not_observed")
self.assertFalse(row["callback_reached"])
self.assertEqual(row["requests_created"], 1)
```

- [ ] **Bước 3: Thêm test tiến trình đã thoát không bị che bởi artifact**

Tên test: `test_completed_response_keeps_process_exit_verdict`.
- Dữ liệu: payload như bước 2. Chạy `subTest` theo từng `status_code` × mã thoát trong bảng dưới.
- Mỗi ca tạo `FakeProcess()` mới, đặt `process.returncode = code` trước khi chạy.
- Tham số gọi: `stop_on_error_response=True` và `finding_artifact_loader=lambda name: {}`, để ca `vuln_found` không đọc artifact thật qua Docker.
- Import `STOP_ON_VULN_EXIT_CODE` (định nghĩa ở `generated_config_runner.py:29`) cùng chỗ với các import có sẵn.

```python
for status_code, code, expected in (
    (400, 1, "failed"), (400, STOP_ON_VULN_EXIT_CODE, "vuln_found"), (400, 0, "exited"),
    (200, 1, "failed"), (200, 0, "exited"),
):
    ...
    self.assertEqual(row["process_status"], expected)
    self.assertEqual(row["exit_code"], code)
    self.assertIsNone(row["stop_reason"])
    self.assertFalse(any(command[:3] == ["docker", "rm", "-f"] for command in runner.commands))
```
Hai ca 200 ghi lại thay đổi có chủ ý, chỉ áp dụng cho gate. Trước đây, response 200 kèm tiến trình đã thoát ra `stopped_on_request` với mã 1 lẫn mã 0. Giờ mã 1 ra `failed` và mã 0 ra `exited`.

Thêm test `test_completed_200_without_flag_keeps_legacy_stop`. Test này khóa hành vi của CLI: payload 200 như trên, `FakeProcess()` có `returncode = 1`, gọi **không** truyền `stop_on_error_response`. Assertion:
```python
self.assertEqual(row["process_status"], "stopped_on_request")
self.assertEqual(row["stop_reason"], "request_completed")
```

- [ ] **Bước 4: Thêm test artifact 400 không làm dừng khi không được phép hoặc không xác minh được run**

Tên test: `test_error_response_keeps_waiting_without_enabled_owned_run`.
- Mọi ca đều có `timeout_seconds=0.001`, `stop_on_callback=True` và `FakeProcess()` chưa thoát.
- Chạy `subTest` theo bảng `(payload_ids, runner_run_id, stop_on_error_response)`:
  - `{"legacy_run_id": "other-run"}`, `"current-run"`, `True`: artifact của run khác;
  - `{"legacy_run_id": "current-run"}`, `""`, `True`: run ID của run rỗng;
  - `{"legacy_run_id": "current-run", "run_id": "other-run"}`, `"current-run"`, `True`: hai trường mâu thuẫn;
  - `{"legacy_run_id": "current-run", "run_id": "current-run"}`, `"current-run"`, không truyền keyword: CLI hoặc lệnh gọi không bật cờ. Ca này phải bỏ hẳn keyword, không được truyền `False`.

Assertion:
```python
self.assertEqual(row["process_status"], "window_elapsed")
```

- [ ] **Bước 5: Thêm test gate bật cờ**

Trong `tests/test_online_linked_coordinator.py`, thêm `test_v0_gate_replay_enables_error_response_stop`. Ghi lại kwargs của `replay_runner` theo mẫu fake `reactivation(rows, **kwargs)` (dòng 412), chạy gate v0, rồi kiểm tra:
```python
self.assertIs(gate_kwargs["stop_on_callback"], True)
self.assertIs(gate_kwargs["stop_on_error_response"], True)
```

- [ ] **Bước 6: Chạy để xác nhận test thất bại**

Chạy trong PowerShell, tại thư mục `phuzz-main/code/fuzzer`:
```powershell
python -c "import subprocess, sys; sys.exit(subprocess.run([sys.executable, '-m', 'unittest', 'tests.test_generated_config_runner', '-k', 'only_when_enabled', '-k', 'owned_by_run', '-k', 'completed_400', '-k', 'keeps_process_exit', '-k', 'without_enabled_owned_run', '-k', 'without_flag_keeps_legacy'], timeout=300).returncode)"
```
```powershell
python -c "import subprocess, sys; sys.exit(subprocess.run([sys.executable, '-m', 'unittest', 'tests.test_online_linked_coordinator', '-k', 'enables_error_response_stop'], timeout=300).returncode)"
```
Kết quả mong đợi trên code hiện tại:
- `ImportError` khi import `_artifact_owned_by_run`, nên cả module test lỗi ngay. Để thấy kết quả của từng test, tạm import hàm này bên trong test ở bước 1, thay vì import ở đầu file.
- Mọi ca truyền keyword `stop_on_error_response`, dù giá trị là gì, đều lỗi `TypeError: unexpected keyword argument`. Các ca này gồm: bước 1 với `enabled=True`, bước 2, bước 3, và ba ca có truyền keyword ở bước 4. Đây là RED hợp lệ: hành vi mới chỉ có khi bật cờ, nên không có cách nào thấy lỗi hành vi mà không có cờ.
- Các ca không truyền keyword đều PASS. Các ca này gồm: bước 1 với `enabled=False`, ca không truyền keyword ở bước 4, và `test_completed_200_without_flag_keeps_legacy_stop`. Đây là các test chặn hồi quy cho hành vi hiện tại.
- Bước 1 và bước 4 dùng `subTest`, nên trong cùng một test sẽ có ca FAIL lẫn ca PASS. Đọc kết quả theo từng subTest.
- Bước 5 FAIL với `KeyError: 'stop_on_error_response'`.

- [ ] **Bước 7: Sửa code theo phần Interface**

- [ ] **Bước 8: Chạy lại toàn bộ test của runner và coordinator**

```powershell
python -c "import subprocess, sys; sys.exit(subprocess.run([sys.executable, '-m', 'unittest', 'tests.test_generated_config_runner'], timeout=600).returncode)"
```
```powershell
python -c "import subprocess, sys; sys.exit(subprocess.run([sys.executable, '-m', 'unittest', 'tests.test_online_linked_coordinator'], timeout=3000).returncode)"
```
Kết quả mong đợi: cả hai lệnh đều có mã thoát 0 và in `OK`. Hai test ở mục 4 và 5 của phần "Điểm cần chú ý khi review" không phải sửa.

- [ ] **Bước 9: Dừng lại để người dùng review (không commit)**

Báo lại diff và kết quả test. Nêu rõ thay đổi phụ với status 200, chỉ áp dụng cho gate và reactivation: nếu tiến trình đã thoát thì giờ ra `failed` (mã 1) hoặc `exited` (mã 0) thay vì `stopped_on_request`. CLI không đổi. Nêu rõ chưa chạy trên plugin thật.

### Bổ sung sau review: dọn container phải được xác nhận (25/11/2026)

Lỗi có từ trước: `_terminate_process` không kiểm tra mã thoát của `docker rm -f`, nên mọi nhánh dừng vẫn báo đã dừng dù container có thể còn chạy. Các nhánh bị ảnh hưởng: `stopped_on_callback`, `stopped_on_request`, `window_elapsed`, và nhánh `TimeoutExpired` của `run_generated_configs`. Người dùng đồng ý sửa ngay trong thay đổi này.

- `_remove_container(container_name, run_command) -> bool` dùng cùng quy tắc với `online_linked.coordination.worker.remove_container`: chỉ khi Docker trả đúng thông báo "No such container" cho chính tên container này thì mới coi là container đã biến mất. Nếu `rm` thất bại, chạy `docker container inspect` để kiểm tra lại. Mọi câu trả lời khác (kể cả lỗi daemon hoặc timeout) đều coi là chưa xác nhận.
  - Ghi chú: không import trực tiếp `remove_container`, vì `hook_energy` không phụ thuộc vào `online_linked`.
- Khi cleanup chưa được xác nhận, runner ném `ContainerCleanupError("CONTAINER_CLEANUP_FAILED: <name>")`. Lỗi này thành row `runner_error`, và gate ghi `V0_REPLAY_PROCESS_FAILED`. Thay đổi này áp dụng cả cho CLI.
- Test:
  - `test_stop_reports_runner_error_when_container_cleanup_fails`
  - `test_stop_keeps_verdict_when_failed_rm_finds_container_gone`
  - `test_blocking_run_timeout_reports_runner_error_when_container_cleanup_fails`

#### Review lần 2 (Codex, 25/11/2026): cả 3 điểm đúng, đã sửa

1. **Container đang `removing` bị báo lỗi cleanup.** Lần inspect đầu có thể thấy `removing`, rồi Docker xoá xong trong lúc runner chờ CLI thoát. Giờ `_terminate_process` inspect lại một lần sau khi CLI thoát (`_container_absent`), nếu lần đầu chưa xác nhận được. Quy tắc vẫn chỉ nhận đúng thông báo "No such container: <name>". Không thêm vòng chờ như `worker.remove_container`. Test: `test_stop_keeps_verdict_when_container_removal_finishes_while_cli_exits`.
2. **Lỗi đọc artifact che lỗi cleanup.** Nhánh `except Exception` của `_run_until_callback` đã bỏ qua kết quả `_terminate_process`. Giờ nếu cleanup chưa được xác nhận thì ném `ContainerCleanupError("CONTAINER_CLEANUP_FAILED: <name> (after: <lỗi gốc>)")`. Lỗi gốc vẫn có trong lý do. Test: `test_artifact_poll_error_keeps_cleanup_failure_and_original_error`.
3. **Timeout khi đọc artifact bị ghi thành hết budget.** `except subprocess.TimeoutExpired` trong `run_generated_configs` giờ chỉ bọc lệnh `run_command` blocking (đường không `stop_on_callback`). `_run_until_callback` tự giữ deadline, nên `TimeoutExpired` từ nó luôn là lỗi I/O. Lỗi này đi vào nhánh `runner_error`, không xoá container lần hai và không thành `window_elapsed`. Thay đổi này áp dụng cho mọi lần gọi có `stop_on_callback=True`, kể cả CLI. Test: `test_artifact_poll_timeout_is_runner_error_not_replay_budget`.

#### Review lần 3 (Codex, 25/11/2026): đúng, đã sửa

4. **Kết quả "vắng mặt" có thể đã lỗi thời trước khi CLI thoát.** `docker rm -f` có thể trả "No such container" khi `docker compose run` vẫn đang tạo container. Container sinh ra sau đó tiếp tục chạy, nhưng runner vẫn báo dừng sạch. Giờ `_terminate_process` chỉ tin `rm` trước khi CLI thoát nếu `rm` thành công thật (mã 0). Mọi trường hợp khác (vắng mặt, `removing`, lỗi, timeout) đều phải được xác nhận bằng một lần `docker container inspect` sau khi CLI thoát. Lần inspect trước khi CLI thoát bị bỏ, vì kết quả của nó không dùng được. Nhánh blocking (`run_command` hết giờ) vẫn dùng `_remove_container` như cũ, vì `subprocess.run` đã kill CLI trước khi rm chạy.
   - Test mới: `test_stop_reports_cleanup_failure_when_container_appears_after_rm`.
   - Fixture được cập nhật theo ngữ nghĩa mới:
     - `test_stop_keeps_verdict_when_failed_rm_finds_container_gone`: inspect sau khi CLI thoát phải báo vắng mặt;
     - `test_stop_keeps_verdict_when_container_removal_finishes_while_cli_exits`: kết quả inspect phụ thuộc vào việc CLI đã thoát hay chưa.

#### Review lần 4 (Codex, 25/11/2026): đúng, đã sửa

5. **Container xuất hiện muộn được phát hiện nhưng không được dọn.** Sau khi CLI thoát, runner chỉ inspect, nên container đang `running` bị bỏ lại và row chỉ báo lỗi. Giờ nếu `rm` trước khi CLI thoát không trả mã 0, `_terminate_process` gọi `_remove_container` sau khi CLI thoát: `docker rm -f` có timeout 30 s, rồi inspect nếu `rm` thất bại. Lúc này CLI không còn tạo được container mới, nên thông báo "No such container" đáng tin. Nếu lần xoá này vẫn không xác nhận được thì giữ `CONTAINER_CLEANUP_FAILED`.
   - Test `test_stop_reports_cleanup_failure_when_container_appears_after_rm` được thay bằng `test_container_appearing_after_rm_is_removed_once_cli_exits`, gồm 2 subtest:
     - xoá thêm thành công thì giữ `window_elapsed`;
     - xoá thêm thất bại thì thành `runner_error` với `CONTAINER_CLEANUP_FAILED`.

     Cả hai subtest đều kiểm tra có đúng 2 lệnh `rm`.

### Task 2: Kiểm chứng trên plugin thật (người dùng chạy)

- [ ] Chạy lại astra-sites (hoặc một plugin có candidate `not_observed`), rồi ghép với run trước theo `identity` của candidate. Với mỗi candidate có mặt ở cả hai run và có `terminal_reason` thuộc nhóm gate (`V0_CALLBACK_NOT_REACHED`, `V0_REPLAY_PROCESS_FAILED`, `V0_REPLAY_NO_ARTIFACT`), đạt khi:
  - `terminal_reason` không đổi;
  - với các cặp thuộc **nhóm dừng mới**, runner row của gate (`versions[0].readiness.runner.runs[0]`) ở run sau phải thỏa **cả bốn** điều kiện:
    - `process_status = stopped_on_request`;
    - `stop_reason = request_completed`;
    - `duration_seconds` dưới 5 giây (ở run trước khoảng 30 giây);
    - `requests_created = 1`, và request duy nhất trong `diagnostics.requests` có `correlation.outcome = request_matches_run` và `http.status_code` từ **201 đến 599**.

    Hai điều kiện đầu xác nhận lệnh dừng đến từ nhánh "request đã xong". Nếu chỉ dựa vào thời gian, một tiến trình tự thoát sớm (`exited`) cũng đạt dù nhánh mới không chạy.

    Điều kiện cuối xác nhận lệnh dừng đến từ nhánh mới chứ không phải nhánh HTTP 200 cũ (`generated_config_runner.py:729`). Runner row không ghi artifact nào đã gây ra lệnh dừng, nên plan yêu cầu chỉ có đúng một request khớp run ID. Nếu cùng candidate trả 400 ở run trước nhưng 200 ở run sau, cặp đó không thuộc nhóm đạt mà được liệt kê để xem riêng.

  Nhóm dừng mới là các cặp mà ở run trước có `terminal_reason = V0_CALLBACK_NOT_REACHED`, đồng thời runner row có:
  - `process_status = window_elapsed`;
  - `requests_created >= 1`;
  - `validation_status` khác `no_artifact` và khác `callback_reached`;
  - ít nhất một request trong `diagnostics.requests` có `http.status_code` từ **201 đến 599** và `correlation.outcome = request_matches_run`. Không tính HTTP 200, vì 200 đã có đường dừng sớm từ trước, nên không kiểm chứng được nhánh mới.

  Những cặp ở run sau không thỏa điều kiện của nhóm dừng mới thì không tính đạt. Liệt kê chúng kèm `process_status`, `stop_reason` và `duration_seconds` để xem riêng.

  Các cặp `V0_CALLBACK_NOT_REACHED` ngoài nhóm này chỉ cần giữ nguyên `terminal_reason`, không áp mốc 5 giây.

  Báo cáo thêm `budget.elapsed_seconds` (thời gian của cả candidate) làm thông tin tham khảo. Không dùng số này để quyết định đạt hay không.

  Liệt kê mọi candidate đổi `terminal_reason` để xem xét riêng: có thể do khác môi trường giữa hai run, cũng có thể do phân loại sai.

  Báo cáo phải ghi:
  - số cặp ghép được;
  - số cặp thuộc nhóm gate, số cặp `V0_CALLBACK_NOT_REACHED` ở run trước, và số cặp thuộc nhóm dừng mới;
  - danh sách `identity` chỉ có ở run trước, và danh sách chỉ có ở run sau.

  Nếu không có cặp nào thuộc nhóm dừng mới, ghi kết quả là **CHƯA ĐỦ DỮ LIỆU**, không ghi là đạt.
- [ ] Trường hợp `no_artifact` (ví dụ wpvivid 11/11) nằm ngoài phạm vi kế hoạch này và vẫn chờ 30 giây.
