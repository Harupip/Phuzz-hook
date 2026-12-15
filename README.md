# HookPhuzz

HookPhuzz mở rộng PHUZZ để khám phá endpoint và tham số của plugin WordPress. Nó dùng UOPZ/Zend runtime để tìm, kiểm chứng request, rồi fuzz bằng các config bất biến. Workflow WordPress duy nhất hiện nay là **online-linked**. Các công cụ HAR, Compose, matrix, benchmark và so sánh config là công cụ riêng, không phải chế độ chạy khác của online-linked.

Đối chiếu code ngày **2026-12-15**. README này mô tả cách chạy, không xác nhận mọi plugin đã chạy thành công.

Mọi lệnh bên dưới chạy từ `phuzz-main/code`, trừ khi ghi khác:

```powershell
Set-Location phuzz-main/code
```

## 1. Chuẩn bị

- Docker Desktop có Compose, PowerShell 7 (`pwsh`), Python và các thư viện trong [fuzzer/requirements.txt](phuzz-main/code/fuzzer/requirements.txt).
- Hai file phải có sẵn: `web/applications/wordpress/wp-cli.phar` và `fuzzer/configs/wordpress/bootstrap-generated.json`.
- ZIP của plugin, đặt tên `<slug>.zip`. Runner tìm theo thứ tự:
  1. `PLUGIN_ZIP_DIR/<slug>.zip`. Mặc định trong [phuzz.env](phuzz-main/code/phuzz.env) là `web/applications/wordpress/_plugins/archive`. Thư mục này bị git ignore, nên tự chép ZIP vào.
  2. `web/applications/wordpress/_plugins/<slug>.zip`.

Tên ZIP bỏ `.zip` chính là slug. Runner không tự cắt prefix hay version, nên `300000-imsanity.2.8.2.zip` không phải `imsanity.zip`. Không cần config thủ công cùng slug.

## 2. Chạy một plugin

```powershell
# Xem trước lệnh và budget, không chạy Docker, không kiểm tra ZIP
pwsh -NoProfile -File ./phuzz.ps1 -PluginSlug wpvivid-backuprestore -DryRun

# Chạy thật
pwsh -NoProfile -NonInteractive -File ./phuzz.ps1 -PluginSlug wpvivid-backuprestore

# Không truyền slug: hiện menu chọn từ các ZIP trong PLUGIN_ZIP_DIR và _plugins
pwsh -NoProfile -File ./phuzz.ps1
```

Runner dựng WordPress, cài plugin, chụp hook coverage và callback registry, rồi giao cho coordinator Python xử lý từng candidate. Candidate AJAX được chạy trước. Zend discovery và CMPLOG luôn bật. `-Mode online-linked`, `-UseZendDiscovery` và `-NoFollowLogs` vẫn được nhận để lệnh cũ không lỗi, nhưng không đổi hành vi.

### Chạy thử ngắn

`-OnlineMaxCandidates` và `-OnlineCampaignTimeoutSeconds` chỉ là budget **ban đầu**. Hễ còn tìm thấy tham số mới, coordinator tự nới tới hard cap (128 candidate, 86400 giây). Ví dụ lệnh dưới, chạy ngày 2026-12-15, đã nâng từ 1 lên 128 candidate và chạy hơn 40 phút:

```powershell
pwsh -NoProfile -NonInteractive -File ./phuzz.ps1 -PluginSlug wpvivid-backuprestore -OnlineMaxCandidates 1 -OnlineCampaignTimeoutSeconds 900
```

Muốn lượt chạy thật sự ngắn thì lọc hook bằng `HOOKPHUZZ_ONLY_HOOK` (mục dưới), hoặc gọi coordinator Python với hard cap (mục 6).

### Chỉ chạy một vài hook

Biến `HOOKPHUZZ_ONLY_HOOK` lọc hàng đợi candidate theo tên hook, phân cách bằng dấu phẩy. Coordinator chạy trên máy host nên chỉ cần đặt biến trong phiên PowerShell:

```powershell
$env:HOOKPHUZZ_ONLY_HOOK = 'wp_ajax_wpvivid_get_file_id,wp_ajax_wpvivid_delete_backup_array'
pwsh -NoProfile -NonInteractive -File ./phuzz.ps1 -PluginSlug wpvivid-backuprestore
Remove-Item Env:HOOKPHUZZ_ONLY_HOOK
```

Nhớ xóa biến sau khi chạy, nếu không các lần chạy sau trong cùng cửa sổ vẫn bị lọc.

### Fuzz song song nhiều node

Sau khi cửa sổ yên lặng của một candidate trôi qua mà không có tham số mới, coordinator có thể fuzz config hiện tại bằng nhiều node, giống PHUZZ gốc. Các candidate vẫn chạy tuần tự.

```powershell
pwsh -NoProfile -NonInteractive -File ./phuzz.ps1 -PluginSlug wpvivid-backuprestore -OnlineParallel 1 -OnlineParallelNodes 10 -OnlineParallelSeconds 180

# Tắt song song, chỉ một worker
pwsh -NoProfile -NonInteractive -File ./phuzz.ps1 -PluginSlug wpvivid-backuprestore -OnlineParallel 0
```

## 3. Chạy tất cả plugin (batch)

```powershell
pwsh -NoProfile -File ./phuzz.ps1 -AllPlugins -DryRun
pwsh -NoProfile -NonInteractive -File ./phuzz.ps1 -AllPlugins
```

- Batch chỉ lấy các file ZIP nằm trực tiếp trong `PLUGIN_ZIP_DIR` (nếu setting trống thì lấy `_plugins`). Không gộp hai thư mục và không duyệt thư mục con.
- Plugin chạy tuần tự theo tên file, mỗi plugin một run ID và budget riêng. Một plugin lỗi thì batch vẫn chạy tiếp, cuối cùng trả exit 1 nếu có plugin lỗi.
- Batch tự tắt prompt so sánh config. Không có resume cho cả batch.
- Không dùng `-AllPlugins` cùng `-PluginSlug`.

## 4. Tham số và phuzz.env

Thứ tự ưu tiên: cờ CLI > [phuzz.env](phuzz-main/code/phuzz.env) > mặc định của loader.

| Cờ `phuzz.ps1` | Khóa `phuzz.env` | Giới hạn | Mặc định loader | Ý nghĩa |
| --- | --- | --- | --- | --- |
| `-OnlineTimeoutSeconds` | `ONLINE_TIMEOUT_SECONDS` | 1–120 | 120 | Cửa sổ yên lặng ban đầu của mỗi candidate (giây). |
| `-OnlineMaxVersions` | `ONLINE_MAX_VERSIONS` | 1–20 | 2 | Số version config tối đa mỗi candidate, tính cả v0. |
| `-OnlineMaxCandidates` | `ONLINE_MAX_CANDIDATES` | 1–128 | 32 | Số candidate tối đa mỗi campaign. |
| `-OnlineCampaignTimeoutSeconds` | `ONLINE_CAMPAIGN_TIMEOUT_SECONDS` | 1–86400 | 3600 | Budget campaign ban đầu (giây). |
| `-OnlineParallel` | `ONLINE_PARALLEL` | 0/1 | 0 | Bật pha fuzz song song. |
| `-OnlineParallelNodes` | `ONLINE_PARALLEL_NODES` | 2–50 | 10 | Tổng số node, tính cả worker đang chạy. |
| `-OnlineParallelSeconds` | `ONLINE_PARALLEL_SECONDS` | 1–86400 | 240 | Thời gian pha song song, tính từ lúc mọi node đã chạy. |
| `-OnlineKeepRuntimeArtifacts` | `ONLINE_KEEP_RUNTIME_ARTIFACTS` | 0/1 | 0 | Giữ artifact request/Zend trong tmpfs sau khi candidate xong, để debug. |
| `-StopOnVulnCount` | `HOOKPHUZZ_STOP_ON_VULN` | ≥ 0 | 0 | Dừng sau N finding. 0 là fuzz tiếp. |
| (không có) | `ONLINE_COMPARE_PROMPT` | 0/1 | 0 | Hỏi so sánh config khi run một plugin kết thúc (chỉ terminal tương tác). |
| `-WebTimeoutSeconds` | (không có) | | 240 | Thời gian chờ WordPress sẵn sàng. |
| `-SeedWaitSeconds` | (không có) | | 45 | Thời gian chờ snapshot hook coverage. |

Các con số budget là **budget ban đầu**. Khi có tiến triển đã xác minh, coordinator tự gia hạn tới hard cap (campaign tối đa 86400 giây). Thời gian build, bootstrap và cleanup nằm ngoài budget. Khi chạy bằng automation, đặt timeout ngoài theo hard cap cộng phần này, đừng lấy 3600 làm trần cho cả lệnh.

Biến môi trường nâng cao, đặt bằng `$env:...` trước khi chạy:

| Biến | Giá trị | Tác dụng |
| --- | --- | --- |
| `HOOKPHUZZ_ONLY_HOOK` | `hook_a,hook_b` | Chỉ chạy các hook có tên trong danh sách. |
| `HOOKPHUZZ_PRIORITY_ENERGY_MODE` | `seed-plus-bonus` (mặc định) hoặc `carryover` | Cách tính energy cho seed ưu tiên khi chuyển sang worker mới. |

## 5. Theo dõi khi đang chạy

Mở cửa sổ thứ hai sau khi cửa sổ chạy đã qua bước `Waiting for live hook coverage snapshot`:

```powershell
.\scripts\wordpress\watch-online-linked.ps1
# Nếu Windows chặn script
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\wordpress\watch-online-linked.ps1
# Xem lại một run đã xong
.\scripts\wordpress\watch-online-linked.ps1 -RunId <run-id> -Once
```

Script chỉ đọc file, không chạm Docker. Nó hiện trạng thái campaign, candidate đang chạy, bảng version và các event gần nhất. Khi đang ở pha song song, nó hiện `Parallel: <live>/<requested> nodes, <N>s left`.

Xem từng worker đang fuzz request nào:

```powershell
docker ps --filter name=hookphuzz-online-linked --format '{{.Names}}'
docker logs -f --tail 20 <tên-container>
docker compose logs --tail=100 web
```

## 6. Resume và dọn tmpfs

Gọi lại `phuzz.ps1` sẽ tạo run ID mới. Muốn chạy tiếp đúng run cũ thì gọi coordinator Python với `--resume` và đúng input ban đầu. Runner gọi coordinator từ `phuzz-main/code`, với `PYTHONPATH` trỏ vào `fuzzer` và `COMPOSE_FILE` gồm `docker-compose.yml` cộng file override tạm. File override là `$env:TEMP\phuzz-<slug>.override.yml`. Runner xóa file này khi kết thúc, nên phải dựng lại đúng nội dung cũ trước khi resume:

```powershell
$env:PYTHONPATH = (Resolve-Path fuzzer).Path
$env:COMPOSE_FILE = "docker-compose.yml;$env:TEMP\phuzz-<slug>.override.yml"
python -m online_linked --suggested-seeds <seeds.json> --bootstrap-config <bootstrap.json> --config-root <config-root> --output-root <output-root> --plugin-slug <slug> --legacy-run-id <run-id> --callback-registry <registry.json> --max-seconds <s> --max-versions <n> --max-candidates <n> --campaign-seconds <s> --sync-registry --resume
```

- Run gốc có bật song song thì thêm `--parallel --parallel-nodes <n> --parallel-seconds <s>`. Có hard cap hay COOKIE opt-in tùy chỉnh thì truyền lại y như cũ.
- Thêm `--purge-only` để chỉ dọn artifact tmpfs còn `pending`/`failed` rồi thoát, không chạy hàng đợi.
- Wrapper PowerShell không có các cờ này: `--resume`, `--purge-only`, `--hard-campaign-seconds`, `--hard-candidate-seconds`, `--hard-max-candidates`, `--hard-max-versions`, `--runtime-cookie-probes`.

Chi tiết ở [Checkpoint và resume](phuzz-main/code/docs/guides/online-linked-flow.md#checkpoint-và-resume).

## 7. So sánh config sau khi chạy

```powershell
# So param của mọi run đã xong với config PHUZZ cũ (chỉ đọc file)
python -m fuzzer.config_comparison.benchmark --runs fuzzer/output/online-linked --references ../../experiment/02-0day-vulns/configs --output REPORT.json --markdown REPORT.md

# So một cặp config cố định, lấy từ CONFIG_COMPARE_* trong phuzz.env
pwsh -NoProfile -File ./compare-configs.ps1
```

Với run một plugin, đặt `ONLINE_COMPARE_PROMPT=1` rồi chạy trong terminal tương tác (bỏ `-NonInteractive`). Cuối run trả lời `y`, chọn `1` để so một final config với một file experiment, hoặc `2` để ghi `config-param-diff.md` cho cả run. Đọc báo cáo: [Config comparison](phuzz-main/code/fuzzer/config_comparison/README.md).

## 8. Công cụ cũ

Các công cụ này vẫn còn trong repo nhưng thuộc workflow trước online-linked. Kết quả PASS của chúng không phải PASS của runtime discovery.

| Lệnh | Việc làm |
| --- | --- |
| `.\run-wordpress-plugin-matrix.ps1 -DownloadMissing -Plugins <slug1>,<slug2>` | Chạy matrix plugin bằng config thủ công `fuzzer/configs/wordpress/<slug>.json`, ghi báo cáo vào `docs/reports/plugin-matrix/`. |
| `.\benchmark-wordpress-phuzz.ps1 -RunsPerMode 5 -RunMinutes 30` | So scoring PHUZZ gốc với scoring có hook, ghi vào `fuzzer/output/benchmarks/`. |
| `bash ./run-wordpress-phuzz.sh` | Wrapper Bash/WSL. Nó **xóa** `fuzzer/output` trước khi gọi runner PowerShell, nên dùng PowerShell nếu cần giữ lịch sử run. |
| `.\run_score_debug.ps1` (ở gốc repo) | Đọc `fuzzer/output/fuzzer-1`, đường dẫn worker kiểu cũ. Worker online-linked hiện ghi vào `fuzzer/output/workers/fuzzer-N`. |

HARgen, crawler và Composegen là công cụ riêng để tạo config từ HAR hoặc tạo Compose file. Xem [phuzz-main/code/README.md](phuzz-main/code/README.md).

## 9. Đọc đúng kết quả

1. Mở `fuzzer/output/online-linked/<run-id>/batch-state.json`, rồi theo `state_path` của từng candidate.
2. Đọc riêng từng mốc: `readiness`/`replay_result`, Pass 2, trạng thái worker và `terminal_reason`.
3. Config xuất ra: `final-config-summary.json` → `exported_configs`, file nằm ở `final-configs/*.json`. Bản bị thay thế nằm ở `final-configs/superseded/`.
4. Finding: `<run>/findings/` và `candidates[].vulnerability_findings` trong `batch-state.json`. Finding là kết quả vuln check, chưa phải lỗ hổng đã xác minh.

HTTP 200, callback đã đăng ký hoặc đã chạy tới, config tạo được, replay/Pass 2 đạt và worker chạy là các mốc khác nhau. Exit code 0, hết budget hay có final config đều chưa chứng minh fuzzing hoặc lỗ hổng PASS.

## 10. Chạy unit test

```powershell
Set-Location fuzzer
python -m unittest discover -s tests
```

Đang có 20 test lỗi sẵn từ trước, không do thay đổi gần đây: test XSS trong `test_response_handling` và test đường dẫn dài trong `test_online_linked_long_paths` trên Windows.

## Tài liệu

| Cần làm | Tài liệu |
| --- | --- |
| Chi tiết chạy một plugin hoặc batch, chọn ZIP, budget | [Hướng dẫn chạy](phuzz-main/code/docs/guides/run-wordpress-plugins.md) |
| Hiểu discovery, probe, coherent replay, handoff, resume và export | [Luồng online-linked](phuzz-main/code/docs/guides/online-linked-flow.md) |
| Tìm module sở hữu chức năng, input/output và test | [Kiến trúc và chức năng](phuzz-main/code/docs/reference/architecture.md) |
| Đọc kết quả từng bước | [Walkthrough](wordpress-phuzz-walkthrough.md) |
| Tìm wrapper và implementation | [Script map](phuzz-main/code/scripts/README.md) |
| So sánh config với experiment | [Config comparison](phuzz-main/code/fuzzer/config_comparison/README.md) |
| Contract xuất config cuối | [Final config export](phuzz-main/code/fuzzer/online_linked/README.md) |
| Scoring và hook feedback | [Scoring reference](phuzz-main/code/docs/reference/scoring-modes-mini.md) |
| Toàn bộ guide, reference, report | [Docs index](phuzz-main/code/docs/README.md) |

[PHUZZ gốc và trích dẫn nghiên cứu](phuzz-main/README.md) giữ thông tin công trình ban đầu. `experiment/`, các kế hoạch có ngày và báo cáo plugin là bằng chứng lịch sử, không thay thế code hay artifact của lượt chạy hiện tại.
