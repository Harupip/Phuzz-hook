# Chạy WordPress trên nhánh online-linked

Cập nhật **2026-10-09**, theo working tree gồm WIP batch/ZIP folder. Workflow WordPress duy nhất: `online-linked`, Zend và CMPLOG được runner bật. Không cần manual config cùng slug plugin.

## Chuẩn bị

Từ `phuzz-main/code`, cần PowerShell 7 (`pwsh`), Python có dependencies trong `fuzzer/requirements.txt`, Docker Desktop/Compose, `web/applications/wordpress/wp-cli.phar`, bootstrap config `fuzzer/configs/wordpress/bootstrap-generated.json` và ZIP `<slug>.zip`.

`PLUGIN_ZIP_DIR` trong [phuzz.env](../../phuzz.env) nhận path tuyệt đối hoặc tương đối với `phuzz-main/code`. Chọn ZIP theo thứ tự:

1. `PLUGIN_ZIP_DIR/<slug>.zip` nếu tồn tại.
2. `web/applications/wordpress/_plugins/<slug>.zip`.

Thư mục ưu tiên được mount read-only vào `/plugin-zips`; install recipe áp dụng fallback tương tự cho dependency ZIP. Dependency tự cài hiện có: WooCommerce cho `udraw`, Contact Form 7 cho `country-state-city-auto-dropdown`. Plugin khác có thể cần dependency/data riêng trước khi callback đăng ký. ZIP được staging không chứng minh plugin đã active hay endpoint đã chạy.

Tên ZIP bỏ `.zip` chính là slug runner; không tự bỏ prefix priority hay version. Ví dụ `300000-imsanity.2.8.2.zip` không tương đương `imsanity.zip`. Chọn archive đúng slug và đúng version cần tái hiện. `-ForcePlugins` chỉ áp dụng download script plugin mặc định `show-all-comments-in-one-page`.

## Một plugin

```powershell
pwsh -NoProfile -File ./phuzz.ps1 -PluginSlug imsanity -DryRun
pwsh -NoProfile -NonInteractive -File ./phuzz.ps1 -PluginSlug imsanity
# Override ngân sách ban đầu, không sửa phuzz.env
pwsh -NoProfile -NonInteractive -File ./phuzz.ps1 -PluginSlug imsanity -OnlineTimeoutSeconds 60 -OnlineMaxVersions 3 -OnlineMaxCandidates 32 -OnlineCampaignTimeoutSeconds 3600
# Bật tối đa 10 node cho candidate hiện tại sau cửa sổ yên lặng
pwsh -NoProfile -NonInteractive -File ./phuzz.ps1 -PluginSlug imsanity -OnlineParallel 1 -OnlineParallelNodes 10 -OnlineParallelSeconds 240
```

Không tham số: wrapper có menu local plugin từ cả thư mục ưu tiên và `_plugins`, dedupe theo slug. Có `-PluginSlug` hoặc `-DryRun`: không hỏi chọn plugin; `-DryRun` không có slug dùng plugin mặc định. Dry-run chưa kiểm tra archive/config/Docker readiness.

## Plugin cần theme riêng

Bỏ ZIP theme vào `web/applications/wordpress/_themes/` (tên file tùy ý, runner đọc tên thư mục theme bên trong). Mỗi run tạo lại container web (giữ nguyên container db) nên theme luôn được đặt lại: `-Theme` > theme đã nhớ cho plugin > `twentytwentythree`.

```powershell
# Chọn theme theo slug, hoặc theo tên ZIP không có .zip khi có nhiều bản
pwsh -NoProfile -File ./phuzz.ps1 -PluginSlug astra-sites -Theme astra
pwsh -NoProfile -File ./phuzz.ps1 -PluginSlug astra-sites -Theme astra.4.1.0
```

- Plugin không chạy được và thông báo lỗi nói thiếu theme: có đúng 1 ZIP khớp thì runner tự dùng và chạy lại một lần; có nhiều ZIP thì hỏi chọn; không có thì hỏi tải từ wordpress.org hoặc dừng. Theme trả phí phải tự bỏ ZIP vào.
- Plugin vẫn chạy nhưng code có `switch_theme('<slug>')`: chỉ in cảnh báo kèm `-Theme <slug>`.
- Plugin không active vì lý do khác (ví dụ thiếu plugin khác mà runner không nhận ra): in cảnh báo kèm thông báo gốc, run vẫn tiếp tục.
- Theme chạy được sẽ được nhớ trong `_themes/plugin-themes.json` (không commit). Bỏ nhớ: xóa dòng đó, hoặc chạy với `-Theme twentytwentythree`.
- `-NonInteractive`, `-AllPlugins` và stdin chuyển hướng (pipe) không hỏi; batch in danh sách plugin cần theme và lệnh chạy lại ở cuối.
- Theme có `Requires at least` cao hơn WordPress 6.1.1 bị từ chối; dùng bản theme cũ hơn.

## Plugin cần plugin khác

Add-on của Elementor vẫn bật được khi thiếu Elementor nhưng có thể không đăng ký hết hook. Theo code, Happy Addons và ElementsKit dừng khởi tạo khi thiếu Elementor. Essential Addons 5.7.1 thì vẫn đủ 35 hook `wp_ajax_*` (so run 2026-12-07 không có Elementor với run 2026-12-16 có Elementor 3.12.1), chỉ thiếu các hook như `elementor/widgets/register`. Trước khi bật Docker, runner đọc file chính trong ZIP của plugin đích (`Requires Plugins`, `Elementor tested up to`, link `install-plugin`) rồi cài plugin phụ thuộc trước plugin đích.

```powershell
# Tự chỉ định plugin cần cài trước, có thể kèm phiên bản; none = bỏ qua phần tự nhận diện
pwsh -NoProfile -File ./phuzz.ps1 -PluginSlug elementskit-lite -DependsOn elementor.3.12.2
pwsh -NoProfile -File ./phuzz.ps1 -PluginSlug essential-addons-for-elementor-lite -DependsOn none
```

- ZIP được tìm trong `PLUGIN_ZIP_DIR`, `_plugins/`, `_plugins/required/` theo tên `<slug>.zip` hoặc `<slug>.<bản>.zip`. Nên để ở `_plugins/required/`: `-AllPlugins` và menu không coi ZIP trong đó là plugin đích.
- Chọn bản: đúng bản plugin đích đã thử với Elementor > `<slug>.zip` > ZIP duy nhất > hỏi. Bản cần WordPress mới hơn 6.1.1 bị bỏ qua.
- Không có ZIP: hỏi tải từ wordpress.org, chạy thiếu, hoặc dừng. `-NonInteractive`, `-AllPlugins` và stdin chuyển hướng (pipe) không hỏi mà dừng plugin đó; batch in danh sách ở cuối.
- Plugin phụ thuộc không active sau khi web lên thì run dừng.
- Không tự xét phụ thuộc của phụ thuộc; khi đó liệt kê hết bằng `-DependsOn a,b`.

## Batch ZIP tuần tự

```powershell
pwsh -NoProfile -File ./phuzz.ps1 -AllPlugins -DryRun
pwsh -NoProfile -NonInteractive -File ./phuzz.ps1 -AllPlugins
```

Batch lấy **file ZIP trực tiếp** trong `PLUGIN_ZIP_DIR`; nếu setting trống thì lấy `_plugins`. Không gộp cả hai folder, không recurse, không nhận directory tên `.zip`. Sắp theo filename, chạy từng plugin, tiếp tục sau runner exception/nonzero exit; cuối batch trả 1 nếu có run lỗi, 0 nếu không. Không kết hợp `-AllPlugins` với `-PluginSlug`. Folder thiếu/rỗng báo lỗi trước run.

Mỗi plugin có run ID, campaign budget và artifacts riêng. Batch tắt comparison prompt bằng `-NoComparePrompt`; không có resume batch ZIP trong wrapper. Runner completed/exit 0 có thể vẫn chứa candidate `PARTIAL` hoặc `NOT_VERIFIED`.

## Settings và chạy không tương tác

Ưu tiên CLI > `phuzz.env` > loader defaults. Snapshot file ngày 2026-10-09: `ONLINE_TIMEOUT_SECONDS=30`, `ONLINE_MAX_VERSIONS=9`, `ONLINE_MAX_CANDIDATES=32`, `ONLINE_CAMPAIGN_TIMEOUT_SECONDS=3600`; defaults loader khác file. Các giá trị này là **initial budget**, có thể tăng khi có progress đã xác minh tới hard cap. Xem [budget/resume](online-linked-flow.md#initial-budget-và-hard-cap).

`ONLINE_PARALLEL` (0/1, mặc định 0) bật thêm node cho config của candidate hiện tại khi cửa sổ yên lặng kết thúc. `ONLINE_PARALLEL_NODES` tính cả worker đang chạy (2–50, mặc định 10). `ONLINE_PARALLEL_SECONDS` tính sau bước startup (1–86400 giây, mặc định 240). Budget campaign vẫn trừ cả thời gian startup và fuzz. Các candidate và plugin ZIP trong batch vẫn chạy tuần tự. [Vòng đời Parallel](online-linked-flow.md#giai-đoạn-fuzz-song-song-n-node-opt-in-2026-11-13).

`ONLINE_COMPARE_PROMPT=1` hỏi so sánh khi single-plugin run kết thúc, terminal tương tác và có final export. Trước bước Docker, runner chạy script của PHUZZ gốc trên chính ZIP đó và lưu config vào `fuzzer/output/phuzz-old-configs/<run-id>/`; cuối run hỏi `Compare this run with them now? [Y/n]`, Enter hoặc `y` thì ghi `config-param-diff.md`/`.json` vào thư mục run. Sinh lỗi hoặc ra 0 config không dừng run. Trả lời `n`, hoặc không có config nào, thì hiện câu hỏi cũ: trả lời `y` rồi chọn `1` (một final config với một file experiment) hoặc `2` (so param cả run với config PHUZZ cũ, ghi `config-param-diff.md`/`.json` vào thư mục run). Thư mục config PHUZZ cũ lấy từ `ONLINE_COMPARE_REFERENCES_DIR` trong `phuzz.env` (tương đối so với `phuzz-main/code` hoặc tuyệt đối); để trống thì dùng `<repo>/experiment/02-0day-vulns/configs`. Chạy `-NonInteractive` hoặc đặt setting `0` để batch tooling không đợi trả lời. `-NoFollowLogs` giữ tương thích, không vô hiệu prompt này. `-StopOnVulnCount 0` chỉ tắt dừng theo số finding. Khi `ONLINE_STATIC_PRIMARY=1`, runner không hỏi so sánh dù setting này là `1`, vì config mới dựng từ chính config PHUZZ cũ; xem `summary.md`.

Bootstrap/build/cleanup có thời gian riêng, ngoài campaign budget; hard campaign cap mặc định có thể lên 86400s. Khi chạy bằng automation, đặt outer process timeout theo hard cap cộng phần bootstrap/cleanup và tổng số plugin. Không coi initial `3600` là wall-clock trần toàn lệnh. Không tăng budget để bỏ qua replay/provenance failure.

## Theo dõi khi đang chạy

[watch-online-linked.ps1](../../scripts/wordpress/watch-online-linked.ps1) chỉ đọc file trong `fuzzer/output/online-linked`, không gọi Docker và không ảnh hưởng campaign. Chạy được bằng Windows PowerShell 5.1 (`powershell`), không cần `pwsh`.

1. Cửa sổ 1: chạy `phuzz.ps1` như bình thường.
2. Cửa sổ 2, từ `phuzz-main/code`, sau khi cửa sổ 1 qua bước `Waiting for live hook coverage snapshot` (trước đó run mới chưa có thư mục output, script sẽ hiện run cũ):

```powershell
.\scripts\wordpress\watch-online-linked.ps1
# Nếu Windows báo "running scripts is disabled on this system":
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\wordpress\watch-online-linked.ps1
```

Script làm mới mỗi 5 giây, Ctrl+C để thoát; tự chuyển sang candidate kế tiếp. Kiểm tra dòng `Run: <slug>-<giờ>` để chắc đang xem run hiện tại. Tùy chọn: `-IntervalSeconds <s>`, `-EventCount <n>` (`0` ẩn event), `-RunId <run-id>`, `-Once` (in một lần rồi thoát, dùng để xem lại run đã xong).

Màn hình gồm trạng thái campaign, candidate đang chạy, bảng version (`version`, `parent_version`, `status`, `worker_status`, `terminal_reason`, tham số đã biết) và các event gần nhất (bỏ `RUNTIME_OBSERVATION`). Dưới mỗi dòng `PRIORITY_SEED GRANTED`, script in thêm `mode`, `allocated`/`used` (snapshot ACK của worker cũ), `seed_energy` (`rescored by worker` khi worker mới tự chấm lại seed), param đích và số lượt ưu tiên được cấp. Dòng `Priority round vN` (trên phần event) là kết quả thực tế của worker vN: `seed_energy` và nguồn điểm, `bonus`, `granted`, `attempted`, `per_field`, hoặc lý do `REJECTED`. Chỉ worker được khởi động do tìm thấy param mới mới ghi kết quả này, vào `fuzzer/output/workers/priority/<worker_run_id>.json` (cùng nội dung dòng `[priority]` trong `docker logs`), mỗi lần handoff một file; trong lúc lượt còn chạy script hiện `granted, worker result not saved yet`. Thư mục này nằm ngoài `fuzzer-N` nên worker sau không xóa, có thể mở lại để kiểm tra sau khi run xong (wrapper Bash vẫn xóa cả `fuzzer/output`). Nội dung config của version nằm ở `fuzzer/configs/online-linked/<slug>/<storage-id>/versions/vN/vN-config.json` (trường `config_path` trong `state.json`).

Candidate báo `V0_PREREQUISITE_GATE_FAILED` và `No version yet.` là không dựng được v0, thường là hook nội bộ không có direct HTTP mapping (`missing_requirements: ['direct_http_mapping']`); không có file config cho candidate đó. Script không hiển thị request đang fuzz, coverage hay finding.

Khi checkpoint còn một phase Parallel chưa kết thúc, watch hiện `Parallel: <live>/<requested> nodes, <N>s left`. `live` tính cả node 1 và dựa trên trạng thái đã lưu. Thời gian còn lại được ước lượng từ `budget.remaining_seconds` và `budget.saved_at`. Xem `PARALLEL_START`, `PARALLEL_NODE_START_FAILED`, `PARALLEL_NODE_EXIT`, `PARALLEL_PAUSE` và `PARALLEL_END` để kiểm tra từng node. Nếu batch báo `PARTIAL / PARALLEL_CLEANUP_PENDING`, xem `stop_error` trong candidate state trước khi resume cùng run. [Cleanup và resume Parallel](online-linked-flow.md#cleanup-resume-và-cách-đọc-kết-quả).

Mỗi node là một container riêng `hookphuzz-online-linked-<run>-<candidate>-vN-n{k}` (node 1 không có hậu tố), cùng compose project `code`, cùng network và `/sync-tmpfs`. Docker Desktop hiển thị chúng ngoài nhóm `code` vì được tạo bằng `docker compose run` (`oneoff=True`), khác PHUZZ cũ dùng `compose up`; chỉ khác hiển thị. Xem node đang fuzz gì qua log từng container (mỗi dòng `[req N]` có URL, param bị mutate, payload, status):

```powershell
docker ps --filter name=hookphuzz-online-linked --format '{{.Names}}'
docker logs -f --tail 20 <tên-container-node>
# Request mới nhất của mỗi node
docker ps --filter name=hookphuzz-online-linked --format '{{.Names}}' | ForEach-Object { $last = docker logs --tail 40 $_ 2>&1 | Select-String '^\[req' | Select-Object -Last 1; "{0,-8} {1}" -f ($_ -replace '.*plugin-',''), $last }
```

## Đọc kết quả và debug

Mở `fuzzer/output/online-linked/<run-id>/batch-state.json`, lấy `state_path` của candidate. Đọc `readiness`/`replay_result`, Pass 2, worker status và terminal reason riêng; rồi xem `final-config-summary.json` → `exported_configs`. Final files active nằm ở `final-configs/*.json`, bản được thay thế ở `final-configs/superseded/`.

`fuzzer/output/workers/fuzzer-N` là output worker, không thay candidate state; fuzzer xóa output của cùng node ID khi khởi động lại. Snapshot/evidence campaign mới là nơi đối chiếu provenance. PowerShell runner reset artifact runtime trong shared volume trước campaign; Bash wrapper còn xóa `fuzzer/output`, nên dùng PowerShell để giữ host run history.

```powershell
docker compose logs --tail=100 web
docker compose ps
```

Không gọi lại wrapper để resume cùng run: nó tạo run ID mới. Python coordinator có `--resume` với input/Compose/budget context cũ; xem [checkpoint/resume](online-linked-flow.md#checkpoint-và-resume). HTTP 200, file count hoặc exit 0 chưa chứng minh fuzzing PASS.

## So sánh param mọi run với config PHUZZ cũ

Lệnh này so final config của mọi plugin đã chạy với config PHUZZ cũ (experiment), chỉ đọc file, không chạy Docker. Chạy từ `phuzz-main/code`:

```powershell
python -m fuzzer.config_comparison.benchmark --runs fuzzer/output/online-linked --references ../../experiment/02-0day-vulns/configs --output REPORT.json --markdown REPORT.md
```

- `--runs`: thư mục chứa các run online-linked. Mỗi plugin lấy run mới nhất có `campaign_status` là `complete` hoặc `complete_with_skips`.
- `--references`: thư mục config PHUZZ cũ, mỗi plugin một thư mục `<installs>-<slug>[.<version>].zip`.
- `--output`: báo cáo JSON (số liệu, metric).
- `--markdown`: báo cáo đọc bằng mắt. Phải nằm ngoài `--runs`/`--references` và khác file `--output`.
- `--baseline`: (tùy chọn) file JSON của lần chạy trước để so chênh lệch. Baseline tạo trước 2026-12-11 ghi tên hook dạng `ajax:x` nên lệch tên với báo cáo mới; chạy lại để tạo baseline mới.

Đọc `REPORT.md`:

- `## Summary`: mỗi plugin một dòng: số hook/param cả hai cùng có, chỉ PHUZZ cũ có, chỉ HookPhuzz có, số param lệch fixed/fuzz. Không bên nào được coi là đúng.
- Mỗi plugin: hook chỉ một bên có (tên dạng `wp_ajax_…`, `wp_ajax_nopriv_…`, `admin_post_…`), số candidate HookPhuzz không xuất được config, các hook giống hệt (một dòng), rồi bảng 2 cột `PHUZZ old | HookPhuzz` cho từng hook khác nhau: mỗi param một dòng kèm fixed/fuzz, bên thiếu ghi `—`, dòng `nonce …` cho nonce khác nhau, dòng cuối là đường dẫn 2 file config.
- Nonce (`nonce`, `security`, `_ajax_nonce`, `_wpnonce`) không tính vào số param, chỉ liệt kê.
- `## Not compared`: plugin không so được. `NO_RUN` là chưa có run, `NO_COMPLETED_RUN` là run chưa xong (`running`, `PARTIAL`), `NO_REFERENCE` là không có config PHUZZ cũ.

Muốn so riêng một run vừa chạy thì dùng prompt cuối run (`ONLINE_COMPARE_PROMPT=1`: `y` để so với config sinh từ chính ZIP, hoặc `n`, `y`, `2` để so với `experiment`); kết quả ghi vào `config-param-diff.md` trong thư mục run. Chi tiết tiếng Anh: [config_comparison/README.md](../../fuzzer/config_comparison/README.md#param-diff-of-all-runs-phuzz-old-vs-hookphuzz).

## Hướng dẫn matrix lịch sử

Phần dưới lưu workflow/config matrix tháng 05-2026. Danh sách plugin và kết quả validate là snapshot cũ, không phải acceptance hiện tại của online-linked. Dùng lệnh phuzz.ps1 bên trên cho workflow hiện hành; không diễn giải matrix PASS thành runtime discovery PASS.

# Cach chay WordPress PHUZZ voi tung plugin

Tai lieu nay dung cho repo:

`phuzz-main\code`

## 1. Vao dung thu muc

Mo PowerShell va chay:

```powershell
cd phuzz-main\code
```

Tat ca cac lenh ben duoi deu chay tu thu muc nay.

Với `phuzz.ps1 -Mode online-linked -UseZendDiscovery`, xem [luồng online-linked](online-linked-flow.md): lệnh chạy, ngân sách từng candidate, replay/Pass 2, vị trí state và những phần còn thiếu của vòng khám phá online.

## 2. Chay plugin mac dinh

Plugin mac dinh hien tai la:

```text
show-all-comments-in-one-page
```

Chay:

```powershell
.\run-wordpress-phuzz.ps1 -NoFollowLogs
```

Neu muon xem log fuzzer sau khi da start:

```powershell
docker compose logs -f fuzzer-wordpress-plugin
```

Lenh nay chi nen dung cho plugin mac dinh. Neu muon doi plugin, dung runner o muc tiep theo.

## 3. Chay 1 plugin khac

Dung `run-wordpress-plugin-matrix.ps1` va truyen slug plugin vao `-Plugins`.

Vi du chay `photo-gallery`:

```powershell
.\run-wordpress-plugin-matrix.ps1 -DownloadMissing -Plugins photo-gallery
```

Vi du chay `seo-local-rank`:

```powershell
.\run-wordpress-plugin-matrix.ps1 -DownloadMissing -Plugins seo-local-rank
```

Vi du chay `nirweb-support`:

```powershell
.\run-wordpress-plugin-matrix.ps1 -DownloadMissing -Plugins nirweb-support
```

Moi lan doi plugin, chi can doi slug sau `-Plugins`.

## 4. Chay nhieu plugin lan luot

Truyen nhieu slug vao `-Plugins`, cach nhau bang dau phay:

```powershell
.\run-wordpress-plugin-matrix.ps1 -DownloadMissing -Plugins photo-gallery,seo-local-rank,nirweb-support
```

Runner se chay tung plugin mot. Voi moi plugin, no se:

- kiem tra config PHUZZ tai `fuzzer/configs/wordpress/<plugin>.json`
- kiem tra hoac tai ZIP plugin vao `web/applications/wordpress/_plugins/`
- tao Docker override tam thoi de doi plugin
- restart WordPress va fuzzer cho plugin do
- kiem tra plugin da active trong WordPress
- kiem tra `FUZZER_CONFIG=wordpress/<plugin>`
- doc log de xac nhan PHUZZ co gui request

## 5. Chay tat ca plugin

Chay toan bo matrix:

```powershell
.\run-wordpress-plugin-matrix.ps1 -DownloadMissing
```

Neu bi dung giua chung va muon chay tiep dua tren file JSON report cu:

```powershell
.\run-wordpress-plugin-matrix.ps1 -DownloadMissing -Resume -JsonReportPath .\docs\reports\plugin-matrix\<ten-report>.json
```

Thay `<ten-report>.json` bang file report thuc te trong `docs\reports\plugin-matrix`.

## 6. Tai lai ZIP plugin

Binh thuong chi can `-DownloadMissing`. Neu muon tai lai ZIP du da ton tai:

```powershell
.\run-wordpress-plugin-matrix.ps1 -DownloadMissing -ForceDownload -Plugins photo-gallery
```

## 7. Noi xem ket qua

Sau moi lan chay, runner se sinh report trong:

```text
docs\reports\plugin-matrix\
```

Vi du:

```text
docs\reports\plugin-matrix\wordpress-plugin-matrix-2026-05-12.md
docs\reports\plugin-matrix\wordpress-plugin-matrix-2026-05-12.json
```

Doc tong hop target hien co:

```text
docs\reference\wordpress-plugin-targets.md
```

Neu can xem log Docker truc tiep:

```powershell
docker compose logs --tail=200 web
docker compose logs --tail=200 fuzzer-wordpress-plugin
```

Neu muon follow log fuzzer:

```powershell
docker compose logs -f fuzzer-wordpress-plugin
```

## 8. Danh sach plugin da validate thanh cong

Theo report ngay 2026-05-12, cac plugin sau da chay thanh cong:

```text
nirweb-support
arprice-responsive-pricing-table
ubigeo-peru
photo-gallery
show-all-comments-in-one-page
essential-real-estate
crm-perks-forms
rezgo
gallery-album
usc-e-shop
udraw
seo-local-rank
hypercomments
nmedia-user-file-uploader
joomsport-sports-league-results-management
totop-link
webp-converter-for-media
phastpress
```

Vi du lenh chay nhanh voi mot plugin trong danh sach:

```powershell
.\run-wordpress-plugin-matrix.ps1 -DownloadMissing -Plugins gallery-album
```

## 9. Plugin tung fail trong lan validate gan nhat

Theo report ngay 2026-05-12, cac plugin sau chua pass matrix:

```text
kivicare-clinic-management-system
newsletter-optin-box
all-in-one-wp-security-and-firewall
pie-register
```

Ly do trong report gan nhat:

- `kivicare-clinic-management-system`: timeout khi doi `http://localhost:8080/`
- `newsletter-optin-box`: plugin khong active sau WordPress bootstrap
- `all-in-one-wp-security-and-firewall`: khong doc duoc active plugins
- `pie-register`: khong doc duoc active plugins

Khi demo hoac benchmark nhanh, nen uu tien cac plugin trong muc "da validate thanh cong".

## 10. Cac slug hop le

Tat ca slug co config PHUZZ trong repo:

```text
all-in-one-wp-security-and-firewall
arprice-responsive-pricing-table
crm-perks-forms
essential-real-estate
gallery-album
hypercomments
joomsport-sports-league-results-management
kivicare-clinic-management-system
newsletter-optin-box
nirweb-support
nmedia-user-file-uploader
phastpress
photo-gallery
pie-register
rezgo
seo-local-rank
show-all-comments-in-one-page
totop-link
ubigeo-peru
udraw
usc-e-shop
webp-converter-for-media
```

## 11. Tom tat cach nho nhanh

Mac dinh:

```powershell
.\run-wordpress-phuzz.ps1 -NoFollowLogs
```

Doi sang plugin bat ky:

```powershell
.\run-wordpress-plugin-matrix.ps1 -DownloadMissing -Plugins <plugin-slug>
```

Chay nhieu plugin:

```powershell
.\run-wordpress-plugin-matrix.ps1 -DownloadMissing -Plugins <plugin-1>,<plugin-2>,<plugin-3>
```

Chay tat ca plugin:

```powershell
.\run-wordpress-plugin-matrix.ps1 -DownloadMissing
```

Budget policy `progress_idle_v1`: candidate không có hard time cap tự sinh; chỉ `--hard-candidate-seconds` đặt rõ là trần tuyệt đối. Param được admit gia hạn `max(deadline, now + W + 3*S)` trong campaign cap. Pending không cấp giờ; callback chỉ cấp campaign work. Hết tiến triển ghi `NO_NEW_PROGRESS`, pending được giữ trong partial draft riêng; không phải fuzzing PASS. Resume giữ credit/thời gian, trừ offline time; checkpoint cũ cần run mới.
