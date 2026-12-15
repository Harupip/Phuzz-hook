# Kết quả kiểm chứng candidate có `fuzz: []`

Ngày thực hiện **24/11/2026**. Kế hoạch gốc nằm trong [kế hoạch kiểm chứng fixture](../superpowers/plans/2026-11-24-empty-fuzz-fixture-verification.md).

## Kết quả fixture ngoại tuyến

Khớp kỳ vọng ở **20/20 lượt** với **24 mốc kiểm tra**. Tách ca 5 thành probe chờ chạy và probe chờ thử lại. Tách ca 7 thành hết hạn khi thiếu log Zend và hết hạn khi còn probe. Mỗi biến thể được đánh giá trong cả hai chế độ mô phỏng.

Dữ liệu request, Zend và probe được tạo trong bộ nhớ. Đồng hồ giả bắt đầu ở giây 0, với hạn ban đầu ở giây 90. Cả hai chế độ có cùng kết quả phân loại tại các mốc quan sát.

| Ca | Kết quả chung tại các mốc | Request fuzz giả, một worker | Request fuzz giả, song song | Worker bổ sung giả |
| --- | --- | ---: | ---: | ---: |
| 1 | 12 giây, Đã xác minh callback, không có đầu vào để fuzz | 0 | 0 | 0 |
| 2 | 12 giây, Đã xác minh callback, không có đầu vào để fuzz | 0 | 0 | 0 |
| 3 | 12 giây, Chờ (thiếu log Zend) → 20 giây, Đã xác minh callback, không có đầu vào để fuzz | 0 | 0 | 0 |
| 4 | 12 giây, Chờ (request đang chạy) | 0 | 0 | 0 |
| 5a | 12 giây, Chờ (probe chưa xong) | 0 | 0 | 0 |
| 5b | 12 giây, Chờ (probe chưa xong) | 0 | 0 | 0 |
| 6 | 12 giây, Chờ (thiếu log Zend) → 20 giây, Tiếp tục với trường fuzz | 0 | 0 | 0 |
| 7a | 90 giây, `PARTIAL` (thiếu log Zend) | 0 | 0 | 0 |
| 7b | 90 giây, `PARTIAL` (probe chưa xong) | 0 | 0 | 0 |
| 8 | 12 giây, `NOT_VERIFIED` (callback chưa xác minh) | 0 | 0 | 0 |

Ở ca 2, trường `action` được giữ nguyên trong request mẫu và nằm ngoài danh sách `fuzz`. Ở ca 3, một log sai ID không làm candidate dừng ở giây 12. Khi log đúng ID được xử lý ở giây 20 thì fixture mới ghi kết thúc. Ở ca 6, danh sách `fuzz` chuyển từ rỗng sang có trường ở giây 20 nên fixture tiếp tục theo hạn hiện có.

## Đối chiếu với code và log hiện tại

- Gọi các hàm `ff_mutate` và `_ff_attempt` từ mã nguồn hiện tại **6 lần** trên đối tượng giả có danh sách fuzz rỗng. Mọi lần đều trả về mà không gọi hàm gửi request. [Mã worker](../../phuzz-main/code/fuzzer/fuzzer.py#L745)
- Log đã lưu của candidate số 2 trong batch `wp-fastest-cache` ghi **0 trường fuzz** ở `v0` và **10 worker** được khởi động ở pha song song. Lý do kết thúc là `NO_NEW_PROGRESS`. [Log candidate](../../phuzz-main/code/fuzzer/output/online-linked/wp-fastest-cache-20261124T005214Z/campaigns/912ab4c61431f558/state.json#L2683)

Bộ đếm song song trong bảng thuộc fixture giả. Đối chiếu mã nguồn ở lần kiểm chứng ban đầu chỉ chạy phần thử mutation. Kết quả dừng sớm và `PARTIAL` trong bảng là kết quả của mô hình fixture.

## Cập nhật triển khai ngày 24/11/2026

Bộ điều phối đã có nhánh kết thúc `NO_FUZZABLE_INPUTS` khi config hiện tại rỗng, worker đã xác nhận tạm dừng sau khi gửi xong các request ban đầu, dữ liệu Zend đã được đọc và xử lý, và mọi probe đã có kết quả đủ bằng chứng. Nhánh này dừng worker và lưu trạng thái trước khi chuyển candidate.

Khi còn thiếu log, request chưa hoàn tất, probe chưa xong hoặc dữ liệu bị lỗi, candidate giữ thời hạn hiện có. Khi hết hạn mà config vẫn rỗng, nhánh mở pha song song bị chặn và trạng thái là `PARTIAL` với lý do `EMPTY_FUZZ_EVIDENCE_INCOMPLETE`. Nếu xử lý dữ liệu tạo config mới có trường fuzz, luồng xử lý tiếp tục với config đó.

Đã chạy 256 test Python của module bộ điều phối và đạt. Hai phương thức test cần PHP CLI đã được loại khỏi lượt này vì máy thiếu PHP CLI. Lượt chạy toàn module trước đó ghi 10 assertion thất bại thuộc hai phương thức PHP này. Log nằm tại `.superpowers/empty-fuzz-coordinator-python-tests-20261124.log` và `.superpowers/empty-fuzz-coordinator-tests-20261124.log`.

Bản sửa cuối đã chạy thêm bốn phương thức test trực tiếp bộ điều phối, đạt với cả cấu hình một worker và song song giả lập. Các ca bao gồm dừng sớm, log đến muộn, request ban đầu chưa xong, probe còn chờ hoặc bị lỗi, log không ghép đúng request, lỗi xử lý dữ liệu và config con có trường fuzz. Log nằm tại `.superpowers/empty-fuzz-focused-tests-20261124.log`.

Kiểm chứng triển khai ở bước này sử dụng worker và dữ liệu giả qua bộ điều phối thật.

## Đối chiếu log vận hành ngày 25/11/2026

Run `wp-migrate-db-20261124T200450Z` có 29 candidate kết thúc với `NO_FUZZABLE_INPUTS`. Các candidate này không có sự kiện `PARALLEL_START`. Đối chiếu theo cùng `identity` với run `wp-migrate-db-20261112T014626Z`, tổng thời gian candidate giảm từ 2629,74 xuống 417,04 giây, chênh lệch 2212,71 giây, tương đương 84,14%. Hai run đều đặt cửa sổ ban đầu 90 giây. Đây là đối chiếu hai lần chạy lịch sử, dùng tổng thời gian của 29 candidate tương ứng.

Run mới nhất của `wp-user-avatar`, `wp-user-avatar-20261124T202200Z`, cũng ghi nhận candidate `NO_FUZZABLE_INPUTS` với thời gian khoảng 14–21 giây và không mở pha song song. Các dữ kiện vận hành được đọc từ `batch-state.json` và các file `state.json` cục bộ của những run này.
