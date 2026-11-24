# Kế hoạch kiểm chứng candidate có danh sách `fuzz` rỗng

> **Dành cho người thực hiện:** Dùng `superpowers:executing-plans` để theo dõi từng bước kiểm chứng. Đánh dấu các mục sau khi ghi nhận kết quả.

**Mục tiêu**

Kiểm chứng bằng fixture ngoại tuyến rằng một candidate đã xử lý đủ dữ liệu và không có trường để fuzz có thể kết thúc kiểm tra sớm. Giữ cửa sổ 90 giây cho candidate còn dữ liệu chờ xử lý hoặc có trường để fuzz.

**Cách kiểm chứng**

Dùng dữ liệu Zend và request giả lập, đồng hồ giả lập và bộ đếm của worker giả. Mỗi ca chạy ở hai chế độ mô phỏng, một worker và song song. Dùng Markdown để ghi kết quả.

**Yêu cầu đã thống nhất**

- Cửa sổ ban đầu là 90 giây. Khi dữ liệu vẫn đang được xử lý, dùng nguyên thời hạn hiện có.
- Đủ dữ liệu khi callback đã xác minh, mọi request đã kết thúc, log Zend của từng request đã được ghép và xử lý, và mọi probe đã có kết quả cuối.
- Xét danh sách `fuzz` của config hiện tại sau khi xử lý dữ liệu. Tham số cố định để định tuyến callback không được tính là trường có thể fuzz.
- Khi hết hạn mà dữ liệu vẫn thiếu, kết quả mong đợi là `PARTIAL` kèm nguyên nhân.
- Phạm vi thực hiện là fixture ngoại tuyến. Toàn bộ request và worker trong các ca kiểm chứng đều là dữ liệu hoặc đối tượng giả.

## Lưu ý khi rà soát

- Một lượt quét log hoàn tất vẫn có thể thiếu log Zend của một request. Ca 3 kiểm tra điều này.
- Hàng đợi tạm rỗng vẫn có thể còn request đang chạy. Ca 4 kiểm tra điều này.
- Probe cần thử lại vẫn là công việc đang chờ. Ca 5 kiểm tra điều này.
- Config `v0` có thể rỗng trước khi dữ liệu Zend được xử lý. Ca 6 kiểm tra điều này.
- Thiếu log hoặc chưa xác minh được callback cần có kết quả riêng. Ca 7 và ca 8 kiểm tra điều này.

## 1. Chuẩn bị fixture

- [x] Tạo bản ghi giả cho trạng thái callback, ID request, log Zend tương ứng, kết quả probe, danh sách `fuzz` và thời gian đã trôi qua.
- [x] Đặt mốc bắt đầu ở giây 0 và hạn ban đầu ở giây 90. Cho đồng hồ nhảy tới từng mốc kiểm tra để chạy lặp lại được.
- [x] Dùng worker giả có bộ đếm request fuzz và số worker bổ sung được khởi động. Bắt đầu đếm sau khi gửi request kiểm tra ban đầu.

## 2. Chạy các ca kiểm chứng

| Ca | Dữ liệu tại thời điểm kiểm tra | Kết quả mong đợi |
| --- | --- | --- |
| 1 | Callback đã xác minh, log đã xử lý đủ, một probe kết thúc mà không xác nhận thêm tham số, `fuzz: []`, giây 12 | Kết thúc ở giây 12. Ghi **đã xác minh callback, không có đầu vào để fuzz**. Bộ đếm request fuzz và worker bổ sung đều bằng 0. |
| 2 | Điều kiện như ca 1, request có trường `action` cố định | Cùng kết quả với ca 1. Giữ `action` trong bằng chứng của request ban đầu. |
| 3 | Request đã xong, lượt quét ở giây 12 chưa ghép được log Zend, log tương ứng đến ở giây 20 | Tiếp tục chờ ở giây 12. Đánh giá lại sau khi xử lý log ở giây 20. Nếu đủ dữ liệu và `fuzz` vẫn rỗng, kết thúc ở giây 20. |
| 4 | Hàng đợi probe rỗng ở giây 12 nhưng vẫn còn request đang chạy | Tiếp tục chờ theo thời hạn hiện có. |
| 5 | Một probe còn chờ chạy hoặc đang chờ thử lại, `fuzz: []` | Tiếp tục xử lý probe theo thời hạn hiện có. |
| 6 | `v0` rỗng, dữ liệu đã xử lý dẫn đến config hiện tại có một trường `fuzz` | Tiếp tục theo thời hạn hiện có. Candidate không thuộc trường hợp đã hết việc. |
| 7 | Đến giây 90 vẫn thiếu log Zend hoặc còn probe chưa xong | Ghi `PARTIAL` kèm đúng nguyên nhân còn thiếu. |
| 8 | Request kiểm tra đã kết thúc nhưng callback chưa được xác minh | Giữ kết quả xác minh callback chưa đạt. |

- [x] Đánh giá tám ca với một worker giả. Ghi kết quả, thời điểm kết thúc và số request fuzz phát sinh sau request ban đầu.
- [x] Lặp tám ca với chế độ song song mô phỏng. Ghi thêm số worker bổ sung được khởi động.

## 3. Chốt kết quả kiểm chứng

- [x] Đối chiếu từng ca với kết quả mong đợi. Hai chế độ phải cùng phân biệt được **đã xử lý đủ, không có đầu vào để fuzz** và **chưa đủ dữ liệu để kết luận**.
- [x] Với ca 1 và ca 2, xác nhận thời điểm kết thúc trước giây 90 và bộ đếm request fuzz lẫn worker bổ sung đều bằng 0.
- [x] Với ca 3 đến ca 7, xác nhận thời hạn không bị rút ngắn vì danh sách `fuzz` từng rỗng hoặc một lượt quét không thấy dữ liệu mới.
- [x] Lưu kết quả kiểm chứng gồm chế độ, mã ca, thời điểm, bộ đếm và lý do kết thúc. Các mục chưa được chạy giữ trạng thái chưa kiểm chứng.

Kết quả thực hiện ngày 24/11/2026 có trong [báo cáo kiểm chứng ngoại tuyến](../../reports/empty-fuzz-fixture-verification-2026-11-24.md).

Cập nhật cùng ngày, code bộ điều phối đã bổ sung dừng sớm khi đủ dữ liệu và config vẫn rỗng, đồng thời chặn mở pha song song khi config rỗng. Chi tiết kiểm thử bộ điều phối và giới hạn bằng chứng có trong phần cập nhật triển khai của báo cáo.
