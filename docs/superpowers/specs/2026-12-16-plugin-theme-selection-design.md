# Chọn theme cho plugin cần theme

Ngày: 2026-12-16. Trạng thái: người dùng duyệt hướng làm 2026-12-16 trong hội thoại và yêu cầu làm luôn.

## Mục đích

Plugin thiếu theme thì lượt chạy phải nói rõ thiếu theme nào, tự dùng ZIP theme có sẵn hoặc hỏi để tải, rồi chạy lại. Trước đây runner chỉ chờ trang chủ trả HTTP 200: thiếu theme thì timeout không rõ lý do, hoặc fuzz tiếp một plugin chưa bật.

Ca đã gặp: callback `astra-sites-activate-theme` gọi `switch_theme('astra')`; DB giữ lại giữa các run còn container web tạo mới, nên run sau trỏ tới theme không tồn tại và trả HTTP 500.

## Cách làm

- **A (chọn):** `init.sh` đặt theme mỗi lần container web khởi động, trước khi cài plugin. Runner kiểm tra plugin sau khi web lên; thiếu theme thì tạo lại container web với theme đúng, tối đa một lần.
- B: `docker exec` cài theme vào container đang chạy. Bỏ vì plugin đã bật hỏng trước đó, trạng thái khác với run sạch.
- C: file khai báo sẵn plugin nào cần theme nào. Bỏ vì phải tự bảo trì; thay bằng ghi nhớ lựa chọn đã chạy được.

## Hành vi

1. ZIP theme để trong `web/applications/wordpress/_themes/`. Nhận diện theo tên thư mục theme bên trong ZIP, không theo tên file.
2. Mỗi run đặt lại theme: `-Theme` > theme đã nhớ cho plugin > `twentytwentythree` (mặc định của WordPress 6.1.1).
3. Plugin không bật được hoặc web không trả 200, **và** thông báo lỗi nói thiếu theme:

| Tình huống | Xử lý |
|---|---|
| Đúng 1 ZIP khớp, hoặc theme có sẵn trong WordPress | Tự dùng, chạy lại |
| Nhiều ZIP cùng theme | Hiện danh sách để chọn |
| Không có ZIP | Hỏi tải từ wordpress.org hoặc dừng |
| Không đọc được tên theme | In thông báo gốc, hiện các ZIP theme để chọn |
| Đã đổi theme mà vẫn lỗi | Dừng, in lỗi gốc |

4. Plugin bật được, web chạy, nhưng code plugin đòi/bật một theme cụ thể khác theme đang dùng: in một dòng cảnh báo kèm `-Theme <slug>`, chạy tiếp.
5. Plugin không bật được vì lý do khác theme: in cảnh báo kèm thông báo gốc, chạy tiếp như trước.
6. Theme chạy được (khi không phải mặc định tự động) được nhớ trong `_themes/plugin-themes.json`.
7. Không tương tác (`-NonInteractive`, stdin bị chuyển hướng) hoặc `-AllPlugins`: không hỏi, dừng plugin đó. Batch chạy tiếp và cuối đợt in danh sách plugin cần theme kèm lệnh chạy lại.
8. Theme khai báo `Requires at least` cao hơn WordPress đang dùng thì báo lỗi, không cài.

Chữ trên màn hình dùng tiếng Anh như phần còn lại của runner.

## Không làm

- Không tự tải khi chưa được chọn. Theme trả phí: người dùng tự bỏ ZIP vào.
- Plugin phụ thuộc plugin khác (Elementor, WooCommerce...): xem [bản thiết kế riêng](2026-12-16-plugin-required-plugins-design.md).
- Không sửa runner matrix cũ và wrapper Bash; cả hai dùng theme mặc định.
- Không chống việc fuzz đổi theme giữa campaign; run sau tự đặt lại.

Giới hạn: WordPress không có header "cần theme X", nên tên theme được đọc từ thông báo lỗi và code plugin; câu chữ lạ có thể không nhận ra.
