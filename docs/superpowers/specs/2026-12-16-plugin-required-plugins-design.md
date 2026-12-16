# Tự cài plugin mà plugin đích phụ thuộc

Ngày: 2026-12-16. Trạng thái: người dùng yêu cầu làm tiếp sau phần [chọn theme](2026-12-16-plugin-theme-selection-design.md), cùng cách xử lý: có ZIP thì tự dùng, thiếu thì báo và hỏi tải.

## Mục đích

Add-on của Elementor vẫn bật được khi thiếu Elementor nhưng không đăng ký hết hook, nên run trông như thành công mà kết quả thiếu. Runner phải biết plugin đích cần plugin nào, cài trước plugin đích, hoặc nói rõ là đang thiếu.

## Cách làm

- **A (chọn):** đọc ZIP của plugin đích trước khi bật Docker, tìm ZIP phụ thuộc, `init.sh` cài chúng trước plugin đích.
- B: bật web rồi đọc thông báo lỗi như theme. Bỏ vì plugin thiếu Elementor không báo lỗi ở wp-cli, và phải chạy `admin_notices` làm đổi trạng thái của mọi plugin khác.
- C: bảng plugin → phụ thuộc viết tay. Bỏ vì phải tự bảo trì.

## Dấu hiệu cần plugin khác

Chỉ đọc file chính của plugin (file có `Plugin Name`):

1. Header `Requires Plugins: a, b`.
2. Header `Elementor tested up to: <bản>` → `elementor`, và bản đó được ưu tiên.
3. Link `action=install-plugin&plugin=<slug>` viết thẳng trong file chính.

Không dùng `did_action('elementor/loaded')` hay `class_exists('WooCommerce')`: `learnpress`, `wpforms-lite`, `gamipress` có các đoạn này nhưng chỉ là tích hợp tùy chọn. Không dùng `WC tested up to` (`email-subscribers` có header này nhưng không cần WooCommerce).

## Hành vi

1. Tìm ZIP trong `PLUGIN_ZIP_DIR`, `_plugins/`, `_plugins/required/`: tên file bắt đầu bằng slug, thư mục bên trong đúng slug. ZIP cần WordPress mới hơn bản đang dùng bị bỏ qua kèm một dòng báo.
2. Chọn bản: đúng bản được yêu cầu > `<slug>.zip` > ZIP duy nhất > hỏi.
3. Không có ZIP: hỏi tải / chạy không có plugin đó / dừng. Vẫn để lựa chọn chạy thiếu vì một số add-on vẫn có hook chạy được (khác theme: thiếu là hỏng hẳn).
4. Không tương tác và `-AllPlugins`: không hỏi, dừng plugin đó; batch in danh sách ở cuối.
5. ZIP tải về nằm ở `_plugins/required/` để `-AllPlugins` và menu không coi nó là plugin đích.
6. `-DependsOn elementor` hoặc `-DependsOn elementor.3.12.2` thay cho phần tự nhận diện; `-DependsOn none` chạy như trước.
7. Sau khi web lên mà plugin phụ thuộc không active thì dừng.

## Không làm

- Không xét phụ thuộc của phụ thuộc, không tự dò bản tương thích trên wordpress.org.
- Không đổi hai trường hợp cài sẵn trong `init.sh` (`udraw`, `country-state-city-auto-dropdown`): code của chúng không có dấu hiệu nào ở trên.
