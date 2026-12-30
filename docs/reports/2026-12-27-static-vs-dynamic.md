# Config static vs dynamic theo plugin

27/12/2026, 30 plugin đã chạy dynamic. Static là config sinh từ script PHUZZ cũ, dynamic là config từ online-linked. Cột Lệch = dynamic trừ static.

| Plugin | Config static | Config dynamic | Lệch | Param static | Param dynamic | Lệch | Dynamic không param | Ghi chú |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| astra-sites | 17 | 72 | +55 | 19 | 37 | +18 | 45 |  |
| sg-cachepress | 1 | 54 | +53 | 0 | 0 | 0 | 54 | 45 REST |
| ninja-forms | 18 | 56 | +38 | 23 | 34 | +11 | 36 | 14 REST |
| google-analytics-dashboard-for-wp | 44 | 65 | +21 | 75 | 16 | -59 | 59 |  |
| wpvivid-backuprestore | 109 | 128 | +19 | 192 | 72 | -120 | 86 |  |
| cookie-law-info | 5 | 20 | +15 | 7 | 0 | -7 | 20 | 20 REST, thiếu 5/5 hook static |
| essential-addons-for-elementor-lite | 32 | 40 | +8 | 114 | 75 | -39 | 6 |  |
| happy-elementor-addons | 14 | 22 | +8 | 22 | 28 | +6 | 7 | 7 REST |
| admin-menu-editor | 1 | 8 | +7 | 2 | 2 | 0 | 7 |  |
| autoptimize | 7 | 11 | +4 | 9 | 5 | -4 | 7 |  |
| one-click-demo-import | 3 | 6 | +3 | 3 | 3 | 0 | 3 |  |
| pretty-link | 16 | 19 | +3 | 28 | 17 | -11 | 7 |  |
| learnpress | 2 | 4 | +2 | 3 | 41 | +38 | 1 | 3 REST, thiếu 1/2 hook static |
| ad-inserter | 3 | 4 | +1 | 59 | 22 | -37 | 0 |  |
| cookie-notice | 5 | 6 | +1 | 17 | 11 | -6 | 1 |  |
| disable-comments | 3 | 4 | +1 | 6 | 8 | +2 | 0 |  |
| so-widgets-bundle | 15 | 16 | +1 | 24 | 19 | -5 | 3 | 2 REST |
| cmb2 | 2 | 2 | 0 | 10 | 2 | -8 | 0 |  |
| custom-fonts | 1 | 1 | 0 | 2 | 2 | 0 | 0 |  |
| duplicate-page | 1 | 1 | 0 | 0 | 0 | 0 | 1 |  |
| imsanity | 4 | 4 | 0 | 4 | 4 | 0 | 1 |  |
| post-types-order | 2 | 2 | 0 | 4 | 4 | 0 | 0 |  |
| show-all-comments-in-one-page | 2 | 2 | 0 | 6 | 6 | 0 | 0 |  |
| all-in-one-wp-security-and-firewall | 6 | 5 | -1 | 13 | 6 | -7 | 0 |  |
| woocommerce | 4 | 2 | -2 | 27 | 0 | -27 | 2 | 2 REST, thiếu 4/4 hook static |
| elementskit-lite | 6 | 1 | -5 | 11 | 3 | -8 | 0 | thiếu 5/6 hook static |
| email-subscribers | 7 | 2 | -5 | 7 | 4 | -3 | 1 | 1 REST, thiếu 7/7 hook static |
| wp-smushit | 19 | 9 | -10 | 25 | 6 | -19 | 4 | 1 REST, thiếu 18/19 hook static |
| premium-addons-for-elementor | 29 | 13 | -16 | 43 | 11 | -32 | 3 | thiếu 17/29 hook static |
| wpforms-lite | 34 | 14 | -20 | 73 | 19 | -54 | 6 | thiếu 24/34 hook static |

Param trên các hook mà cả hai bên đều có config (bỏ qua plugin không lệch):

| Plugin | Hook chung | Param static | Param dynamic | Chỉ static có | Chỉ dynamic có |
| --- | ---: | ---: | ---: | ---: | ---: |
| astra-sites | 17 | 19 | 16 | 3 | 0 |
| ninja-forms | 17 | 22 | 20 | 3 | 1 |
| google-analytics-dashboard-for-wp | 44 | 75 | 16 | 63 | 4 |
| wpvivid-backuprestore | 80 | 134 | 66 | 70 | 2 |
| essential-addons-for-elementor-lite | 30 | 110 | 68 | 42 | 0 |
| happy-elementor-addons | 14 | 22 | 26 | 2 | 6 |
| autoptimize | 7 | 9 | 5 | 4 | 0 |
| pretty-link | 15 | 27 | 17 | 10 | 0 |
| ad-inserter | 3 | 59 | 17 | 53 | 11 |
| cookie-notice | 5 | 17 | 11 | 8 | 2 |
| so-widgets-bundle | 14 | 23 | 19 | 4 | 0 |
| cmb2 | 2 | 10 | 2 | 8 | 0 |
| all-in-one-wp-security-and-firewall | 4 | 9 | 4 | 5 | 0 |
| premium-addons-for-elementor | 12 | 13 | 11 | 2 | 0 |
| wpforms-lite | 10 | 21 | 19 | 4 | 2 |

Ghi chú:

- Static không ra config REST và sót hook có tên ghép bằng biến, nên thường ít config hơn.
- Dynamic chỉ thấy param ở nhánh code đã chạy tới, nên thường ít param hơn. Ad Inserter là ví dụ rõ nhất: hook `ai_ajax_backend` chưa vào nhánh `preview`.
- Dòng ghi "thiếu x/y hook static" là dynamic chưa chạy đủ, đừng dùng để kết luận static hơn.
- Cột "Dynamic không param" là số config dynamic không có param nào. Chưa biết là hook không đọc param hay run chưa chạy tới chỗ đọc.
- Đếm theo hook, `nopriv` tính riêng. Param đếm theo cặp hook + tên, bỏ `action`, nonce, `security`.
- Dynamic gộp mọi run, trừ các run có nạp config hoặc gợi ý từ static. Config đã sinh, chưa chắc đã qua replay.
- Static sinh lại từ ZIP hiện tại, chưa kiểm có trùng bản dùng ở các run cũ không.
- backwpup và breadcrumb-navxt có thư mục config nhưng chưa có config dynamic nào. 15 plugin khác trong `_plugins` chưa chạy dynamic.

Chạy lại: `python docs/reports/2026-12-27-static-vs-dynamic.py`, thêm tên plugin để xem từng hook và param.
