# Callback plugin theo các loại DPD ít gặp, dùng để test lại

29/12/2026. Loại DPD lấy từ mục 3.4 của Google Docs "Fix PHUZZ wordpress". Quét 47 plugin trong `_plugins`, 1274 callback AJAX, admin-post, login, admin-action và REST.

- **Chỉ gồm loại ít gặp** (tối đa 40 callback), hiếm nhất xếp trước. Đã bỏ các loại gần như run nào cũng gặp: ZEND_FETCH_DIM_R (596), ZEND_ISSET_ISEMPTY_DIM_OBJ (551), ZEND_FETCH_R (cả mảng làm đối số) (54), ZEND_CAST (43), Key động (64), WP_REST_Request::get_param() (51), offsetGet() (178), offsetExists() (152), $_REQUEST (189), ZEND_IS_EQUAL / IS_IDENTICAL (và phủ định) (116).
- **Danh sách đầy đủ:** [2026-12-29-dpd-callbacks.csv](2026-12-29-dpd-callbacks.csv), xếp theo plugin, mỗi dòng là một cặp callback + loại DPD. **Kết quả test chỉ ghi ở đó**, theo quy tắc trong [AGENTS.md](../../AGENTS.md).
- **File này:** xếp theo loại DPD, tối đa 10 callback nên test trước cho mỗi loại. Ưu tiên callback đã từng chạy dynamic (có config cũ để so), đọc thẳng trong callback, và mỗi plugin một callback.
- **Đây là kết quả đọc mã nguồn, chưa phải kết quả test.**

## Tổng hợp

| Loại DPD | Nhóm | Dạng code | Callback | Plugin | Đã chạy dynamic |
| --- | --- | --- | ---: | ---: | ---: |
| ZEND_FETCH_LIST_R | Nhóm cốt lõi | `['k' => $x] = $_POST` | 0 | 0 | 0 |
| filter_has_var() | A. Hàm đọc input gốc của PHP | `filter_has_var(INPUT_POST, 'k')` | 0 | 0 | 0 |
| getallheaders() / apache_request_headers() | B. Raw body và HTTP header | `getallheaders()` | 0 | 0 | 0 |
| filter_input_array() | A. Hàm đọc input gốc của PHP | `filter_input_array(INPUT_POST, [...])` | 1 | 1 | 1 |
| php://input | B. Raw body và HTTP header | `file_get_contents('php://input')` | 1 | 1 | 0 |
| WP_REST_Request::get_body_params() | C. API REST của WordPress | `$request->get_body_params()` | 1 | 1 | 0 |
| ZEND_ASSIGN (gán alias) | Nhóm cốt lõi | `$d = $_POST; $d['k']`, `isset($d['k'])` | 2 | 2 | 0 |
| HashTable*: cả mảng vào thuộc tính | Nhóm cốt lõi | `$this->d = $_POST`, đọc ở method khác | 2 | 1 | 2 |
| WP_REST_Request::has_param() | C. API REST của WordPress | `$request->has_param('k')` | 2 | 2 | 1 |
| in_array() trong namespace | CmpLog (tìm giá trị, không tìm tên) | `in_array($_POST['k'], ['x', 'y'])`, file có `namespace` và không viết `\in_array` | 2 | 1 | 2 |
| $_COOKIE | Nguồn đặc biệt | `$_COOKIE['k']` | 5 | 4 | 1 |
| ZEND_ARRAY_KEY_EXISTS | Nhóm cốt lõi | `array_key_exists('k', $_POST)` | 6 | 3 | 4 |
| ZEND_FE_RESET_R / FE_FETCH_R (theo key) | Nhóm bổ trợ | `foreach ($_POST['items'] as $it)` | 6 | 5 | 2 |
| WP_REST_Request::get_json_params() | C. API REST của WordPress | `$request->get_json_params()` | 7 | 3 | 2 |
| Bản chép của mảng request | Nhóm bổ trợ | `$d = wp_unslash($_POST); $d['k']` | 8 | 5 | 3 |
| Guard trên mảng REST | C. API REST của WordPress | `$p = $request->get_params(); isset($p['k'])`, `$p['k'] ?? ''` | 9 | 5 | 1 |
| ZEND_FETCH_DIM_IS | Nhóm cốt lõi | `$_POST['k'] ?? ''` | 10 | 2 | 1 |
| ZEND_IN_ARRAY | CmpLog (tìm giá trị, không tìm tên) | `in_array($_POST['k'], ['x', 'y'])` | 10 | 8 | 5 |
| Key lồng nhau | Nhóm bổ trợ | `$_POST['a']['b']` | 11 | 7 | 4 |
| ZEND_FETCH_DIM_W / RW, ASSIGN_DIM | Nhóm bổ trợ | `$_POST['k'] = ...` | 13 | 8 | 4 |
| WP_REST_Request::get_params() | C. API REST của WordPress | `$request->get_params()` | 13 | 4 | 2 |
| ZEND_RETURN | Nhóm bổ trợ | helper `return $_POST['k']` | 14 | 3 | 0 |
| Mảng con lấy ra biến | Nhóm bổ trợ | `$r = $_POST['rows']; $r['k']`, `isset($r['k'])` | 17 | 6 | 4 |
| ZEND_SWITCH_STRING | CmpLog (tìm giá trị, không tìm tên) | `switch ($_POST['k']) { case 'x': ... }` | 17 | 8 | 10 |
| filter_input() | A. Hàm đọc input gốc của PHP | `filter_input(INPUT_POST, 'k')` | 18 | 4 | 4 |
| parse_str() / wp_parse_str() | A. Hàm đọc input gốc của PHP | `parse_str($_POST['k'], $out)` | 19 | 7 | 12 |
| $_FILES | Nhóm cốt lõi | `$_FILES['k']` | 20 | 12 | 4 |
| WP_REST_Request::get_query_params() | C. API REST của WordPress | `$request->get_query_params()` | 20 | 3 | 1 |
| ZEND_ISSET_ISEMPTY_VAR | Nhóm bổ trợ | `isset($_POST)`, `empty($_POST)` | 22 | 7 | 17 |
| json_decode() trên tham số | B. Raw body và HTTP header | `json_decode($_POST['k'])` | 26 | 11 | 21 |
| ZEND_FE_RESET_R trên cả mảng / mảng con | Nhóm bổ trợ | `foreach ($_POST as $k => $v)` | 32 | 12 | 9 |
| HashTable*: cả mảng vào helper | Nhóm cốt lõi | `helper($_POST)` rồi đọc key bên trong | 33 | 3 | 4 |

## Callback theo loại

### ZEND_FETCH_LIST_R (0)

Dạng code: `['k' => $x] = $_POST`.

Không có callback nào trong kho plugin dùng dạng này. Dùng `fuzzer/tests/fixtures/hookphuzz-key-exists-and-list-fixture.php`.

### filter_has_var() (0)

Dạng code: `filter_has_var(INPUT_POST, 'k')`.

Không có callback nào trong kho plugin dùng dạng này. Cần viết fixture.

### getallheaders() / apache_request_headers() (0)

Dạng code: `getallheaders()`.

Không có callback nào trong kho plugin dùng dạng này. LearnPress có gọi ở `inc/MCP/Auth/ApiKeyAuthenticator.php:285`, nhưng ở bước xác thực API key, script không nối được tới callback nào. Cần viết fixture.

### filter_input_array() (1)

Dạng code: `filter_input_array(INPUT_POST, [...])`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| wp-smushit | `wp_ajax_smush_save_settings` | `Settings::save_settings` | `INPUT_POST:*` | Có |

### php://input (1)

Dạng code: `file_get_contents('php://input')`.

**Callback này không dùng để test được:** `LP_Request::get()` chỉ đọc `php://input` khi `$env` là `put` hoặc `delete`, còn `update_email_status` gọi với mặc định `request`. Cần viết fixture.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| learnpress | `wp_ajax_learnpress_update_email_status` (+1) | `LP_Admin_Ajax::update_email_status` | `php://input` |  |

### WP_REST_Request::get_body_params() (1)

Dạng code: `$request->get_body_params()`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| learnpress | `rest_route:lp/v1/mcp` | `Abilities::proxy_mcp_adapter_request` | `REST:get_body_params()` |  |

### ZEND_ASSIGN (gán alias) (2)

Dạng code: `$d = $_POST; $d['k']`, `isset($d['k'])`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| woocommerce | `rest_route:wc/v2/settings/(?P<group_id>[\w-]+)/(?P<id>[\w-]+)` | `WC_REST_Setting_Options_V2_Controller::update_item` | `POST:{$option_name}[{$setting_name}]`, `POST:{$option_name}` |  |
| email-subscribers | `wp_ajax_{…}` | `IG_Feedback_V_1_2_8::submit_feedback` | `POST:misc[plugin]`, `POST:misc[plugin_abbr]`, `POST:misc[is_dev_mode]` (+3) |  |

### HashTable*: cả mảng vào thuộc tính (2)

Dạng code: `$this->d = $_POST`, đọc ở method khác.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| admin-menu-editor | `wp_ajax_ws_ame_save_screen_options` | `WPMenuEditor::ajax_save_screen_options` | `POST:hide_advanced_settings`, `POST:show_extra_icons` | Có |
| admin-menu-editor | `wp_ajax_ws_ame_hide_hint` | `WPMenuEditor::ajax_hide_hint` | `POST:hint` | Có |

### WP_REST_Request::has_param() (2)

Dạng code: `$request->has_param('k')`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| learnpress | `rest_route:learnpress/v1/courses` | `LP_Jwt_Courses_V1_Controller::create_item` | `REST:date_gmt`, `REST:date` | Có |
| health-check | `rest_route:health-check/v1/plugin-compat` | `Health_Check_Plugin_Compatibility::check_plugin_version` | `REST:slug`, `REST:version` |  |

### in_array() trong namespace (2)

Dạng code: `in_array($_POST['k'], ['x', 'y'])`, file có `namespace` và không viết `\in_array`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| happy-elementor-addons | `wp_ajax_ha_process_dynamic_select` | `Select2_Handler::process_request` | `REQUEST:object_type: ['post','term','user','mailchimp_list']` | Có |
| happy-elementor-addons | `wp_ajax_ha_condition_autocomplete` | `Condition_Manager::process_autocomplete` | `REQUEST:object_type: ['post','tax','author','archive','singular']` | Có |

### $_COOKIE (5)

Dạng code: `$_COOKIE['k']`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| all-in-one-wp-security-and-firewall | `wp_ajax_nopriv_simbatfa-init-otp` (+1) | `Simba_Two_Factor_Authentication_1::tfaInitLogin` | `COOKIE:simbatfa_trust_token` | Có |
| crm-perks-forms | `wp_ajax_nopriv_post_cfx_form` (+1) | `cfx_form_front::post_form` | `COOKIE:vx_user`, `COOKIE:{$cookie_name}` |  |
| woocommerce | `rest_route:wc-analytics/admin/notes/(?P<note_id>[\d-]+)/action/(?P<action_id>[\d-]+)` | `NoteActions::trigger_note_action` | `COOKIE:tk_ai` |  |
| wpforms-lite | `wp_ajax_wpforms_new_field_{…}` | `WPForms_Field::field_new` | `COOKIE:wpforms_field_helper_hide` |  |
| woocommerce | `rest_route:wc-analytics/admin/notes/tracker/(?P<note_id>[\d-]+)/user/(?P<user_id>[\d-]+)` | `Notes::track_opened_email` | `COOKIE:tk_ai` |  |

### ZEND_ARRAY_KEY_EXISTS (6)

Dạng code: `array_key_exists('k', $_POST)`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| autoptimize | `wp_ajax_ao_ccss_saverules` | `autoptimizeCriticalCSSSettingsAjax::ao_ccss_saverules_callback` | `POST:critcssrules` | Có |
| wpforms-lite | `wp_ajax_wpforms_ajax_search_pages_for_dropdown` | `wpforms_ajax_search_pages_for_dropdown` | `GET:search` | Có |
| woocommerce | `wp_ajax_woocommerce_apply_coupon` (+1) | `WC_AJAX::apply_coupon` | `POST:{$key}` |  |
| wpforms-lite | `wp_ajax_wpforms_admin_form_embed_wizard_search_pages_choicesjs` | `FormEmbedWizard::get_search_result_pages_ajax` | `GET:search` | Có |
| autoptimize | `wp_ajax_ao_metabox_ccss_addjob` | `autoptimizeMetabox::ao_metabox_generateccss_callback` | `POST:path`, `POST:type` | Có |
| woocommerce | `wp_ajax_woocommerce_remove_order_coupon` (+1) | `WC_AJAX::remove_order_coupon` | `POST:{$key}` |  |

### ZEND_FE_RESET_R / FE_FETCH_R (theo key) (6)

Dạng code: `foreach ($_POST['items'] as $it)`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| essential-addons-for-elementor-lite | `wp_ajax_eael_product_add_to_cart` (+1) | `Ajax_Handler::eael_product_add_to_cart` | `POST:product_data` | Có |
| wpvivid-backuprestore | `wp_ajax_wpvivid_init_restore_task_2` | `WPvivid_Restore_2::init_restore_task` | `POST:restore_options` | Có |
| gamipress | `wp_ajax_gamipress_update_requirements` | `gamipress_update_requirements_ajax_handler` | `POST:requirements` |  |
| woocommerce | `wp_ajax_woocommerce_shipping_zone_methods_save_changes` (+1) | `WC_AJAX::shipping_zone_methods_save_changes` | `POST:changes[methods]` |  |
| crm-perks-forms | `wp_ajax_vx_form_save_main_form` | `cfx_form_admin_pages::save_form` | `POST:settings`, `POST:vx_html`, `POST:vx_config` (+3) |  |
| gamipress | `wp_ajax_gamipress_reset_data_tool` | `gamipress_ajax_reset_data_tool` | `POST:items` |  |

### WP_REST_Request::get_json_params() (7)

Dạng code: `$request->get_json_params()`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| email-subscribers | `rest_route:email-subscribers/v1/subscribers` | `ES_Rest_Api_Handler::delete_subscribers` | `REST:get_json_params()` | Có |
| ninja-forms | `rest_route:ninja-forms-submissions/set-submissions-settings` | `NF_Routes_Submissions::set_submissions_settings` | `REST:get_json_params()` | Có |
| woocommerce | `rest_route:wc/v2/shipping/zones/(?P<id>[\d]+)/locations` | `WC_REST_Shipping_Zone_Locations_V2_Controller::update_items` | `REST:get_json_params()` |  |
| email-subscribers | `rest_route:email-subscribers/v1/subscribers` | `ES_Rest_Api_Handler::add_subscribers` | `REST:get_json_params()` |  |
| woocommerce | `rest_route:wc-admin/onboarding/profile` | `OnboardingProfile::update_items` | `REST:get_json_params()` |  |
| email-subscribers | `rest_route:email-subscribers/v1/subscribers` | `ES_Rest_Api_Handler::edit_subscribers` | `REST:get_json_params()` |  |
| woocommerce | `rest_route:wc-admin/options` | `Options::update_options` | `REST:get_json_params()` |  |

### Bản chép của mảng request (8)

Dạng code: `$d = wp_unslash($_POST); $d['k']`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| so-widgets-bundle | `wp_ajax_sowb_vc_widget_render_form` | `SiteOrigin_Widgets_Bundle_Visual_Composer::sowb_vc_widget_render_form` | `REQUEST:widget` | Có |
| email-subscribers | `wp_ajax_nopriv_es_add_subscriber` | `ES_Handle_Subscription::process_ajax_request` | `POST:esfpx_email`, `POST:esfpx_name`, `POST:esfpx_ip_address` (+4) | Có |
| admin-menu-editor | `wp_ajax_ws-ame-rui-search-users` (+1) | `Ajaw_v1_Action::processAjaxRequest` | `REQUEST:{$name}` | Có |
| woocommerce | `wp_ajax_woocommerce_add_dismissed_marketplace_suggestion` | `WC_Marketplace_Suggestions::post_add_dismissed_suggestion_handler` | `POST:slug` |  |
| wpforms-lite | `wp_ajax_wpforms_notice_dismiss` | `Notice::dismiss_ajax` | `POST:id` |  |
| woocommerce | `wp_ajax_woocommerce_save_attributes` (+1) | `WC_AJAX::save_attributes` | `POST:attribute_names`, `POST:attribute_values`, `POST:attribute_visibility` (+2) |  |
| email-subscribers | `wp_ajax_{…}` | `IG_Feedback_V_1_2_8::submit_feedback` | `POST:event`, `POST:feedback` |  |
| woocommerce | `wp_ajax_woocommerce_add_attributes_and_variations` (+1) | `WC_AJAX::add_attributes_and_variations` | `POST:attribute_names`, `POST:attribute_values`, `POST:attribute_visibility` (+2) |  |

### Guard trên mảng REST (9)

Dạng code: `$p = $request->get_params(); isset($p['k'])`, `$p['k'] ?? ''`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| email-subscribers | `rest_route:email-subscribers/v1/subscribers` | `ES_Rest_Api_Handler::delete_subscribers` | `REST:contact_id`, `REST:list_id` | Có |
| gamipress | `rest_route:wp/v2/gamipress-posts` | `WP_REST_GamiPress_Posts_Controller::get_items` | `REST:filter` |  |
| sg-cachepress | `rest_route:siteground-optimizer/v1/fetch-options/(?P<page_id>[^/]+)` | `Rest_Helper_Options::fetch_options` | `REST:page_id` |  |
| woocommerce | `rest_route:wc/v1/coupons` (+3) | `WC_REST_Posts_Controller::get_items` | `REST:filter` |  |
| learnpress | `rest_route:learnpress/v1/courses` | `LP_Jwt_Courses_V1_Controller::get_courses` | `REST:per_page`, `REST:page`, `REST:popular` (+6) |  |
| woocommerce | `rest_route:wc-admin/experiments/assignment` | `Experiments::get_assignment` | `REST:experiment_name` |  |
| email-subscribers | `rest_route:email-subscribers/v1/subscribers` | `ES_Rest_Api_Handler::add_subscribers` | `REST:email`, `REST:first_name`, `REST:last_name` (+2) |  |
| email-subscribers | `rest_route:email-subscribers/v1/subscribers` | `ES_Rest_Api_Handler::edit_subscribers` | `REST:contact_id`, `REST:first_name`, `REST:last_name` (+3) |  |
| woocommerce | `rest_route:wc-admin/onboarding/profile` | `OnboardingProfile::update_items` | `REST:{$key}` |  |

### ZEND_FETCH_DIM_IS (10)

Dạng code: `$_POST['k'] ?? ''`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| learnpress | `wp_ajax_lp_cb_dashboard_chart_data` | `BuilderDashboardAjax::handle_chart_data` | `POST:chart_type`, `POST:period` | Có |
| woocommerce | `wp_ajax_edit-comment` | `Reviews::handle_edit_review` | `POST:mode` |  |
| learnpress | `wp_ajax_learnpress_get_page_permalink` (+1) | `LP_Admin_Ajax::get_page_permalink` | `REQUEST:page_id` |  |
| woocommerce | `wp_ajax_replyto-comment` | `Reviews::handle_reply_to_review` | `POST:mode` |  |
| learnpress | `wp_ajax_learnpress_duplicator` (+1) | `LP_Admin_Ajax::duplicator` | `GET:id`, `REQUEST:{$key}` |  |
| learnpress | `wp_ajax_learnpress_create_page` (+1) | `LP_Admin_Ajax::create_page` | `REQUEST:{$key}` |  |
| learnpress | `wp_ajax_learnpress_modal_search_items` (+1) | `LP_Admin_Ajax::modal_search_items` | `REQUEST:{$key}` |  |
| learnpress | `wp_ajax_learnpress_add_items_to_order` (+1) | `LP_Admin_Ajax::add_items_to_order` | `REQUEST:{$key}` |  |
| learnpress | `wp_ajax_learnpress_remove_items_from_order` (+1) | `LP_Admin_Ajax::remove_items_from_order` | `REQUEST:{$key}` |  |
| learnpress | `wp_ajax_learnpress_update_email_status` (+1) | `LP_Admin_Ajax::update_email_status` | `REQUEST:{$key}` |  |

### ZEND_IN_ARRAY (10)

Dạng code: `in_array($_POST['k'], ['x', 'y'])`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| google-analytics-dashboard-for-wp | `wp_ajax_exactmetrics_get_posts` | `ExactMetrics_Rest_Routes::get_posts` | `POST:post_type: array('page','any')` | Có |
| wp-smushit | `wp_ajax_wdev_logger_action` | `WDEV_Logger::process_actions` | `REQUEST:log_action: array('download','delete')` | Có |
| wpforms-lite | `wp_ajax_wpforms_builder_dynamic_choices` | `wpforms_builder_dynamic_choices` | `POST:type: ['post_type','taxonomy']` | Có |
| all-in-one-wp-security-and-firewall | `wp_ajax_aiowps_ajax` | `AIO_WP_Security::aiowps_ajax_handler` | `POST:subaction: array('dismissdashnotice','dismiss_season')`, `POST:subaction: array('dismiss_page_notice_until','dismiss_notice')` | Có |
| cookie-notice | `wp_ajax_cn_api_request` | `Cookie_Notice_Welcome_API::api_request` | `POST:request: ['register','login','configure','select_plan','payment','get_bt_init_token',`, `POST:{$field}: ['bottom','top','left','right','center']` | Có |
| woocommerce | `wp_ajax_woocommerce_update_api_key` (+1) | `WC_AJAX::update_api_key` | `POST:permissions: array('read','write','read_write')` |  |
| gamipress | `wp_ajax_gamipress_update_requirements` | `gamipress_update_requirements_ajax_handler` | `POST:requirements[*][trigger_type]: array('specific-achievement','revoke-specific-achievem` |  |
| backwpup | `admin_post_backwpup` | `BackWPup_Admin::save_post_form` | `POST:archiveformat: ['.zip','.tar','.tar.gz',]`, `POST:activetype: ['','wpcron','easycron','link',]` |  |
| gamipress | `wp_ajax_gamipress_get_log_extra_data_ui` | `gamipress_get_log_extra_data_ui_ajax_handler` | `REQUEST:type: array('points_award','points_earn','points_revoke','points_deduct','points_e`, `REQUEST:type: array('achievement_award','points_award','points_revoke','rank_award')` |  |
| wpforms-lite | `wp_ajax_wpforms_install_addon` | `wpforms_install_addon` | `POST:type: ['plugin','addon']` |  |

### Key lồng nhau (11)

Dạng code: `$_POST['a']['b']`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| essential-addons-for-elementor-lite | `wp_ajax_load_more` (+1) | `Ajax_Handler::ajax_load_more` | `REQUEST:taxonomy[taxonomy]` | Có |
| ninja-forms | `wp_ajax_nf_delete_saved_field` | `NF_AJAX_Controllers_SavedFields::delete` | `POST:field[id]` | Có |
| wpforms-lite | `wp_ajax_nopriv_wpforms_submit` | `WPForms_Process::ajax_submit` | `POST:wpforms[id]`, `POST:wpforms[post_id]` | Có |
| crm-perks-forms | `wp_ajax_vx_form_save_api_settings` | `cfx_form_admin_pages::save_api_settings` | `POST:cfx_settings[alert_emails]` |  |
| wpvivid-backuprestore | `wp_ajax_wpvividstg_get_custom_include_path_free` | `WPvivid_Staging_Free::get_custom_include_path` | `POST:tree_node[node][id]`, `POST:tree_node[path]` |  |
| backwpup | `wp_ajax_backwpup_cron_text` | `BackWPup_Page_Editjob::ajax_cron_text` | `POST:cronminutes[0]`, `POST:cronminutes[1]`, `POST:cronhours[0]` (+7) |  |
| email-subscribers | `wp_ajax_{…}` | `IG_Feedback_V_1_2_8::submit_feedback` | `POST:misc[plugin]`, `POST:misc[plugin_abbr]`, `POST:misc[is_dev_mode]` (+3) |  |
| essential-addons-for-elementor-lite | `wp_ajax_nopriv_eael_product_gallery` (+1) | `Ajax_Handler::ajax_eael_product_gallery` | `REQUEST:taxonomy[taxonomy]` | Có |
| wpforms-lite | `wp_ajax_wpforms_challenge_send_contact_form` | `Challenge::send_contact_form_ajax` | `POST:contact_data[message]`, `POST:contact_data[contact_me]` |  |
| wpvivid-backuprestore | `wp_ajax_wpvividstg_get_custom_exclude_path_free` | `WPvivid_Staging_Free::get_custom_exclude_path` | `POST:tree_node[node][id]`, `POST:tree_node[path]` |  |

### ZEND_FETCH_DIM_W / RW, ASSIGN_DIM (13)

Dạng code: `$_POST['k'] = ...`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| ad-inserter | `wp_ajax_ai_ajax` (+1) | `ai_ajax` | `GET:virtual` | Có |
| pretty-link | `wp_ajax_validate_pretty_link` | `PrliLinksController::ajax_validate_pretty_link` | `POST:url` | Có |
| wpforms-lite | `wp_ajax_nopriv_wpforms_submit` | `WPForms_Process::ajax_submit` | `POST:wpforms[complete]`, `POST:wpforms[entry_id]` | Có |
| gamipress | `wp_ajax_gamipress_get_users` | `gamipress_ajax_get_users` | `REQUEST:q` |  |
| woocommerce | `rest_route:wc-admin/themes` | `Themes::upload_theme` | `GET:package` |  |
| wp-google-map-plugin | `wp_ajax_wpdfenabledebug` (+1) | `WPGMP_Google_Maps_Lite::wpgmp_enable_debug_mode` | `POST:purcahse_data[platform]`, `POST:purcahse_data[verification_mode]` |  |
| backwpup | `wp_ajax_backwpup_cron_text` | `BackWPup_Page_Editjob::ajax_cron_text` | `POST:cronminutes`, `POST:cronhours`, `POST:cronmday` (+2) |  |
| happy-elementor-addons | `admin_action_ha_duplicate_thing` | `Clone_Handler::duplicate_thing` | `GET:{$key}` |  |
| pretty-link | `wp_ajax_prli_quick_create` | `PrliLinksController::ajax_quick_create` | `POST:redirect_type`, `POST:track_me`, `POST:nofollow` (+1) | Có |
| woocommerce | `wp_ajax_edit-comment` | `Reviews::handle_edit_review` | `POST:comment_status` |  |

### WP_REST_Request::get_params() (13)

Dạng code: `$request->get_params()`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| sg-cachepress | `rest_route:siteground-optimizer/v1/file-caching-settings` | `Rest_Helper_Cache::manage_file_caching_settings` | `REST:get_params()` | Có |
| woocommerce | `rest_route:wc/v3/products/batch` (+1) | `WC_REST_Controller::batch_items` | `REST:get_params()` | Có |
| contact-form-7 | `rest_route:contact-form-7/v1/contact-forms` | `WPCF7_REST_Controller::create_contact_form` | `REST:get_params()` |  |
| learnpress | `rest_route:learnpress/v1/courses` | `LP_Jwt_Courses_V1_Controller::get_courses` | `REST:get_params()` |  |
| contact-form-7 | `rest_route:contact-form-7/v1/contact-forms/(?P<id>\d+)` | `WPCF7_REST_Controller::update_contact_form` | `REST:get_params()` |  |
| sg-cachepress | `rest_route:siteground-optimizer/v1/heartbeat/(?P<location>[^/]+)` | `Rest_Helper_Environment::manage_heartbeat_optimization` | `REST:get_params()` |  |
| woocommerce | `rest_route:wc/v2/products/(?P<product_id>[\d]+)/reviews/batch` | `WC_REST_Product_Reviews_V2_Controller::batch_items` | `REST:get_params()` |  |
| sg-cachepress | `rest_route:siteground-optimizer/v1/fetch-options/(?P<page_id>[^/]+)` | `Rest_Helper_Options::fetch_options` | `REST:get_params()` |  |
| woocommerce | `rest_route:wc/v2/products/(?P<product_id>[\d]+)/variations/batch` | `WC_REST_Product_Variations_V2_Controller::batch_items` | `REST:get_params()` |  |
| sg-cachepress | `rest_route:siteground-optimizer/v1/preview-image(?:/(?P<id>\d+))?` | `Rest_Helper_Images::get_preview_images` | `REST:get_params()` |  |

### ZEND_RETURN (14)

Dạng code: helper `return $_POST['k']`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| crm-perks-forms | `wp_ajax_vx_form_save_api_settings` | `cfx_form_admin_pages::save_api_settings` | `REQUEST:{$key}` |  |
| learnpress | `wp_ajax_learnpress_create_page` (+1) | `LP_Admin_Ajax::create_page` | `REQUEST:{$key}` |  |
| woocommerce | `wp_ajax_woocommerce_add_to_cart` (+1) | `WC_AJAX::add_to_cart` | `REQUEST:_wp_http_referer` |  |
| crm-perks-forms | `wp_ajax_vx_form_save_main_form` | `cfx_form_admin_pages::save_form` | `REQUEST:{$key}` |  |
| learnpress | `wp_ajax_learnpress_modal_search_items` (+1) | `LP_Admin_Ajax::modal_search_items` | `REQUEST:{$key}` |  |
| crm-perks-forms | `wp_ajax_vx_other_forms_export_html` | `cfx_form_admin_pages::forms_export_html_ajax` | `REQUEST:{$key}` |  |
| learnpress | `wp_ajax_learnpress_duplicator` (+1) | `LP_Admin_Ajax::duplicator` | `REQUEST:{$key}` |  |
| crm-perks-forms | `wp_ajax_vx_form_edit_entry_note` | `cfx_form_admin_pages::edit_entry_note_ajax` | `REQUEST:{$key}` |  |
| learnpress | `wp_ajax_learnpress_add_items_to_order` (+1) | `LP_Admin_Ajax::add_items_to_order` | `REQUEST:{$key}` |  |
| crm-perks-forms | `wp_ajax_vx_form_edit_entry_toggle` | `cfx_form_admin_pages::edit_entry_toggle_ajax` | `REQUEST:{$key}` |  |

### Mảng con lấy ra biến (17)

Dạng code: `$r = $_POST['rows']; $r['k']`, `isset($r['k'])`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| premium-addons-for-elementor | `wp_ajax_save_pa_menu_item_settings` | `Admin_Helper::save_pa_menu_item_settings` | `POST:settings[item_id]` | Có |
| essential-addons-for-elementor-lite | `wp_ajax_eael_product_add_to_cart` (+1) | `Ajax_Handler::eael_product_add_to_cart` | `POST:cart_item_data[*][name]`, `POST:cart_item_data[*][value]`, `POST:product_data[*][product_id]` (+2) | Có |
| wpforms-lite | `wp_ajax_nopriv_wpforms_submit` | `WPForms_Process::ajax_submit` | `POST:wpforms[id]` | Có |
| woocommerce | `wp_ajax_woocommerce_shipping_zones_save_changes` (+1) | `WC_AJAX::shipping_zones_save_changes` | `POST:changes[*][deleted]`, `POST:changes[*][newRow]` |  |
| gamipress | `wp_ajax_gamipress_update_requirements` | `gamipress_update_requirements_ajax_handler` | `POST:requirements[*][requirement_id]`, `POST:requirements[*][trigger_type]`, `POST:requirements[*][ID]` (+22) |  |
| crm-perks-forms | `wp_ajax_nopriv_post_cfx_form` (+1) | `cfx_form_front::post_form` | `POST:fixed[{$k}]` |  |
| essential-addons-for-elementor-lite | `wp_ajax_woo_checkout_update_order_review` (+1) | `Ajax_Handler::woo_checkout_update_order_review` | `POST:orderReviewData[ea_woo_checkout_layout]`, `POST:orderReviewData[ea_woo_checkout_table_product_text]`, `POST:orderReviewData[ea_woo_checkout_table_quantity_text]` (+7) | Có |
| woocommerce | `wp_ajax_woocommerce_tax_rates_save_changes` (+1) | `WC_AJAX::tax_rates_save_changes` | `POST:changes[*][postcode]`, `POST:changes[*][city]`, `POST:changes[*][deleted]` (+1) |  |
| premium-addons-for-elementor | `wp_ajax_pa_acf_options` (+1) | `Premium_Template_Tags::get_acf_options` | `POST:query_options[show_type]`, `POST:query_options[show_field_type]`, `POST:query_options[show_group]` (+1) |  |
| wpforms-lite | `wp_ajax_wpforms_settings_provider_add_{…}` | `WPForms_Provider::integrations_tab_add` | `POST:data[label]` |  |

### ZEND_SWITCH_STRING (17)

Dạng code: `switch ($_POST['k']) { case 'x': ... }`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| astra-sites | `wp_ajax_astra_sites_set_site_data` | `Astra_Sites_Onboarding_Setup::set_site_data` | `POST:param: 'site-title', 'site-logo', 'site-colors', 'site-typography'` | Có |
| cookie-notice | `wp_ajax_cn_dismiss_notice` | `Cookie_Notice::ajax_dismiss_admin_notice` | `POST:notice_action: 'threshold', 'delay', 'approve'` | Có |
| essential-addons-for-elementor-lite | `wp_ajax_eael_select2_search_post` (+1) | `Ajax_Handler::select2_ajax_posts_filter_autocomplete` | `GET:source_name: 'taxonomy', 'user'` | Có |
| cmb2 | `wp_ajax_cmb2_oembed_handler` (+1) | `CMB2_Ajax::oembed_handler` | `REQUEST:object_type: 'post', 'user', 'comment', 'term', 'options-page'` | Có |
| learnpress | `wp_ajax_lp_cb_dashboard_chart_data` | `BuilderDashboardAjax::handle_chart_data` | `POST:period: 'this_week', 'this_month', 'this_year'` | Có |
| ad-inserter | `wp_ajax_ai_ajax` (+1) | `ai_ajax` | `GET:check-page: 'po', 'pa', 'hp', 'cp', 'ap', 'sp'`, `GET:check-page: 'po', 'pa'` | Có |
| gamipress | `wp_ajax_gamipress_import_export_points_tool_export` | `gamipress_import_export_points_tool_ajax_export` | `REQUEST:user_field: 'id', 'username', 'email'` |  |
| sg-cachepress | `rest_route:siteground-optimizer/v1/fetch-options/(?P<page_id>[^/]+)` | `Rest_Helper_Options::fetch_options` | `REST:page_id: 'caching', 'environment', 'frontend', 'media', 'analysis'` |  |
| essential-addons-for-elementor-lite | `wp_ajax_eael_select2_get_title` (+1) | `Ajax_Handler::select2_ajax_get_posts_value_titles` | `POST:source_name: 'taxonomy', 'user'` | Có |
| cookie-notice | `wp_ajax_cn_api_request` | `Cookie_Notice_Welcome_API::api_request` | `POST:request: 'use_license', 'get_bt_init_token', 'payment', 'register', 'login', 'configu`, `POST:request: 'register', 'login', 'list_apps', 'app_create', 'get_analytics', 'get_config` | Có |

### filter_input() (18)

Dạng code: `filter_input(INPUT_POST, 'k')`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| wp-smushit | `wp_ajax_smush_restore_image` | `Backup::restore_image` | `INPUT_POST:attachment_id` | Có |
| wpforms-lite | `wp_ajax_nopriv_wpforms_restricted_email` | `WPForms_Field_Email::ajax_check_restricted_email` | `INPUT_POST:form_id`, `INPUT_POST:field_id`, `INPUT_POST:email` | Có |
| learnpress | `wp_ajax_learnpress_search_course_category` (+1) | `LP_Admin_Ajax::search_course_category` | `INPUT_GET:q` |  |
| backwpup | `wp_ajax_download_backup_file` | `BackWPup_Destination_Downloader::download_by_ajax` | `INPUT_GET:destination`, `INPUT_GET:jobid`, `INPUT_GET:file` (+1) |  |
| wp-smushit | `wp_ajax_restore_step` | `Backup::restore_step` | `INPUT_POST:item`, `INPUT_POST:attachment_id` | Có |
| wpforms-lite | `wp_ajax_wpforms_get_log_record` | `Log::get_record` | `INPUT_GET:recordId` |  |
| wp-smushit | `wp_ajax_smush_save_settings` | `Settings::save_settings` | `INPUT_POST:page`, `INPUT_POST:tab`, `INPUT_POST:usage` (+6) | Có |
| wpforms-lite | `wp_ajax_wpforms_divi_preview` | `Divi::preview` | `INPUT_POST:form_id`, `INPUT_POST:show_title`, `INPUT_POST:show_desc` |  |
| wp-smushit | `wp_ajax_scan_for_resmush` | `Ajax::scan_images` | `INPUT_GET:get_ui` |  |
| wpforms-lite | `wp_ajax_wpforms_sanitize_restricted_rules` | `WPForms_Field_Email::ajax_sanitize_restricted_rules` | `INPUT_GET:content` |  |

### parse_str() / wp_parse_str() (19)

Dạng code: `parse_str($_POST['k'], $out)`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| essential-addons-for-elementor-lite | `wp_ajax_save_setup_wizard_data` | `WPDeveloper_Setup_Wizard::save_setup_wizard_data` | `POST:fields` | Có |
| happy-elementor-addons | `wp_ajax_ha_mailchimp_ajax` (+1) | `Ajax_Handler::mailchimp_prepare_ajax` | `POST:subscriber_info` | Có |
| post-types-order | `wp_ajax_update-custom-type-order` | `CPTO::saveAjaxOrder` | `POST:order` | Có |
| premium-addons-for-elementor | `wp_ajax_pa_elements_settings` | `Admin_Helper::save_settings` | `POST:fields` | Có |
| all-in-one-wp-security-and-firewall | `wp_ajax_tfa_frontend` | `Simba_TFA_Frontend::ajax` | `POST:settings` |  |
| intuitive-custom-post-order | `wp_ajax_update-menu-order` | `Hicpo::update_menu_order` | `POST:order` |  |
| woocommerce | `wp_ajax_woocommerce_save_attributes` (+1) | `WC_AJAX::save_attributes` | `POST:data` |  |
| essential-addons-for-elementor-lite | `wp_ajax_save_eael_elements_data` | `WPDeveloper_Setup_Wizard::save_eael_elements_data` | `POST:fields` | Có |
| post-types-order | `wp_ajax_update-custom-type-order-archive` | `CPTO::saveArchiveAjaxOrder` | `POST:order` | Có |
| premium-addons-for-elementor | `wp_ajax_pa_additional_settings` | `Admin_Helper::save_additional_settings` | `POST:fields` | Có |

### $_FILES (20)

Dạng code: `$_FILES['k']`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| google-analytics-dashboard-for-wp | `wp_ajax_exactmetrics_handle_settings_import` | `ExactMetrics_Rest_Routes::handle_settings_import` | `FILES:import_file`, `FILES:import_file[name]`, `FILES:import_file[tmp_name]` | Có |
| autoptimize | `wp_ajax_ao_ccss_import` | `autoptimizeCriticalCSSSettingsAjax::ao_ccss_import_callback` | `FILES:file[error]`, `FILES:file[size]`, `FILES:file[name]` (+1) | Có |
| one-click-demo-import | `wp_ajax_ocdi_upload_manual_import_files` | `OneClickDemoImport::upload_manual_import_files_callback` | `FILES:content_file`, `FILES:widget_file`, `FILES:customizer_file` (+1) | Có |
| learnpress | `rest_route:learnpress/v1/users/(?P<id>[\d]+)` | `LP_Jwt_Users_V1_Controller::update_item` | `REST:get_file_params()` |  |
| wp-smushit | `wp_ajax_smush_upload_config` | `Ajax::upload_config` | `FILES:file` |  |
| wpvivid-backuprestore | `wp_ajax_wpvivid_upload_import_files` | `WPvivid_Export_Import::upload_import_files` | `FILES:async-upload` |  |
| gamipress | `wp_ajax_gamipress_import_export_achievements_tool_import` | `gamipress_import_export_achievements_tool_ajax_import` | `FILES:file`, `FILES:file[tmp_name]` |  |
| theme-editor | `wp_ajax_webphoto_upload` | `webphoto_upload` | `FILES:webphotos[name]`, `FILES:webphotos[tmp_name]` |  |
| woocommerce | `rest_route:wc-admin/themes` | `Themes::upload_theme` | `FILES:pluginzip`, `FILES:pluginzip[tmp_name]` |  |
| email-subscribers | `wp_ajax_ig_es_import_subscribers_upload_handler` | `ES_Import_Subscribers::ajax_import_subscribers_upload_handler` | `FILES:async-upload`, `FILES:async-upload[tmp_name]` |  |

### WP_REST_Request::get_query_params() (20)

Dạng code: `$request->get_query_params()`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| woocommerce | `rest_route:wc/v3/products/batch` (+1) | `WC_REST_Controller::batch_items` | `REST:get_query_params()` | Có |
| gamipress | `rest_route:wp/v2/gamipress-posts` | `WP_REST_GamiPress_Posts_Controller::get_items` | `REST:get_query_params()` |  |
| learnpress | `rest_route:learnpress/v1/lessons` (+2) | `LP_REST_Jwt_Posts_Controller::get_items` | `REST:get_query_params()` |  |
| learnpress | `rest_route:learnpress/v1/users` | `LP_Jwt_Users_V1_Controller::get_items` | `REST:get_query_params()` |  |
| woocommerce | `rest_route:wc/v1/coupons` (+3) | `WC_REST_Posts_Controller::get_items` | `REST:get_query_params()` |  |
| gamipress | `rest_route:wp/v2/{…}` | `CT_REST_Controller::get_items` | `REST:get_query_params()` |  |
| learnpress | `rest_route:lp/v1/mcp` | `Abilities::proxy_mcp_adapter_request` | `REST:get_query_params()` |  |
| woocommerce | `rest_route:wc/v1/customers` | `WC_REST_Customers_V1_Controller::get_items` | `REST:get_query_params()` |  |
| woocommerce | `rest_route:wc/v1/products/attributes/(?P<attribute_id>[\d]+)/terms` (+1) | `WC_REST_Terms_Controller::get_items` | `REST:get_query_params()` |  |
| woocommerce | `rest_route:wc/v1/taxes` | `WC_REST_Taxes_V1_Controller::get_items` | `REST:get_query_params()` |  |

### ZEND_ISSET_ISEMPTY_VAR (22)

Dạng code: `isset($_POST)`, `empty($_POST)`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| one-click-demo-import | `wp_ajax_ocdi_upload_manual_import_files` | `OneClickDemoImport::upload_manual_import_files_callback` | `$_FILES` | Có |
| pretty-link | `wp_ajax_prli_create_pretty_link` | `PrliPostsController::create_pretty_link` | `$_POST` | Có |
| wpvivid-backuprestore | `wp_ajax_wpvivid_add_remote` | `WPvivid::add_remote` | `$_POST` | Có |
| wpforms-lite | `wp_ajax_nopriv_wpforms_submit` | `WPForms_Process::ajax_submit` | `$_POST` | Có |
| all-in-one-wp-security-and-firewall | `wp_ajax_tfa_frontend` | `Simba_TFA_Frontend::ajax` | `$_POST` |  |
| email-subscribers | `wp_ajax_es_klawoo_subscribe` | `Email_Subscribers_Admin::klawoo_subscribe` | `$_POST` |  |
| woocommerce | `wp_ajax_woocommerce_save_variations` (+1) | `WC_AJAX::save_variations` | `$_POST` |  |
| one-click-demo-import | `wp_ajax_ocdi_import_demo_data` | `OneClickDemoImport::import_demo_data_ajax_callback` | `$_FILES` | Có |
| wpvivid-backuprestore | `wp_ajax_wpvivid_delete_remote` | `WPvivid::delete_remote` | `$_POST` | Có |
| pretty-link | `wp_ajax_validate_pretty_link` | `PrliLinksController::ajax_validate_pretty_link` | `$_POST` | Có |

### json_decode() trên tham số (26)

Dạng code: `json_decode($_POST['k'])`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| astra-sites | `wp_ajax_astra-sites-reset-posts` | `Astra_Sites::reset_posts` | `POST:ids` | Có |
| essential-addons-for-elementor-lite | `wp_ajax_nopriv_eael_product_grid` (+1) | `Woo_Product_Comparable::get_compare_table` | `POST:product_ids` | Có |
| google-analytics-dashboard-for-wp | `wp_ajax_exactmetrics_vue_update_settings_bulk` | `ExactMetrics_Rest_Routes::update_settings_bulk` | `POST:settings` | Có |
| ninja-forms | `wp_ajax_nf_save_form` | `NF_AJAX_Controllers_Form::save` | `POST:form` | Có |
| so-widgets-bundle | `wp_ajax_so_widgets_preview` | `siteorigin_widget_preview_widget_action` | `POST:data` | Có |
| ad-inserter | `wp_ajax_ai_ajax_backend` | `ai_ajax_backend` | `POST:generate-rotation-code`, `GET:blocks-org`, `GET:blocks-new` (+1) | Có |
| gamipress | `wp_ajax_ct_ajax_list_table_request` | `ct_ajax_list_table_handle_request` | `GET:query_args` |  |
| sg-cachepress | `rest_route:siteground-optimizer/v1/feature-popup/(?P<type>[^/]+)` | `Rest_Helper_Misc::feature_popup` | `REST:type` |  |
| wp-smushit | `wp_ajax_smush_setup` | `Ajax::smush_setup` | `POST:smush_settings` |  |
| wpforms-lite | `wp_ajax_wpforms_save_form` | `wpforms_save_form` | `POST:data` |  |

### ZEND_FE_RESET_R trên cả mảng / mảng con (32)

Dạng code: `foreach ($_POST as $k => $v)`.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| essential-addons-for-elementor-lite | `wp_ajax_eael_product_add_to_cart` (+1) | `Ajax_Handler::eael_product_add_to_cart` | `POST:cart_item_data` | Có |
| google-analytics-dashboard-for-wp | `wp_ajax_exactmetrics_popular_posts_get_widget_output` (+1) | `ExactMetrics_Popular_Posts_Ajax::get_ajax_output` | `POST:data` | Có |
| pretty-link | `wp_ajax_prli_links_list_save_bulk_edit` | `PrliLinksController::save_bulk_edit` | `POST:post_ids` | Có |
| wpvivid-backuprestore | `wp_ajax_wpvivid_export_post_step3` | `WPvivid_Export_Import::export_post_step3` | `POST:post_ids` | Có |
| happy-elementor-addons | `wp_ajax_ha_twitter_feed_action` (+1) | `Ajax_Handler::twitter_feed_ajax` | `POST:query_settings`, `POST:query_settings[*]` | Có |
| crm-perks-forms | `wp_ajax_vx_form_save_main_form` | `cfx_form_admin_pages::save_form` | `POST:fields[*]` |  |
| gamipress | `wp_ajax_gamipress_export_setup_tool` | `gamipress_ajax_export_setup_tool` | `POST:items` |  |
| theme-editor | `wp_ajax_mk_theme_editor_file_move` | `mk_theme_editor_file_move` | `REQUEST:file_selected` |  |
| woocommerce | `wp_ajax_woocommerce_remove_variations` (+1) | `WC_AJAX::remove_variations` | `POST:variation_ids` |  |
| wp-google-map-plugin | `wp_ajax_fc_communication` | `FlipperCode_Initialise_Core::fc_communication` | `POST:` |  |

### HashTable*: cả mảng vào helper (33)

Dạng code: `helper($_POST)` rồi đọc key bên trong.

| Plugin | Hook | Callback | Tham số cần thấy | Đã chạy |
| --- | --- | --- | --- | :---: |
| email-subscribers | `wp_ajax_nopriv_es_add_subscriber` | `ES_Handle_Subscription::process_ajax_request` | `POST:esfpx_name`, `POST:esfpx_email`, `POST:{$hp_key}` | Có |
| gamipress | `wp_ajax_gamipress_get_achievements` (+1) | `gamipress_ajax_get_achievements` | `REQUEST:type`, `REQUEST:limit`, `REQUEST:offset` (+11) |  |
| woocommerce | `wp_ajax_woocommerce_apply_coupon` (+1) | `WC_AJAX::apply_coupon` | `POST:{$key}` |  |
| email-subscribers | `wp_ajax_ig_es_preview_email_report` | `Email_Subscribers_Admin::preview_email_in_report` | `REQUEST:{$var}` | Có |
| woocommerce | `wp_ajax_woocommerce_remove_order_coupon` (+1) | `WC_AJAX::remove_order_coupon` | `POST:{$key}` |  |
| email-subscribers | `wp_ajax_ig_es_get_template_preview` | `ES_Admin::get_template_preview` | `REQUEST:{$var}` | Có |
| email-subscribers | `wp_ajax_get_template_content` | `Email_Subscribers_Admin::get_template_content` | `REQUEST:{$var}` | Có |
| email-subscribers | `wp_ajax_ig_es_do_import` | `ES_Import_Subscribers::ajax_do_import` | `POST:{$var}` |  |
| email-subscribers | `wp_ajax_icegram-express` (+1) | `ES_Router::handle_ajax_request` | `REQUEST:{$var}` |  |
| email-subscribers | `wp_ajax_es_klawoo_subscribe` | `Email_Subscribers_Admin::klawoo_subscribe` | `POST:{$var}`, `REQUEST:{$var}` |  |

## Cách đọc và giới hạn

- `POST:k` là nguồn và tên tham số; `{$x}` là key lấy từ biến; `[*]` là từng phần tử của `foreach`; `{…}` trong tên hook là phần ghép bằng biến mà script không tính được.
- `(+n)` là còn n tham số hoặc hook khác, xem trong CSV. Một callback có thể thuộc nhiều loại.
- Bỏ `action`, `security` và mọi tên có `nonce`. Key đọc từ `$_FILES` chỉ nằm ở mục `$_FILES`, dù code có `isset`, ép kiểu hay `foreach`.
- Có đi vào helper của plugin tối đa 2 cấp, với lời gọi `$this->x()`, `Class::x()` và hàm thường. Không đi qua `$obj->x()`, hook do plugin tự gọi, hoặc callback đăng ký bằng hàm bọc riêng (trừ khi run cũ đã ghi lại). Vì vậy số đếm là mức tối thiểu.
- Có mặt trong danh sách nghĩa là code có đọc tham số, không có nghĩa request sẽ tới được dòng đó (còn quyền, nonce, nhánh `if`).
- "Đã chạy" là hook có config trong `fuzzer/configs/online-linked`, không phải đã đạt test cho loại này.
- Callback có trong run cũ nhưng không khớp được với mã nguồn: `cookie-law-info: rest_route:cky/v1/languages/available CookieYes\Lite\Admin\Modules\Languages\Api\Api->get_available_items`.

Chạy lại: `python docs/reports/2026-12-29-dpd-callbacks.py` (cần `php` trong PATH). Lệnh này sinh lại cả hai file và giữ nguyên kết quả đã ghi trong CSV.
