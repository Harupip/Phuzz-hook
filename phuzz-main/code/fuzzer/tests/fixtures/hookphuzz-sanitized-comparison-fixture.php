<?php

// Values that plugins clean before they compare them. Each input names one case.

// Declared inside a condition, as in WordPress pluggable.php: calls compile to DO_FCALL_BY_NAME.
if (!function_exists('sanitize_text_field')) {
    function sanitize_text_field($str)
    {
        $str = (string) $str;
        $str = preg_replace('/[\r\n\t ]+/', ' ', $str);
        return trim($str);
    }

    function wp_unslash($value)
    {
        return stripslashes($value);
    }
}

function sanitize_key($key)
{
    return preg_replace('/[^a-z0-9_\-]/', '', strtolower($key));
}

function hookphuzz_sanitized_input($name)
{
    return sanitize_text_field($_GET[$name]);
}

function hookphuzz_sanitized_fixture(): array
{
    $result = [];
    // Essential Addons, select2_ajax_posts_filter_autocomplete().
    if (isset($_GET['kind'])) {
        $kind = sanitize_text_field(wp_unslash($_GET['kind']));
        switch ($kind) {
            case 'taxonomy':
                $result[] = 'kind_taxonomy';
                break;
            case 'user':
                $result[] = 'kind_user';
                break;
        }
    }
    if (isset($_GET['step']) && trim($_GET['step']) === 'next') {
        $result[] = 'step_next';
    }
    if (isset($_GET['plan'])) {
        $plan = !empty($_GET['plan']) ? sanitize_key($_GET['plan']) : '';
        if ('pro' == $plan) {
            $result[] = 'plan_pro';
        }
    }
    if (isset($_GET['tab'])) {
        $tab = hookphuzz_sanitized_input('tab');
        if ($tab === 'general') {
            $result[] = 'tab_general';
        }
    }
    if (isset($_GET['nonce'])) {
        $nonce = sanitize_key($_GET['nonce']);
        if ($nonce === 'expected-nonce') {
            $result[] = 'nonce';
        }
    }

    // The same call cleans input first and a value of the plugin afterwards.
    if (isset($_GET['loop'])) {
        $plugin = 'plugin-' . getmypid();
        for ($index = 0; $index < 2; $index++) {
            $value = $index === 0 ? $_GET['loop'] : $plugin;
            if (trim($value) === 'loop-target') {
                $result[] = 'loop';
            }
        }
    }
    // OPcache gives the result of strrev() the slot that held the cleaned input.
    if (isset($_GET['reuse'])) {
        if (trim($_GET['reuse']) === 'reuse-target') {
            $result[] = 'reuse';
        }
        if (strrev((string) getmypid()) === 'plugin-target') {
            $result[] = 'plugin';
        }
    }
    // One character of a string is not a request parameter.
    if (isset($_GET['offset'])) {
        $offset = trim($_GET['offset']);
        $data = ['id' => getmypid()];
        $data['cell'] = trim($_GET['offset']);
        if ($offset[0] === '/' || $data['cell'][0] === '/') {
            $result[] = 'offset';
        }
    }
    return $result;
}

echo json_encode(hookphuzz_sanitized_fixture());
