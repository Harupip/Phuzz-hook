<?php
/**
 * Plugin Name: HookPhuzz Function Guard Plugin
 * Description: Generic AJAX fixture; each callback checks one input with a string/array/regex function before reading a later parameter.
 * Version: 1.0.0
 */

namespace Hfg\Guard {
    function contains_namespaced(): void
    {
        $guard = isset($_POST['guard_contains_ns']) ? sanitize_text_field(wp_unslash($_POST['guard_contains_ns'])) : '';
        if (strpos($guard, 'hfg_marker_') === false) {
            wp_send_json_error(['case' => 'contains_ns', 'blocked' => true]);
            return;
        }
        $after = isset($_POST['after_contains_ns']) ? sanitize_text_field(wp_unslash($_POST['after_contains_ns'])) : '';
        wp_send_json_success(['case' => 'contains_ns', 'after' => $after]);
    }
}

namespace {
    function hfg_post(string $key): string
    {
        return isset($_POST[$key]) ? sanitize_text_field(wp_unslash($_POST[$key])) : '';
    }

    function hfg_done(string $case): void
    {
        wp_send_json_success(['case' => $case, 'after' => hfg_post('after_' . $case)]);
    }

    function hfg_block(string $case): void
    {
        wp_send_json_error(['case' => $case, 'blocked' => true]);
    }

    function hfg_starts(): void
    {
        $guard = hfg_post('guard_starts');
        if (!str_starts_with($guard, 'hfg_pre_')) {
            hfg_block('starts');
            return;
        }
        hfg_done('starts');
    }

    function hfg_stristr(): void
    {
        $guard = hfg_post('guard_stristr');
        if (!stristr($guard, 'HFG_Token')) {
            hfg_block('stristr');
            return;
        }
        hfg_done('stristr');
    }

    function hfg_inarray_var(): void
    {
        $allowed = ['hfg_alpha', 'hfg_beta', 'hfg_gamma'];
        $guard = hfg_post('guard_inarray_var');
        if (!in_array($guard, $allowed)) {
            hfg_block('inarray_var');
            return;
        }
        hfg_done('inarray_var');
    }

    function hfg_inarray_const(): void
    {
        $guard = hfg_post('guard_inarray_const');
        if (!in_array($guard, ['hfg_one', 'hfg_two'])) {
            hfg_block('inarray_const');
            return;
        }
        hfg_done('inarray_const');
    }

    function hfg_inarray_strict(): void
    {
        $guard = hfg_post('guard_inarray_strict');
        if (!in_array($guard, ['hfg_s1', 'hfg_s2'], true)) {
            hfg_block('inarray_strict');
            return;
        }
        hfg_done('inarray_strict');
    }

    function hfg_regex_match(): void
    {
        $guard = hfg_post('guard_regex_match');
        if (!preg_match('/^hfg-\d+$/', $guard)) {
            hfg_block('regex_match');
            return;
        }
        hfg_done('regex_match');
    }

    function hfg_regex_nomatch(): void
    {
        $guard = hfg_post('guard_regex_nomatch');
        if (preg_match('/^(admin|root)$/', $guard)) {
            hfg_block('regex_nomatch');
            return;
        }
        hfg_done('regex_nomatch');
    }

    function hfg_regex_unsupported(): void
    {
        $guard = hfg_post('guard_regex_unsupported');
        if (!preg_match('/\bhfg\b/', $guard)) {
            hfg_block('regex_unsupported');
            return;
        }
        hfg_done('regex_unsupported');
    }

    $hfg_callbacks = [
        'hfg_contains_ns' => 'Hfg\Guard\contains_namespaced',
        'hfg_starts' => 'hfg_starts',
        'hfg_stristr' => 'hfg_stristr',
        'hfg_inarray_var' => 'hfg_inarray_var',
        'hfg_inarray_const' => 'hfg_inarray_const',
        'hfg_inarray_strict' => 'hfg_inarray_strict',
        'hfg_regex_match' => 'hfg_regex_match',
        'hfg_regex_nomatch' => 'hfg_regex_nomatch',
        'hfg_regex_unsupported' => 'hfg_regex_unsupported',
    ];
    foreach ($hfg_callbacks as $hfg_action => $hfg_callback) {
        add_action('wp_ajax_' . $hfg_action, $hfg_callback);
        add_action('wp_ajax_nopriv_' . $hfg_action, $hfg_callback);
    }
}
