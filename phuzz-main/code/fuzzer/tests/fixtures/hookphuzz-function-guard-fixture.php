<?php

function hookphuzz_function_guard_allowlist(): array
{
    // A runtime value keeps OPcache from folding in_array() on this list into ZEND_IN_ARRAY.
    return explode(',', 'alpha,beta' . (string) getenv('HOOKPHUZZ_FUNCTION_GUARD_EXTRA'));
}

function hookphuzz_function_guard_fixture(): array
{
    $result = [];
    if (isset($_GET['file'])) {
        $file = (string) $_GET['file'];
        $result[] = strpos($file, 'log_') === false ? 'contains_blocked' : 'contains_passed';
    }
    if (isset($_GET['mode'])) {
        $allowed = hookphuzz_function_guard_allowlist();
        $result[] = in_array(trim((string) $_GET['mode']), $allowed) ? 'allowlist_passed' : 'allowlist_blocked';
    }
    if (isset($_GET['choice'])) {
        $choice = (string) $_GET['choice'];
        $result[] = in_array($choice, ['x', 'y'], true) ? 'constant_allowlist_passed' : 'constant_allowlist_blocked';
    }
    if (isset($_GET['report'])) {
        $result[] = preg_match('/^report-\d+\.csv$/', (string) $_GET['report'])
            ? 'regex_match_passed' : 'regex_match_blocked';
    }
    if (isset($_GET['slug'])) {
        $slug = (string) $_GET['slug'];
        $result[] = preg_match('/^fu/', $slug) ? 'regex_reject_blocked' : 'regex_reject_passed';
    }
    if (isset($_GET['a'], $_GET['b'])) {
        $result[] = str_starts_with(trim((string) $_GET['a']), 'pre_') ? 'ambiguous_passed' : 'ambiguous_blocked';
    }
    return $result;
}

// The CLI harness only fills $_GET; tests pass POST fields under "__post".
if (isset($_GET['__post'])) {
    $_POST = (array) $_GET['__post'];
    unset($_GET['__post']);
}

// The first calls happen outside the target callback, as during WordPress bootstrap.
$hookphuzz_pre = (string) ($_GET['file'] ?? $_GET['mode'] ?? 'fuzz');
$GLOBALS['hookphuzz_pre_guards'] = [strpos($hookphuzz_pre, 'log_'),  // hookphuzz_pre_guard
    in_array($hookphuzz_pre, hookphuzz_function_guard_allowlist()),  // hookphuzz_pre_guard
    preg_match('/^fu/', $hookphuzz_pre)];  // hookphuzz_pre_guard

echo json_encode(hookphuzz_function_guard_fixture());
