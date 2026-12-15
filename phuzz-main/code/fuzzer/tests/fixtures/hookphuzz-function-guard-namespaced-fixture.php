<?php

namespace HP;

// Unqualified calls in a namespace compile to INIT_NS_FCALL_BY_NAME/DO_FCALL_BY_NAME, even with OPcache.
// Their results reuse temporaries that earlier held request input.
function hookphuzz_function_guard_ns_fixture(): array
{
    $result = [];
    if (isset($_GET['a'], $_GET['b'])) {
        $result[] = str_starts_with(trim((string) $_GET['a']), 'pre_') ? 'ambiguous_passed' : 'ambiguous_blocked';
    }
    if (isset($_GET['mode'])) {
        $result[] = in_array(strtolower((string) $_GET['mode']),
            explode(',', 'alpha,beta' . (string) getenv('HOOKPHUZZ_FUNCTION_GUARD_EXTRA')))
            ? 'allowlist_passed' : 'allowlist_blocked';
    }
    return $result;
}
