<?php
/* Find how each HTTP callback of one plugin ZIP reads request input. Only tokenises the source, never runs it.
 * Used by 2026-12-29-dpd-callbacks.py: php 2026-12-29-dpd-callbacks.php <zip> <runtime-callbacks.json> <out.json>
 */
ini_set('memory_limit', '2G');
error_reporting(E_ALL & ~E_DEPRECATED);
const SUPER = ['$_GET' => 'GET', '$_POST' => 'POST', '$_REQUEST' => 'REQUEST', '$_COOKIE' => 'COOKIE', '$_FILES' => 'FILES'];
const COPY = ['wp_unslash', 'stripslashes_deep', 'array_map', 'array_filter', 'array_merge', 'wp_parse_args', 'map_deep'];
const REST_ARRAYS = ['get_params', 'get_json_params', 'get_body_params', 'get_query_params'];
const COMPARE = [T_IS_EQUAL, T_IS_NOT_EQUAL, T_IS_IDENTICAL, T_IS_NOT_IDENTICAL];
const CASTS = [T_INT_CAST, T_STRING_CAST, T_ARRAY_CAST, T_BOOL_CAST, T_DOUBLE_CAST, T_OBJECT_CAST];
const MAX_DEPTH = 2;

// Tokens per file, functions, classes (key: namespace\\name), method name => ids, namespace per file, short class name => keys, imports per file.
$T = $FN = $CLS = $BY_NAME = $NS = $SHORT = $USE = [];

function toks($src) {
    $out = []; $line = 1;
    foreach (@token_get_all($src) as $t) {
        if (is_array($t)) {
            $line = $t[2];
            if (!in_array($t[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_INLINE_HTML, T_OPEN_TAG], true)) $out[] = [$t[0], $t[1], $line];
            $line += substr_count($t[1], "\n");
        } else $out[] = [null, $t, $line];
    }
    return $out;
}
function opens($t) { return in_array($t[1], ['(', '[', '{'], true) && $t[0] === null || in_array($t[0], [T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES], true); }
function closes($t) { return $t[0] === null && in_array($t[1], [')', ']', '}'], true); }
function match_close($tk, $i) {
    for ($d = 0, $n = count($tk); $i < $n; $i++) {
        if (opens($tk[$i])) $d++; elseif (closes($tk[$i]) && --$d === 0) return $i;
    }
    return $n - 1;
}
function text($tk, $a, $b) { $s = ''; for (; $a < $b; $a++) $s .= $tk[$a][1]; return $s; }
function str_of($t) { return $t[0] === T_CONSTANT_ENCAPSED_STRING ? preg_replace('/\\\\([\\\\\'"])/', '$1', substr($t[1], 1, -1)) : null; }
/* Top-level argument ranges between an opening bracket and its close. */
function args($tk, $open) {
    $end = match_close($tk, $open); $out = []; $s = $open + 1;
    for ($i = $s, $d = 0; $i <= $end; $i++) {
        if ($i === $end || ($d === 0 && $tk[$i][1] === ',')) { if ($i > $s) $out[] = [$s, $i]; $s = $i + 1; continue; }
        if (opens($tk[$i])) $d++; elseif (closes($tk[$i])) $d--;
    }
    return $out;
}
/* Class key for a name written in file $f. Plugins reuse short names (Api, Controller) across namespaces. */
function cls($f, $name) {
    global $CLS, $NS, $SHORT, $USE;
    $name = strtolower(ltrim($name, '\\')); $short = ltrim(strrchr("\\$name", '\\'), '\\');
    foreach ([$name, $USE[$f][$short] ?? '', ($NS[$f] ?? '') . '\\' . $short] as $k) if ($k !== '' && isset($CLS[$k])) return $k;
    return count($SHORT[$short] ?? []) === 1 ? $SHORT[$short][0] : null;
}
function index_file($f) {
    global $T, $FN, $CLS, $BY_NAME, $NS, $SHORT, $USE;
    $tk = $T[$f]; $class = null; $class_end = -1;
    for ($i = 0, $n = count($tk); $i < $n; $i++) {
        if ($i > $class_end) $class = null;
        [$id, $s, $line] = $tk[$i];
        if ($id === T_NAMESPACE && ($tk[$i + 1][0] ?? 0) === T_STRING) for ($NS[$f] = '', $j = $i + 1; !in_array($tk[$j][1], [';', '{'], true); $j++) $NS[$f] .= strtolower($tk[$j][1]);
        if ($id === T_USE && $class === null && in_array($tk[$i + 1][0] ?? 0, [T_STRING, T_NS_SEPARATOR], true)) {
            for ($full = '', $as = null, $j = $i + 1; $j < $n && in_array($tk[$j][0], [T_STRING, T_NS_SEPARATOR, T_AS], true); $j++) { if ($tk[$j][0] === T_AS) { $as = strtolower($tk[$j + 1][1]); break; } $full .= strtolower($tk[$j][1]); }
            $full = ltrim($full, '\\'); $USE[$f][$as ?? ltrim(strrchr("\\$full", '\\'), '\\')] = $full;
        }
        if (($id === T_CLASS || $id === T_TRAIT) && ($tk[$i + 1][0] ?? 0) === T_STRING && ($tk[$i - 1][0] ?? 0) !== T_DOUBLE_COLON) {
            $label = $tk[$i + 1][1]; $class = (isset($NS[$f]) ? $NS[$f] . '\\' : '') . strtolower($label); $parent = null;
            for ($j = $i; $j < $n && $tk[$j][1] !== '{'; $j++) if ($tk[$j][0] === T_EXTENDS) {
                for ($k = $j + 1; in_array($tk[$k][0], [T_STRING, T_NS_SEPARATOR], true); $k++) $parent .= $tk[$k][1];
            }
            $class_end = match_close($tk, $j); $strings = [];
            for ($k = $j; $k < $class_end; $k++) if (($tk[$k + 1][1] ?? '') === '=' && in_array($tk[$k][0], [T_VARIABLE, T_STRING], true)
                && in_array($tk[$k - 1][0], [T_PUBLIC, T_PROTECTED, T_PRIVATE, T_VAR, T_STATIC, T_CONST, T_OBJECT_OPERATOR], true) && ($v = str_of($tk[$k + 2])) !== null) $strings[ltrim($tk[$k][1], '$')] = $strings[ltrim($tk[$k][1], '$')] ?? $v;
            if (!isset($CLS[$class])) $SHORT[strtolower($label)][] = $class;
            $CLS[$class] = ['f' => $f, 'parent' => $parent, 'uses' => [], 'label' => $label, 'str' => $strings, 'm' => $CLS[$class]['m'] ?? []];
            $i = $j; continue;
        }
        if ($id === T_USE && $class !== null && ($tk[$i - 1][1] === '{' || $tk[$i - 1][1] === ';' || $tk[$i - 1][1] === '}')) {
            for ($j = $i + 1; $j < $n && !in_array($tk[$j][1], [';', '{'], true); $j++) if ($tk[$j][0] === T_STRING) $CLS[$class]['uses'][] = $tk[$j][1];
        }
        if ($id !== T_FUNCTION) continue;
        $j = $i + 1; if ($tk[$j][1] === '&') $j++;
        if (($tk[$j + 1][1] ?? '') !== '(' || $tk[$j][1] === '(') continue;
        $name = $tk[$j][1];
        $fn = make_fn($f, $j + 1, $name, $class, $line);
        if ($fn === null) continue;
        $key = ($class === null ? '' : $class) . '::' . strtolower($name);
        $FN[$key] = $FN[$key] ?? $fn;
        if ($class !== null) { $CLS[$class]['m'][strtolower($name)] = $key; $BY_NAME[strtolower($name)][] = $key; }
    }
}
function make_fn($f, $paren, $name, $class, $line) {
    global $T, $CLS; $tk = $T[$f]; $params = [];
    foreach (args($tk, $paren) as [$a, $b]) {
        for ($v = null, $type = '', $k = $a; $k < $b; $k++) { if ($tk[$k][0] === T_VARIABLE) { $v = $tk[$k][1]; break; } $type .= $tk[$k][1]; }
        $params[] = [$v, stripos($type, 'WP_REST_Request') !== false];
    }
    $n = count($tk);
    for ($i = match_close($tk, $paren) + 1; $i < $n && $tk[$i][1] !== '{'; $i++) if ($tk[$i][1] === ';') return null;
    if ($i >= $n) return null;
    return ['f' => $f, 'name' => $name, 'class' => $class, 'line' => $line, 'params' => $params, 's' => $i + 1, 'e' => match_close($tk, $i)];
}
function find_method($class, $m, $loose = false) {
    global $CLS, $BY_NAME; $m = strtolower($m); $seen = [];
    for ($c = $class; $c !== null && isset($CLS[$c]) && !isset($seen[$c]); $c = $CLS[$c]['parent'] === null ? null : cls($CLS[$c]['f'], $CLS[$c]['parent'])) {
        $seen[$c] = 1;
        if (isset($CLS[$c]['m'][$m])) return $CLS[$c]['m'][$m];
        foreach ($CLS[$c]['uses'] as $u) if (($u = cls($CLS[$c]['f'], $u)) !== null && isset($CLS[$u]['m'][$m])) return $CLS[$u]['m'][$m];
    }
    return $loose && count($BY_NAME[$m] ?? []) === 1 ? $BY_NAME[$m][0] : null;
}
/* Properties a class fills with a whole request array, often in init() and not in the callback: $this->post = $_POST. */
function request_props($f) {
    global $T, $FN; $tk = $T[$f]; $out = [];
    foreach ($FN as $x) if ($x['f'] === $f && $x['class'] !== null) for ($i = $x['s']; $i < $x['e']; $i++) {
        if ($tk[$i][1] !== '$this' || $tk[$i + 1][0] !== T_OBJECT_OPERATOR || ($tk[$i + 3][1] ?? '') !== '=') continue;
        for ($j = $i + 4; $tk[$j][1] === '$this' && ($tk[$j + 3][1] ?? '') === '='; $j += 4);
        while (in_array($tk[$j][1], COPY, true) && $tk[$j + 1][1] === '(') $j += 2;
        if (isset(SUPER[$tk[$j][1]]) && in_array($tk[$j + 1][1], [';', ')'], true)) $out[$x['class']]['this->' . $tk[$i + 2][1]] = SUPER[$tk[$j][1]] . ':';
    }
    return $out;
}
function class_prop($class, $var) {
    global $PROPS, $CLS;
    for ($n = 0; $class !== null && $n < 10; $n++) { if (isset($PROPS[$class][$var])) return ['prop', $PROPS[$class][$var]]; $class = $CLS[$class]['parent'] === null ? null : cls($CLS[$class]['f'], $CLS[$class]['parent']); }
    return null;
}
/* Function ids a callback expression names. */
function resolve_cb($f, $a, $b, $class, $loop_names) {
    global $T, $FN; $tk = $T[$f];
    if ($a < $b && $tk[$a][0] === T_STATIC) $a++;
    if ($a >= $b) return [];
    if ($tk[$a][0] === T_FUNCTION) {
        $p = $a + 1; if ($tk[$p][1] === '&') $p++;
        $fn = make_fn($f, $p, '{closure}', $class, $tk[$a][2]);
        if ($fn === null) return [];
        $id = "closure:$f:{$tk[$a][2]}"; $FN[$id] = $fn; return [$id];
    }
    if (($s = str_of($tk[$a])) !== null && $b === $a + 1) {
        if (strpos($s, '::')) { [$c, $m] = explode('::', $s, 2); return array_filter([find_method(cls($f, $c), $m)]); }
        $k = '::' . strtolower(ltrim(strrchr("\\$s", '\\'), '\\')); return isset($FN[$k]) ? [$k] : [];
    }
    if ($tk[$a][0] === T_ARRAY) $a++;
    if ($tk[$a][1] !== '[' && $tk[$a][1] !== '(') return [];
    $x = args($tk, $a); if (count($x) !== 2) return [];
    $c = null; [$p, $q] = $x[0]; $first = $tk[$p];
    if ($first[1] === '$this' && $q === $p + 1 || in_array($first[1], ['__CLASS__', 'self', 'static'], true)) $c = $class;
    elseif (($s = str_of($first)) !== null) $c = cls($f, $s);
    else { for ($s = '', $k = $p; $k < $q && $tk[$k][1] !== '(' && $tk[$k][0] !== T_DOUBLE_COLON; $k++) if (in_array($tk[$k][0], [T_STRING, T_NS_SEPARATOR], true)) $s .= $tk[$k][1]; if ($s !== '') $c = cls($f, $s); }
    [$p, $q] = $x[1];
    if (($m = str_of($tk[$p])) !== null && $q === $p + 1) return array_filter([find_method($c, $m, true)]);
    $out = [];
    foreach ($loop_names as $m) if ($k = find_method($c, $m)) $out[$m] = $k;
    return $out;
}
function registrations($f) {
    global $T, $FN; static $by_file = null; $tk = $T[$f]; $out = [];
    if ($by_file === null) foreach ($FN as $x) $by_file[$x['f']][] = $x;
    $owners = $by_file[$f] ?? [];
    for ($i = 0, $n = count($tk); $i < $n; $i++) {
        $name = strtolower($tk[$i][1]);
        if ($tk[$i][0] !== T_STRING || ($tk[$i + 1][1] ?? '') !== '(' || !in_array($name, ['add_action', 'add_filter', 'register_rest_route'], true)
            || ($tk[$i - 1][0] ?? 0) === T_FUNCTION) continue;
        $x = args($tk, $i + 1); if (count($x) < 2) continue;
        $class = null; $range = [0, $n];
        foreach ($owners as $o) if ($o['s'] <= $i && $i < $o['e']) { $class = $o['class']; $range = [$o['s'], $o['e']]; }
        $label = function ($r) use ($tk, $class) {
            global $CLS;
            for ($s = '', $k = $r[0]; $k < $r[1]; $k++) {
                $c = str_of($tk[$k]);
                if (in_array($tk[$k][1], ['$this', 'self', 'static'], true) && in_array($tk[$k + 1][0], [T_OBJECT_OPERATOR, T_DOUBLE_COLON], true)) {   // $this->namespace, self::BASE
                    for ($o = $class; $o !== null && $c === null; $o = ($CLS[$o]['parent'] ?? null) === null ? null : cls($CLS[$o]['f'], $CLS[$o]['parent'])) $c = $CLS[$o]['str'][ltrim($tk[$k + 2][1], '$')] ?? null;
                    if ($c !== null) $k += 2;
                }
                if ($c !== null) $s .= $c; elseif ($tk[$k][0] === T_ENCAPSED_AND_WHITESPACE) $s .= $tk[$k][1]; elseif (substr($s, -5) !== '{…}' && !in_array($tk[$k][1], ['.', '"'], true)) $s .= '{…}'; }
            return $s;
        };
        if ($name === 'register_rest_route') {
            if (count($x) < 3) continue;
            $route = 'rest_route:' . trim($label($x[0]), '/') . '/' . ltrim($label($x[1]), '/');
            for ($k = $x[2][0]; $k < $x[2][1]; $k++) if (str_of($tk[$k]) === 'callback' && ($tk[$k + 1][0] ?? 0) === T_DOUBLE_ARROW) {
                for ($d = 0, $e = $k + 2; $e < $x[2][1]; $e++) { if (opens($tk[$e])) $d++; elseif (closes($tk[$e]) && --$d < 0) break; if ($d === 0 && $tk[$e][1] === ',') break; }
                foreach (resolve_cb($f, $k + 2, $e, $class, []) as $id) $out[] = [$route, $id, true];
            }
            continue;
        }
        $hook = $label($x[0]);
        if (!preg_match('/^(wp_ajax_|admin_post_|login_form_|admin_action_)/', $hook)) continue;
        $names = [];
        if (strpos($hook, '{…}') !== false) for ($k = $range[0]; $k < $range[1]; $k++) if (($s = str_of($tk[$k])) !== null && preg_match('/^\w+$/', $s)) $names[] = $s;
        foreach (resolve_cb($f, $x[1][0], $x[1][1], $class, $names) as $m => $id) $out[] = [is_string($m) ? str_replace('{…}', $m, $hook) : $hook, $id, false];
    }
    return $out;
}

class Scan {
    public $hits = []; private $seen = []; private $prop = [];
    function hit($type, $c, $i, $key) {
        global $T; $line = $T[$c['fn']['f']][$i][2];
        $root = preg_replace('/^.*?:|\[.*$| == .*$|: .*$/', '', $key);
        if (preg_match('/nonce/i', $root) || in_array($root, ['action', 'security'], true)) return;
        $this->hits["$type|{$c['fn']['f']}|$line|$key"] = ['type' => $type, 'file' => $c['fn']['f'], 'line' => $line, 'key' => $key, 'via' => $c['via']];
    }
    /* $given: parameter index => mark handed over by the caller; a mark is [kind, "SRC:path"]. */
    function run($id, $given, $via, $depth) {
        global $FN, $T, $NS;
        $sig = $id . json_encode($given); if (isset($this->seen[$sig])) return; $this->seen[$sig] = 1;
        $fn = $FN[$id]; $tk = $T[$fn['f']]; $c = ['fn' => $fn, 'via' => $via]; $ns = isset($NS[$fn['f']]);
        $arr = $val = $req = $pend = $stack = [];
        foreach ($fn['params'] as $k => [$v, $is_req]) {
            if ($v === null) continue;
            if ($is_req || ($given[$k][0] ?? '') === 'req') $req[$v] = 1;
            elseif (isset($given[$k])) { if ($given[$k][0] === 'val') $val[$v] = $given[$k][1]; else $arr[$v] = $given[$k]; }
        }
        $join = function ($base, $keys) { foreach ($keys as $k) $base .= substr($base, -1) === ':' ? $k : "[$k]"; return $base; };
        for ($i = $fn['s']; $i < $fn['e']; $i++) {
            while ($pend && end($pend)['end'] <= $i) {
                $p = array_pop($pend); $v = $p['var'];
                if ($v[0] === '$') { unset($arr[$v], $val[$v]); if ($p['arr']) $arr[$v] = $p['arr']; if ($p['val']) $val[$v] = $p['val']; }
                elseif ($p['arr']) { $this->prop[$v] = ['prop', $p['arr'][1]]; }
            }
            [$tid, $s] = $tk[$i]; $prev = $tk[$i - 1]; $next = $tk[$i + 1] ?? [null, '', 0];
            if ($s === '(' && $tid === null) {
                $e = ['c' => strtolower($prev[1]), 'open' => $i, 'arg' => 0, 'fn' => null, 'given' => []];
                if ($prev[0] === T_STRING) {
                    $q = $tk[$i - 2] ?? [null, '', 0]; $r = $tk[$i - 3] ?? [null, '', 0];
                    if ($q[0] === T_OBJECT_OPERATOR) { $e['fn'] = $r[1] === '$this' ? find_method($fn['class'], $prev[1]) : null; $e['method'] = 1; }
                    elseif ($q[0] === T_DOUBLE_COLON) $e['fn'] = find_method(in_array(strtolower($r[1]), ['self', 'static', 'parent'], true) ? $fn['class'] : cls($fn['f'], $r[1]), $prev[1]);
                    elseif ($q[0] !== T_NEW && $q[0] !== T_FUNCTION && isset($FN['::' . $e['c']])) $e['fn'] = '::' . $e['c'];
                    if (empty($e['method'])) $this->native($c, $i, $e['c'], $stack);
                }
                $stack[] = $e; continue;
            }
            if ($s === '[' && $tid === null) { $stack[] = ['c' => '[', 'open' => $i, 'arg' => 0, 'fn' => null, 'given' => []]; continue; }
            if ($tid === null && ($s === ')' || $s === ']')) {
                $e = array_pop($stack);
                if ($e && $e['fn'] !== null && $depth < MAX_DEPTH) $this->run($e['fn'], $e['given'], ltrim($via . ' > ' . $FN[$e['fn']]['name'], ' >'), $depth + 1);
                continue;
            }
            if ($s === ',' && $stack) { $stack[count($stack) - 1]['arg']++; continue; }
            if ($tid !== T_VARIABLE) continue;

            $var = $s; $j = $i + 1;
            if ($s === '$this' && $next[0] === T_OBJECT_OPERATOR && ($tk[$i + 2][0] ?? 0) === T_STRING && ($tk[$i + 3][1] ?? '') !== '(') { $var = 'this->' . $tk[$i + 2][1]; $j = $i + 3; }
            if (($tk[$j][1] ?? '') === '=') {
                for ($d = 0, $e = $j + 1; $e < $fn['e']; $e++) { if (opens($tk[$e])) $d++; elseif (closes($tk[$e]) && --$d < 0) break; if ($d === 0 && in_array($tk[$e][1], [';', ','], true)) break; }
                if (isset(SUPER[$var])) continue;
                $pend[] = ['var' => $var, 'end' => $e, 'arr' => null, 'val' => null, 'depth' => count($stack)]; $i = $j; continue;
            }
            $callees = []; $outer = null;               // plain function calls wrapped around this operand
            $base = $pend ? end($pend)['depth'] : 0;
            for ($k = count($stack) - 1; $k >= $base; $k--) $callees[] = $stack[$k]['c'];
            $top = $stack ? end($stack) : ['c' => '', 'arg' => 0, 'open' => $i, 'fn' => null];

            if (isset($req[$var])) { $this->rest($c, $tk, $i, $j, $top, $pend, $callees, $stack); continue; }
            $mark = isset(SUPER[$var]) ? ['direct', SUPER[$var] . ':'] : ($arr[$var] ?? $this->prop[$var] ?? ($var[0] === 't' ? class_prop($fn['class'], $var) : null));
            if ($mark === null) {
                if (isset($val[$var]) && $tk[$j][1] !== '[' && $tk[$j][0] !== T_OBJECT_OPERATOR) {
                    $this->compare($c, $tk, $i, $j, $stack, $val[$var], $ns);
                    if ($pend && self::soft($callees)) $pend[count($pend) - 1]['val'] = $val[$var];
                    if ($stack && $top['fn'] !== null) $stack[count($stack) - 1]['given'][$top['arg']] = ['val', $val[$var]];
                }
                continue;
            }
            $keys = [];
            while (($tk[$j][1] ?? '') === '[' && $tk[$j][0] === null) {
                $close = match_close($tk, $j); $lit = $close === $j + 2 ? (str_of($tk[$j + 1]) ?? ($tk[$j + 1][0] === T_LNUMBER ? $tk[$j + 1][1] : null)) : null;
                $keys[] = $lit ?? '{' . text($tk, $j + 1, $close) . '}'; $j = $close + 1;
            }
            $kind = $mark[0]; $path = $join($mark[1], $keys); $after = $tk[$j] ?? [null, '', 0]; $src = strstr($path, ':', true);
            $rest = $src === 'REST';
            $guard = in_array($top['c'], ['isset', 'empty'], true);
            $is_ake = in_array($top['c'], ['array_key_exists', 'key_exists'], true) && $top['arg'] === 1;
            $each = $top['c'] === 'foreach' && $after[0] === T_AS;
            $list = $prev[1] === '=' && (($tk[$i - 2][1] ?? '') === ']' || ($tk[$i - 2][1] ?? '') === ')') && $this->is_list($tk, $i - 2);
            if ($is_ake) { [$a, $b] = args($tk, $top['open'])[0]; $k = $b === $a + 1 ? str_of($tk[$a]) : null; $this->hit('ARRAY_KEY_EXISTS', $c, $i, $join($path, [$k ?? '{' . text($tk, $a, $b) . '}'])); }
            if ($list) $this->hit('FETCH_LIST_R', $c, $i, $path);
            if ($each) {
                $this->hit($keys ? 'FOREACH_KEY' : ($rest ? 'REST_ARRAY' : 'FOREACH_ALL'), $c, $i, $path);
                for ($k = $j + 1, $item = null; $tk[$k][1] !== ')'; $k++) if ($tk[$k][0] === T_VARIABLE) $item = $tk[$k][1];
                if ($item && !$rest) { unset($val[$item]); $arr[$item] = ['sub', $join($path, ['*'])]; }
                continue;
            }
            if ($is_ake || $list) continue;
            $write = in_array($after[0], [T_PLUS_EQUAL, T_MINUS_EQUAL, T_CONCAT_EQUAL, T_INC, T_DEC], true) || $after[1] === '=' || $prev[0] === T_INC || $prev[0] === T_DEC;
            if (!$keys) {
                if ($guard) { if ($kind === 'direct') $this->hit('ISSET_VAR', $c, $i, "\$_$src"); continue; }
                if ($write) continue;
                $whole = in_array($prev[1], ['(', ',', '=', '?', ':'], true) || in_array($prev[0], array_merge(CASTS, [T_RETURN]), true);
                if (!$whole) continue;
                if ($kind === 'direct' && $callees) $this->hit('WHOLE_ARRAY_ARG', $c, $i, "\$_$src -> {$callees[0]}()");
                $copied = $callees && !array_diff($callees, COPY);
                $new = [$rest ? 'rest' : ($kind === 'sub' ? 'sub' : ($copied || $kind === 'copy' ? 'copy' : 'alias')), $path];
                if ($pend && (!$callees || $copied)) $pend[count($pend) - 1]['arr'] = $new;
                // helper( $_POST ) and helper( wp_unslash( $_POST ) )
                for ($k = count($stack) - 1; $k >= 0 && in_array($stack[$k]['c'], COPY, true); $k--);
                if ($k >= 0 && $stack[$k]['fn'] !== null) $stack[$k]['given'][$stack[$k]['arg']] = [$rest ? 'rest' : ($kind === 'sub' ? 'sub' : 'param'), $path];
                continue;
            }
            if ($write) { if ($kind === 'direct') $this->hit('WRITE', $c, $i, $path); continue; }
            if ($top['c'] === 'unset') continue;
            $op = $guard ? 'ISSET' : ($after[0] === T_COALESCE ? 'COALESCE' : 'READ');
            if ($rest) $this->hit($op === 'READ' ? 'REST_ARRAY' : 'REST_ARRAY_GUARD', $c, $i, $path);
            else {
                $this->hit(($kind === 'direct' ? '' : strtoupper($kind) . '_') . $op, $c, $i, $path);
                if (in_array($src, ['REQUEST', 'COOKIE', 'FILES'], true)) $this->hit("SRC_$src", $c, $i, $path);
                if (preg_match('/\{.*[$].*\}/', $path)) $this->hit('DYNAMIC_KEY', $c, $i, $path);
                elseif (count($keys) > 1 && $src !== 'FILES') $this->hit('NESTED', $c, $i, $path);
            }
            if ($op === 'ISSET') continue;
            if (in_array($prev[0], CASTS, true)) $this->hit('CAST', $c, $i, $path);
            if ($via !== '' && !$rest) { for ($k = $i - 1; $k > $fn['s'] && !in_array($tk[$k][1], [';', '{', '}'], true); $k--) if ($tk[$k][0] === T_RETURN) { $this->hit('RETURN', $c, $i, $path); break; } }
            if (in_array('json_decode', $callees, true)) $this->hit('JSON_DECODE', $c, $i, $path);
            if (array_intersect(['parse_str', 'wp_parse_str'], $callees)) $this->hit('PARSE_STR', $c, $i, $path);
            $this->compare($c, $tk, $i, $j, $stack, $path, $ns);
            if ($pend) {
                if (self::soft($callees)) $pend[count($pend) - 1]['val'] = $path;
                if (!$rest && $src !== 'FILES' && !array_diff($callees, array_merge(COPY, ['']))) $pend[count($pend) - 1]['arr'] = ['sub', $path];
            }
            for ($k = count($stack) - 1; $k >= 0 && self::soft([$stack[$k]['c']]) && $stack[$k]['fn'] === null; $k--);
            if ($k >= 0 && $stack[$k]['fn'] !== null) $stack[$k]['given'][$stack[$k]['arg']] = $rest ? ['val', $path] : [array_diff(array_column(array_slice($stack, $k + 1), 'c'), COPY) ? 'val' : 'sub', $path];
        }
    }
    /* Wrappers that keep the value comparable: sanitizers, casts, grouping parentheses. */
    static function soft($callees) {
        foreach ($callees as $f) if (!in_array($f, COPY, true) && !preg_match('/^(|=|\?|:|&&|\|\||!|\(|sanitize_\w+|esc_\w+|trim|strtolower|strtoupper|strval|intval|absint|floatval|stripslashes|urldecode|rawurldecode|strip_tags|wp_strip_all_tags|wp_kses(_post)?|htmlspecialchars|filter_var|addslashes)$/', $f)) return false;
        return true;
    }
    private function is_list($tk, $close) {
        for ($d = 0, $k = $close; $k > 0; $k--) { if (closes($tk[$k])) $d++; elseif (opens($tk[$k]) && --$d === 0) break; }
        $p = $tk[$k - 1] ?? [null, ';', 0];
        return $p[0] === T_LIST || ($tk[$k][1] === '[' && ($p[0] === null && in_array($p[1], [';', '{', '}'], true)));
    }
    private function compare($c, $tk, $i, $j, $stack, $path, $ns) {
        $lit = function ($t) { return in_array($t[0] ?? 0, [T_CONSTANT_ENCAPSED_STRING, T_LNUMBER], true); };
        for ($k = count($stack) - 1; ; $k--) {
            $before = $tk[$i - 1]; $after = $tk[$j] ?? [null, '', 0];
            if (in_array($after[0], COMPARE, true) && $lit($tk[$j + 1]) || in_array($before[0], COMPARE, true) && $lit($tk[$i - 2])) {
                $v = in_array($after[0], COMPARE, true) ? $tk[$j + 1][1] : $tk[$i - 2][1];
                $this->hit('IS_EQUAL', $c, $i, "$path == $v"); return;
            }
            if ($k < 0) return;
            $e = $stack[$k];
            if ($e['c'] === 'switch') {
                $open = match_close($tk, $e['open']) + 1; $cases = []; $strings = true;
                for ($d = 0, $q = $open, $stop = match_close($tk, $open); $q < $stop; $q++) {
                    if (opens($tk[$q])) $d++; elseif (closes($tk[$q])) $d--;
                    if ($d === 1 && $tk[$q][0] === T_CASE) { $cases[] = $tk[$q + 1][1]; $strings = $strings && $tk[$q + 1][0] === T_CONSTANT_ENCAPSED_STRING; }
                }
                if ($strings && count($cases) > 1) $this->hit('SWITCH_STRING', $c, $i, "$path: " . implode(', ', array_slice($cases, 0, 6)));
                return;
            }
            if ($e['c'] === 'in_array' && $e['arg'] === 0) {
                $x = args($tk, $e['open']);
                if (isset($x[1]) && in_array($tk[$x[1][0]][1], ['[', 'array'], true)) {
                    $all = true; for ($q = $x[1][0] + ($tk[$x[1][0]][1] === 'array' ? 2 : 1); $q < $x[1][1] - 1; $q++) $all = $all && ($tk[$q][1] === ',' || $tk[$q][0] === T_CONSTANT_ENCAPSED_STRING);
                    $plain = !$ns || $tk[$e['open'] - 2][0] === T_NS_SEPARATOR;   // namespaced in_array() compiles to a normal call
                    if ($all) $this->hit($plain ? 'IN_ARRAY' : 'IN_ARRAY_NAMESPACED', $c, $i, "$path: " . text($tk, $x[1][0], $x[1][1]));
                }
                return;
            }
            if (!self::soft([$e['c']]) || $e['fn'] !== null) return;
            $i = $e['open'] - ($tk[$e['open'] - 1][0] === T_STRING ? 1 : 0); $j = match_close($tk, $e['open']) + 1;
        }
    }
    private function native($c, $i, $name, $stack) {
        global $T; $tk = $T[$c['fn']['f']]; $x = args($tk, $i);
        $arg = function ($n) use ($x, $tk) { return isset($x[$n]) ? (str_of($tk[$x[$n][0]]) ?? '{' . text($tk, $x[$n][0], min($x[$n][1], $x[$n][0] + 12)) . '}') : ''; };
        if (($name === 'filter_input' || $name === 'filter_has_var') && !preg_match('/SERVER|ENV/', $arg(0))) $this->hit(strtoupper($name), $c, $i, trim($arg(0), '{}') . ':' . $arg(1));
        elseif ($name === 'filter_input_array') $this->hit('FILTER_INPUT_ARRAY', $c, $i, trim($arg(0), '{}') . ':*');
        elseif ($name === 'getallheaders' || $name === 'apache_request_headers') $this->hit('HEADERS', $c, $i, "$name()");
        elseif ($name === 'file_get_contents' && $arg(0) === 'php://input') $this->hit('RAW_BODY', $c, $i, 'php://input');
    }
    private function rest($c, $tk, $i, $j, $top, &$pend, $callees, &$stack) {
        $n = $tk[$j] ?? [null, '', 0];
        if ($n[0] === T_OBJECT_OPERATOR && ($tk[$j + 2][1] ?? '') === '(') {
            $m = strtolower($tk[$j + 1][1]); $x = args($tk, $j + 2);
            if ($m === 'get_param' || $m === 'has_param') $this->hit(strtoupper($m), $c, $i, 'REST:' . (isset($x[0]) ? str_of($tk[$x[0][0]]) ?? '{' . text($tk, $x[0][0], $x[0][1]) . '}' : ''));
            if ($m === 'get_file_params') $this->hit('SRC_FILES', $c, $i, 'REST:get_file_params()');
            if (in_array($m, REST_ARRAYS, true)) {
                $this->hit(strtoupper($m), $c, $i, "REST:$m()");
                if ($pend && !$callees) $pend[count($pend) - 1]['arr'] = ['rest', 'REST:'];
                if ($stack && $top['fn'] !== null) $stack[count($stack) - 1]['given'][$top['arg']] = ['rest', 'REST:'];
            }
        } elseif ($n[1] === '[') {
            $close = match_close($tk, $j); $k = $close === $j + 2 ? str_of($tk[$j + 1]) : null; $k = 'REST:' . ($k ?? '{' . text($tk, $j + 1, $close) . '}');
            $guard = in_array($top['c'], ['isset', 'empty'], true) || ($tk[$close + 1][0] ?? 0) === T_COALESCE;
            $this->hit($guard ? 'OFFSET_EXISTS' : 'OFFSET_GET', $c, $i, $k);
        } elseif ($stack && $top['fn'] !== null && in_array($n[1], [',', ')'], true)) $stack[count($stack) - 1]['given'][$top['arg']] = ['req', ''];
    }
}

[, $zip_path, $runtime_path, $out_path] = $argv;
$zip = new ZipArchive(); if ($zip->open($zip_path) !== true) { fwrite(STDERR, "cannot open $zip_path\n"); exit(1); }
for ($k = 0; $k < $zip->numFiles; $k++) {
    $name = $zip->getNameIndex($k);
    if (substr($name, -4) !== '.php' || preg_match('~/(tests?|node_modules|languages)/~i', $name)) continue;
    $T[$name] = toks($zip->getFromIndex($k));
}
foreach (array_keys($T) as $f) index_file($f);
$PROPS = [];
foreach (array_keys($T) as $f) if (preg_match('/\$this->\w+=(\$this->\w+=|\w+\()*\$_(GET|POST|REQUEST|COOKIE)[;)]/', text($T[$f], 0, count($T[$f])))) $PROPS += request_props($f);
$cb = [];
foreach (array_keys($T) as $f) foreach (registrations($f) as [$hook, $id, $is_rest]) { $cb[$id]['rest'] = $is_rest || !empty($cb[$id]['rest']); $cb[$id]['hooks'][$hook] = $cb[$id]['hooks'][$hook] ?? 'static'; }
$lost = [];
foreach (json_decode(file_get_contents($runtime_path), true) as $r) {       // callbacks real runs recorded, with dynamic names resolved
    $found = null; $name = strtolower(preg_replace('/^.*(->|::)|\(\)$/', '', $r['repr']));
    foreach ($FN as $id => $x) if ($r['file'] !== '' && $x['line'] === $r['line'] && substr($r['file'], -strlen(strstr($x['f'], '/'))) === strstr($x['f'], '/')) $found = $id;
    if ($found === null) foreach ($FN as $id => $x) if (strtolower($x['name']) === $name && $r['file'] !== '' && substr($r['file'], -strlen(strstr($x['f'], '/'))) === strstr($x['f'], '/')) $found = $id;
    if ($found === null && $r['repr'] === '') foreach ($cb as $id => $info) if (isset($info['hooks'][$r['hook']])) $found = $id;   // some old runs saved only the hook name
    if ($found === null) { $lost[] = $r['hook'] . ' ' . $r['repr']; continue; }
    $cb[$found]['rest'] = !empty($cb[$found]['rest']) || strpos($r['hook'], 'rest_route:') === 0; $cb[$found]['hooks'][$r['hook']] = 'runtime';
}
$out = [];
foreach ($cb as $id => $info) {
    $x = $FN[$id]; $scan = new Scan();
    $scan->run($id, $info['rest'] ? [0 => ['req', '']] : [], '', 0);
    $out[] = ['callback' => ($x['class'] !== null ? $CLS[$x['class']]['label'] . '::' : '') . $x['name'], 'file' => $x['f'], 'line' => $x['line'], 'hooks' => $info['hooks'], 'hits' => array_values($scan->hits)];
}
file_put_contents($out_path, json_encode(['files' => count($T), 'callbacks' => $out, 'lost' => $lost], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE));
