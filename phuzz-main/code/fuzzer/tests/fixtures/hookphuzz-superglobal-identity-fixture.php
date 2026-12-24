<?php

$hpInput = $_GET;
$_GET = $hpInput['get'] ?? [];
$_POST = $hpInput['post'] ?? [];
$_COOKIE = $hpInput['cookie'] ?? [];
$_REQUEST = array_merge($_GET, $_POST); // as wp_magic_quotes() does

function hp_read($d, $key) { return $d[$key]; }
function hp_coalesce($d, $key) { return $d[$key] ?? null; }
function hp_isset($d, $key) { return isset($d[$key]); }
function hp_empty($d) { return empty($d['p_empty']); }
function hp_compare($d) { return $d['p_compare'] === 'pay'; }
function hp_rows($d) { foreach ($d as $row) { if (is_array($row)) { $x = $row['leaf']; } } }
function hp_ref(array &$d) { return $d['p_ref']; }
function hp_local($d, $key) { $value = $d[$key]; return $value; }
function hp_other($a, $b, $plain) { return $plain['no_leaked_frame'] ?? null; }
function hp_fill_stack(...$ints) {}
function hp_blank($d, $a, $b) { return [isset($d[$a]), empty($d[$b])]; }
// Empty, but allocated at run time: a literal [] (also from ?? [] or json_decode) is one shared array.
function hp_runtime_empty() { $d = ['drop' => 1]; unset($d['drop']); return $d; }
// Declared conditionally, so calls to it are by name, as to a callee unknown at compile time.
if (!function_exists('hp_sink_late')) {
    function hp_sink_late($n) { return $n; }
}

class HpHolder
{
    private $data;
    public function run()
    {
        $this->data = $_POST;
        return [$this->data['p_prop'], isset($this->data['p_prop_isset'])];
    }
    public function coalesceThenIsset() { $this->data = $_POST; $a = $this->data['p_same'] ?? ''; return isset($this->data['p_same_isset']); }
    public function getThenIsset() { $this->data = $_POST; $a = $_GET['g_direct']; return isset($this->data['p_after_get']); }
    // $x keeps the mark of its first value: a by-reference write does not pass through a marking opcode.
    private function fill(&$out) { $out = $this->data; }
    public function readAfterMark() { $this->data = $_POST; $x = $_POST['p_mark_read']; $this->fill($x); return $x['p_after_mark_read'] ?? null; }
    public function foreachAfterMark()
    {
        $this->data = $_POST;
        $x = $_POST['p_mark_foreach'];
        $this->fill($x);
        foreach ($x as $row) { if (is_array($row)) { $y = $row['leaf2'] ?? null; } }
    }
    // Nothing clears the result slot of an internal call, so it still holds the mark of the read before it.
    public function issetAfterMark() { $this->data = $_POST; $d = [$this->data]; $a = hp_read($_POST, 'p_mark_isset') . hp_read($_POST, 'p_mark_isset'); return isset(current($d)['p_after_mark_isset']); }

    private static $dflt = ['no_dflt' => 1];
    // OPcache lets both branches write one temporary; the mark of the branch that ran must survive.
    public function coalesceBranch() { return ($_GET['p_co'] ?? self::$dflt)['k_co'] === 'zz'; }
    public function ternaryBranch() { return (isset($_GET['p_te']) ? $_GET['p_te'] : self::$dflt)['k_te']; }
}

// Arrays of the plugin itself, read right after a helper returned input.
class HpConfig
{
    private $cfg = ['no_s3' => 1, 'rows' => [['no_s4' => 1]], 'list' => [['no_s13' => 1]], 'no_s16' => 1];
    const DEFAULTS = ['no_s10' => 1];
    private static $shared = ['no_s6' => 1, 'no_s7' => 1, 'no_s17' => 1];
    public function issetAfterCoalesce() { $v = hp_read($_POST, 'real') ?? ''; return isset($this->cfg['no_s1']); }
    public function issetAfterCompare() { if (hp_read($_POST, 'real') === 'z') { return true; } return isset($this->cfg['no_s2']); }
    public function readAfterCoalesce() { $v = hp_read($_POST, 'real') ?? ''; return $this->cfg['no_s3']; }
    public function foreachAfterCoalesce() { $v = hp_read($_POST, 'real') ?? ''; foreach ($this->cfg['rows'] as $row) { $x = $row['no_s4']; } }
    public function staticIsset() { $v = hp_read($_POST, 'real') ?? ''; return isset(self::$shared['no_s5']); }
    public function staticRead() { $v = hp_read($_POST, 'real') ?? ''; return self::$shared['no_s6']; }
    public function staticCopy() { $v = hp_read($_POST, 'real'); $x = (array) self::$shared; return $x['no_s7']; }
    public function globalsRead() { $v = hp_read($_POST, 'real') ?? ''; return $GLOBALS['hpCfg']['no_s8']; }
    public function globalsIsset() { $v = hp_read($_POST, 'real') ?? ''; return isset($GLOBALS['hpCfg']['no_s9']); }
    public function classConstant() { $v = hp_read($_POST, 'real') ?? ''; return static::DEFAULTS['no_s10']; }
    public function globalConstant() { $v = hp_read($_POST, 'real') ?? ''; return HP_DEFAULTS['no_s11']; }
    public function arrayLiteral() { $v = hp_read($_POST, 'real') ?? ''; return ['no_s12' => $v]['no_s12']; }
    public function destructured() { $list = $this->cfg['list']; $v = hp_read($_POST, 'real') . hp_read($_POST, 'real'); $box = ['a' => $v]; [$box['a']] = $list; return $box['a']['no_s13']; }
    // An unknown callee makes these FETCH_OBJ_FUNC_ARG and FETCH_STATIC_PROP_FUNC_ARG.
    public function propertyArgument() { $v = hp_read($_POST, 'real') ?? ''; hp_sink_late($this->cfg['no_s16']); }
    public function staticArgument() { $v = hp_read($_POST, 'real') ?? ''; hp_sink_late(self::$shared['no_s17']); }
    // array_map's frame leaves opline uninitialised. The stack is filled with integers first, so that a return
    // handler reading that field crashes instead of finding a leftover pointer.
    public function callbacks() { hp_fill_stack(...array_fill(0, 256, 0x41414141)); $this->mapInput(); }
    private function mapInput()
    {
        $d = $_POST;
        array_map(function ($k) use ($d) { return $d[$k]; }, ['real']);
        array_map(function ($k) { return $_POST[$k]; }, ['real']);
    }
}

function hp_positive()
{
    hp_read($_POST, 'p_read');
    hp_coalesce($_POST, 'p_coalesce');
    hp_isset($_POST, 'p_unsent');
    hp_empty($_POST);
    hp_compare($_POST);
    hp_rows($_POST);
    hp_read($_GET, 'g_read');
    hp_read($_COOKIE, 'c_read');
    $holder = new HpHolder();
    $holder->run();
    $holder->coalesceThenIsset();
    $holder->getThenIsset();
    $holder->readAfterMark();
    $holder->issetAfterMark();
    $holder->foreachAfterMark();
    $alias = $_POST;
    $a = isset($alias['p_alias_isset']);
    $_POST['p_added'] = '1';
    hp_read($_POST, 'p_after_write');
    hp_ref($_POST);
    $holder->coalesceBranch();
    $holder->ternaryBranch();
    $box = json_decode('{"v":""}', true);
    foreach ($_GET['p_each'] as $box['v']) { $x = $box['v']; } // the loop value lands in a VAR slot
}

function hp_negative()
{
    $plain = json_decode('{"no_plain":"1"}', true);
    hp_read($plain, 'no_plain');
    hp_isset($plain, 'no_plain');
    $copy = $_POST;
    $copy['no_extra'] = '1';
    hp_coalesce($copy, 'no_modified_copy');
    hp_coalesce([], 'no_empty_literal');
    hp_isset($_GET, 'no_empty_get');
    hp_local($_POST, 'real_helper');
    hp_other(0, 0, $plain); // same frame address and slot as $value above
    $real = $_POST['real'];
    $decoded = json_decode('{"q":"1"}', true);
    $a = isset($decoded['no_stale_isset']);
    hp_blank([], 'no_blank_literal', 'no_blank_literal_empty'); // $_GET and $_COOKIE are literal [] here
    hp_blank(hp_runtime_empty(), 'no_blank_runtime', 'no_blank_runtime_empty');
    $config = new HpConfig();
    $config->issetAfterCoalesce();
    $config->issetAfterCompare();
    $config->readAfterCoalesce();
    $config->foreachAfterCoalesce();
    $config->staticIsset();
    $config->staticRead();
    $config->staticCopy();
    $config->globalsRead();
    $config->globalsIsset();
    $config->classConstant();
    $config->globalConstant();
    $config->arrayLiteral();
    $config->destructured();
    $config->propertyArgument();
    $config->staticArgument();
    $config->callbacks();
}

// As on a GET request: $_POST is an empty array of its own.
function hp_empty_post()
{
    $_POST = hp_runtime_empty();
    hp_blank($_POST, 'p_blank_isset', 'p_blank_empty');
}

function hp_request()
{
    hp_read($_REQUEST, 'r_helper');
    $a = $_REQUEST['r_direct'];
}

function hookphuzz_identity_fixture($case) { $case(); }

$hpCfg = ['no_s8' => 1];
define('HP_DEFAULTS', ['no_s11' => 1]);

// First calls outside the callback: PHP decides here whether a function is observed.
hp_local(['warm' => 1], 'warm');
hp_other(0, 0, ['warm' => 1]);
hookphuzz_identity_fixture($hpInput['case']);
echo '[]';
