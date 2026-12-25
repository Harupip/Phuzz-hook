<?php

// The next five functions are copied verbatim from WordPress.
function map_deep( $value, $callback ) {
	if ( is_array( $value ) ) {
		foreach ( $value as $index => $item ) {
			$value[ $index ] = map_deep( $item, $callback );
		}
	} elseif ( is_object( $value ) ) {
		$object_vars = get_object_vars( $value );
		foreach ( $object_vars as $property_name => $property_value ) {
			$value->$property_name = map_deep( $property_value, $callback );
		}
	} else {
		$value = call_user_func( $callback, $value );
	}

	return $value;
}

function stripslashes_from_strings_only( $value ) {
	return is_string( $value ) ? stripslashes( $value ) : $value;
}

function stripslashes_deep( $value ) {
	return map_deep( $value, 'stripslashes_from_strings_only' );
}

function wp_unslash( $value ) {
	return stripslashes_deep( $value );
}

function wp_parse_args( $args, $defaults = array() ) {
	if ( is_object( $args ) ) {
		$parsed_args = get_object_vars( $args );
	} elseif ( is_array( $args ) ) {
		$parsed_args =& $args;
	} else {
		wp_parse_str( $args, $parsed_args );
	}

	if ( is_array( $defaults ) && $defaults ) {
		return array_merge( $defaults, $parsed_args );
	}
	return $parsed_args;
}

$hpInput = $_GET;
$_GET = $hpInput['get'] ?? [];
$_POST = $hpInput['post'] ?? [];
$_COOKIE = $hpInput['cookie'] ?? [];

function hp_clean($v) { return is_array($v) ? array_map('hp_clean', $v) : trim($v); } // like wc_clean()
function hp_read($d, $key) { return $d[$key]; }
function hp_coalesce($d, $key) { return $d[$key] ?? null; }
function hp_isset($d, $key) { return isset($d[$key]); }
function hp_empty($d, $key) { return empty($d[$key]); }
function hp_rows($d) { foreach ($d as $row) { if (is_array($row)) { $x = $row['leaf']; } } }

class HpDtor
{
    public function __construct(private $id) {}
    public function __destruct() { $GLOBALS['hpLog'][] = 'd' . $this->id; }
}

// The parts of WordPress' REST classes that carry request input.
class WP_REST_Request
{
    public $params = [];
    public function set($type, $values) { $this->params[$type] = $values; }
    public function parse_body_params($body)
    {
        parse_str($body, $params);
        $this->params['POST'] = array_merge($params, $this->params['POST']);
    }
    public function get_param($key)
    {
        foreach (['POST', 'GET'] as $type) {
            if (isset($this->params[$type][$key])) { return $this->params[$type][$key]; }
        }
        return null;
    }
}
class WP_REST_Server
{
    public function serve_request()
    {
        $request = new WP_REST_Request();
        $request->set('GET', wp_unslash($_GET));
        $request->set('POST', wp_unslash($_POST));
        return $request;
    }
}

class HpHolder
{
    private $data;
    public function run() { $this->data = wp_unslash($_POST); return isset($this->data['u_prop']); }
}

function hp_positive()
{
    $d = wp_unslash($_POST);
    $out = [$d['u_read'], isset($d['u_isset']), $d['u_coalesce'] ?? '', empty($d['u_empty'])];
    hp_isset(wp_unslash($_POST), 'u_unsent');
    hp_read(wp_unslash($_POST), 'u_helper');
    hp_rows(wp_unslash($_POST));
    (new HpHolder())->run();
    hp_isset(array_map('hp_clean', $_POST), 'm_isset');
    hp_isset(array_filter((array) $_POST, function ($v) { return true; }), 'f_isset');
    hp_isset(wp_parse_args($_POST, ['a_default' => '0']), 'a_default');
    hp_isset(hp_clean(wp_unslash($_POST)), 'c_chain');
    hp_isset(wp_unslash($_POST['rows']), 's_isset');
    hp_isset(hp_clean(wp_unslash($_POST['rows'])), 's_chain');
    hp_isset(wp_unslash($_COOKIE), 'k_isset');
    hp_isset(array_merge($_GET, $_POST), 'r_isset');
    hp_isset($GLOBALS['hpEarly'], 'e_isset');
    return $out;
}

function hp_negative()
{
    $plain = json_decode('{"no_plain":"1"}', true);
    hp_isset(wp_unslash($plain), 'no_plain');
    hp_isset(array_map('hp_clean', $plain), 'no_plain');
    hp_isset(array_merge($_POST, ['no_own' => '1']), 'no_own');
    hp_isset(array_merge($_POST, $plain), 'no_plain');
    hp_isset(array_map(function ($a, $b) { return $a; }, $_POST, $plain), 'no_zip');
    for ($i = 0; $i < 20; $i++) {
        $freed = wp_unslash($_POST);
        unset($freed);
        $other = json_decode('{"no_reuse":"1"}', true);
        hp_isset($other, 'no_reuse');
    }
    // Arrays of the plugin that end up inside a remembered result are still not input.
    $styles = json_decode('{"no_shared":"1"}', true);
    $options = wp_parse_args(wp_unslash($_POST), ['styles' => $styles]);
    hp_isset(array_map('trim', $styles), 'no_shared');
    $catalog = json_decode('[{"no_catalog":"1"}]', true);
    $picked = array_map(function ($v) use ($catalog) { return $catalog[0]; }, $_POST);
    hp_isset(array_filter($catalog[0]), 'no_catalog');
    $_POST['opts'] = []; // every literal [] is one shared array
    hp_isset(array_merge($plain, ['b' => '1'], []), 'no_plain');
    return [$options, $picked];
}

function hp_modified_copy()
{
    $copy = wp_unslash($_POST);
    $copy['added'] = '1';
    hp_isset($copy, 'after_write');
}

// Both write $_GET values into an array of their own, which is freed on return. The first write separates
// the literal; count() keeps OPcache from folding it into the literal.
function hp_build_args() { $args = []; $args['n'] = count($_GET); $args['id'] = $_GET['id']; $args['page'] = $_GET['page']; return count($args); }
function hp_build_args_once() { $args = ['type' => 'x']; $args['id'] = $_GET['id']; return count($args); }

// PHP gives the result of the known function the address of the freed array.
function hp_stale_filter() { hp_build_args(); hp_read(array_filter($_POST), 'id'); }
function hp_stale_map() { hp_build_args(); hp_read(array_map('trim', $_POST), 'id'); }
function hp_stale_unslash() { hp_build_args(); hp_coalesce(wp_unslash($_POST), 'page'); }

function hp_stale_plugin_array()
{
    hp_build_args_once();
    $row = json_decode('{"id":"db"}', true);
    hp_read($row, 'id');
}

// The first write to a shared array gives it a new address, here that of the freed array.
function hp_first_write_constant()
{
    $defaults = json_decode('{"id":"0","t":"x"}', true);
    hp_build_args();
    $row = $defaults;
    $row['id'] = 'db';
    return $row['id'];
}

function hp_first_write_post()
{
    hp_build_args();
    $row = ['id' => '0', 't' => 'x'];
    $row['id'] = $_POST['id'];
    return $row['id'] == 'zz';
}

function hp_first_write_alias()
{
    hp_build_args();
    $alias = $_POST;
    $alias['x'] = '1';
    return $alias['id'];
}

function hp_depth($d, $n) { return $n === 0 ? $d['deep'] : hp_depth($d, $n - 1); }
function hp_nested_calls() { return hp_depth($_POST, 20); }

function hp_nested() { hp_rows(wp_unslash($_POST['list'])); }

function hp_rest()
{
    return [$GLOBALS['hpRequest']->get_param('id'), $GLOBALS['hpRequest']->get_param('body')];
}

// A PUT with a form body: $_POST is empty. The integer key makes array_merge() build a new array.
function hp_rest_put()
{
    $_POST = hp_runtime_empty();
    $request = (new WP_REST_Server())->serve_request();
    $request->parse_body_params('id=5&name=a&7=x');
    return [$request->get_param('id'), $request->get_param('name')];
}

function hp_destructor()
{
    $GLOBALS['hpLog'] = [];
    (function () { $objects = array_map(function ($v) { return new HpDtor($v); }, $_POST); })();
    $GLOBALS['hpLog'][] = 'after';
    return $GLOBALS['hpLog'];
}

// $kept['k'] is a reference; once it is the only holder, assigning the array must copy the value.
function hp_reference()
{
    $value = '1';
    $_POST['k'] = &$value;
    $kept = array_filter($_POST);
    $kept['new'] = '1';
    unset($_POST['k'], $value);
    $copy = $kept;
    $copy['k'] = '2';
    return $kept['k'];
}

function hp_resource()
{
    $before = count(get_resources('stream'));
    (function () { $files = array_map(function ($v) { return fopen('php://memory', 'r'); }, $_POST); })();
    return count(get_resources('stream')) - $before;
}

// The same one level down.
function hp_nested_reference()
{
    $value = '1';
    $_POST['rows']['k'] = &$value;
    $kept = array_filter($_POST);
    $kept['rows']['new'] = '1';
    $_POST = [];
    unset($value);
    $copy = $kept;
    $copy['rows']['k'] = '2';
    return $kept['rows']['k'];
}

function hp_nested_destructors()
{
    $GLOBALS['hpLog'] = [];
    $makers = [
        function () { return [new HpDtor('nested')]; },
        function () { $value = new HpDtor('deep'); for ($i = 0; $i < 10; $i++) { $value = [$value]; } return $value; },
        function () { $value = array_fill(0, 5000, 0); $value[] = new HpDtor('long'); return $value; },
    ];
    foreach ($makers as $make) { (function () use ($make) { $objects = array_map($make, $_POST); })(); }
    $GLOBALS['hpLog'][] = 'after';
    return $GLOBALS['hpLog'];
}

// $options is a copy that holds an array of the plugin; unslashing it does not make that array input.
function hp_unslashed_options()
{
    $styles = json_decode('{"no_shared":"1"}', true);
    $options = wp_unslash(wp_parse_args($_POST, ['styles' => $styles]));
    hp_isset(array_map('trim', $options['styles']), 'no_shared');
}

function hp_overwrite()
{
    $copy = wp_unslash($_POST);
    $copy['c_id'] = $_GET['c_id'];
    $alias = $_POST;
    $alias['a_id'] = $_GET['a_id'];
    $rows = $_POST['rows'];
    $rows['r_id'] = $_GET['r_id'];
    return [$copy['c_id'] == 'zz', $alias['a_id'] == 'zz', $rows['r_id'] == 'zz'];
}

// A method that shares its name with a known function; the result is an array of the plugin.
class HpLookalike
{
    public function stripslashes_deep($value) { $own = $value; $own['own'] = '1'; return $own; }
}

function hp_methods()
{
    $object = new HpLookalike();
    hp_isset($object->stripslashes_deep($_POST), 'no_stripslashes_method');
}

function hp_cookie_merge()
{
    hp_isset(array_merge($_COOKIE, $_POST), 'post_last');
    hp_isset(array_merge($_POST, $_COOKIE), 'cookie_last');
}

// The last line of wp_magic_quotes(). With an empty $_GET this is the $_POST array itself.
function hp_magic_quotes() { $_REQUEST = array_merge($_GET, $_POST); }

function hp_request()
{
    hp_magic_quotes();
    $d = wp_unslash($_REQUEST);
    hp_isset($d, 'q_whole');
    $r = wp_unslash($_REQUEST['rows']);
    hp_isset($r, 's');
}

function hp_large_length($key) { $data = wp_unslash($_POST); return strlen($data[$key]); }

function hp_large()
{
    ini_set('memory_limit', '128M');
    $small = wp_unslash($_POST);
    $_POST['content'] = str_repeat('x', 5 * 1024 * 1024);
    $total = 0;
    for ($i = 0; $i < 40; $i++) { $total += hp_large_length('content'); }
    hp_isset($small, 'l_small');
    return $total;
}

// Memory still in use after 64 copies of a table of 1,000 short rows were made and dropped.
function hp_held_rows()
{
    $_POST = [];
    for ($i = 0; $i < 1000; $i++) { $_POST["r$i"] = ['v' => '1']; }
    hp_isset(wp_unslash($_POST), 'first'); // the extension allocates its own tables here
    $before = memory_get_usage();
    for ($i = 0; $i < 63; $i++) { wp_unslash($_POST); }
    return memory_get_usage() - $before;
}

// Copies fill the 8 MiB, then the limit leaves less than the trace needs.
function hp_tight_shutdown()
{
    $_POST['big'] = str_repeat('x', 3500 * 1024);
    for ($i = 0; $i < 2; $i++) { wp_unslash($_POST); }
    for ($i = 0; $i < 2000; $i++) { $_GET['g']; }
    ini_set('memory_limit', (string) memory_get_usage(true));
}

function hp_runtime_empty() { $d = ['drop' => 1]; unset($d['drop']); return $d; }

// As on a GET request: $_POST is an empty array of its own, not the shared literal [].
function hp_empty_post()
{
    $_POST = hp_runtime_empty();
    $defaults = json_decode('{"no_default":"1"}', true);
    array_merge($defaults, $_POST);
    hp_isset($defaults, 'no_default');
    hp_isset(wp_unslash($_POST), 'u_blank');
    // The result is the shared empty array, which is also every literal [].
    array_filter($_POST);
    hp_isset([], 'no_literal');
}

function hp_set(array &$d, $key) { $d[$key] = 'r'; }

function hp_write()
{
    $d = wp_unslash($_POST);
    $same = $d;
    $d['x'] = '2';
    $e = wp_unslash($_POST);
    hp_set($e, 'k');
    foreach ($d as &$v) { $v .= '!'; }
    unset($v);
    return [$d, $same, $e];
}

function hp_many()
{
    $kept = [];
    for ($i = 0; $i < 100; $i++) { $kept[] = wp_unslash($_POST); }
    hp_isset($kept[0], 'n_first');
    hp_isset($kept[99], 'n_last');
}

function hookphuzz_identity_fixture($case) { return $case(); }

// First calls happen outside the callback, as in WordPress: PHP decides here whether a function is observed.
wp_unslash(['warm' => 1]);
hp_clean(['warm' => 1]);
$hpEarly = wp_unslash($_POST);
$hpRequest = (new WP_REST_Server())->serve_request();
echo json_encode(hookphuzz_identity_fixture($hpInput['case']));
