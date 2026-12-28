<?php

// The next four functions are copied verbatim from WordPress.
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

$hsInput = $_GET;
$_GET = $hsInput['get'] ?? [];
$_POST = $hsInput['post'] ?? [];
$_COOKIE = $hsInput['cookie'] ?? [];
$_REQUEST = array_merge($_GET, $_POST);

class WP_REST_Request
{
    protected $params = [];
    public function set_body_params($params) { $this->params['POST'] = $params; }
    public function get_body_params() { return $this->params['POST']; }
}

function hs_plain($value) { return $value; }
function hs_rows() { return $_POST['rows']; }
function hs_helper($d) { return [isset($d['v_helper']), $d['v_helper_read']]; }
function hs_compare_each($d) { $n = 0; foreach ($d as $value) { if ($value === 'hs-expected') $n++; } return $n; }
function hs_large_helper($d) { return isset($d['l_helper']); }

class HsHolder
{
    private $part;
    private $option = ['pair' => ['x' => '1']];
    public function run() { $this->part = $_POST['rows']; return isset($this->part['v_prop']); }
    public function pair() { return $this->option['pair']; }
}

// Every result is returned: OPcache removes an isset() whose result is not used.
function hs_guards()
{
    $out = [];
    $r = $_POST['rows'];
    $out[] = [isset($r['v_isset']), empty($r['v_empty']), array_key_exists('v_exists', $r)];
    $d = $r['deep'];
    $out[] = isset($d['v_deep']);
    $q = $_POST['rows'] ?? [];
    $out[] = isset($q['v_default']);
    $q = isset($_POST['rows']) ? $_POST['rows'] : [];
    $out[] = isset($q['v_ternary']);
    $q = (array) $_POST['rows'];
    $out[] = isset($q['v_cast']);
    foreach ($_POST['items'] as $item) { $out[] = [isset($item['v_item']), array_key_exists('v_item_exists', $item)]; }
    $out[] = hs_helper($_POST['rows']);
    $out[] = (new HsHolder())->run();
    ['v_ret_list' => $v] = hs_rows();
    $out[] = [$v, array_key_exists('v_ret_exists', hs_rows())];
    $m = hs_rows();
    $out[] = isset($m['v_ret_var']);
    return $out;
}

// The request sends rows=fuzz.
function hs_scalar()
{
    $r = $_POST['rows'];
    $out = [isset($r['s_isset']), empty($r['s_empty']), isset($r[0]), empty($r['1']), isset($_POST['rows'][2])];
    $q = $_POST['rows'] ?? [];
    $out[] = isset($q['s_default']);
    $q = isset($_POST['rows']) ? $_POST['rows'] : [];
    $out[] = isset($q['s_ternary']);
    $m = hs_rows();
    $out[] = isset($m['s_return']);
    return $out;
}

function hs_sources()
{
    $r = $_REQUEST['rows'];
    $out = [isset($r['r_isset'])];
    $d = wp_unslash($_POST);
    $r = $d['rows'];
    $out[] = isset($r['u_isset']);
    return $out;
}

function hs_rest()
{
    $request = new WP_REST_Request();
    $request->set_body_params($_POST);
    $r = $request->get_body_params()['rows'];
    return [$r['q_read'] ?? null, isset($r['q_isset'])];
}

function hs_large()
{
    $r = $_POST['rows'];
    return [isset($r['l_mark']), hs_large_helper($_POST['rows'])];
}

// The variable held a part of the request just before; what it holds now is the plugin's own.
function hs_negative()
{
    $out = [];
    $holder = new HsHolder();
    $r = $_POST['rows'];
    $r = hs_plain(['x' => '1']);
    $out[] = isset($r['no_user_call']);
    $r = $_POST['rows'];
    $r = json_decode('{"x":"1"}', true);
    $out[] = [isset($r['no_internal_call']), array_key_exists('no_internal_exists', $r)];
    $r = $_POST['rows'];
    $r = ['x' => '1'];
    $out[] = isset($r['no_literal']);
    $r = $_POST['rows'];
    $r = $holder->pair();
    $other = $r;
    $out[] = [isset($r['no_shared']), isset($other['no_shared_alias'])];
    $r = $_POST['rows'];
    unset($r);
    $r = json_decode('{"x":"1"}', true);
    $out[] = isset($r['no_unset']);
    $r = $_POST['rows'];
    $r = str_repeat('fuz', 2);
    $out[] = isset($r['no_string']);
    // PHP shares one empty array everywhere.
    $_POST['cfg'] = [];
    $empty = [];
    $out[] = isset($empty['no_empty']);
    // Written through a reference: no opcode clears the mark, so only the address tells.
    $r = $_POST['rows'];
    parse_str('a=1', $r);
    $out[] = isset($r['no_parse_str']);
    $r = $_POST['rows'];
    sscanf('abc', '%s', $r);
    $out[] = isset($r['no_sscanf']);
    return $out;
}

function hs_foreach() { return hs_compare_each($_POST['rows']); }

// $_REQUEST still holds the same nested array after this.
function hs_moved()
{
    $r = $_POST['rows'];
    unset($_POST['rows']);
    return [$r['m_read'] ?? null, isset($r['m_isset'])];
}

function hs_stored()
{
    $cfg = json_decode('{"a":"1"}', true);
    $_POST['cfg'] = $cfg;
    return isset($cfg['x']);
}

function hookphuzz_identity_fixture($case) { return $case(); }

error_reporting(E_ALL & ~E_WARNING);
echo json_encode(hookphuzz_identity_fixture($hsInput['case']));
