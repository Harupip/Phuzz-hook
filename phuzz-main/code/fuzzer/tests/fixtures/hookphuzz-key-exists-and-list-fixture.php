<?php

// In a namespace an unqualified array_key_exists() is a real function call, not an opcode.
eval('namespace HK;
function exists_direct() { return array_key_exists("e_namespaced", $_POST); }
function exists_in($d) { return array_key_exists("e_namespaced_alias", $d); }');

$hkInput = $_GET;
$_GET = $hkInput['get'] ?? [];
$_POST = $hkInput['post'] ?? [];
$_COOKIE = $hkInput['cookie'] ?? [];
$_REQUEST = array_merge($_GET, $_POST);

class WP_REST_Request
{
    protected $params;
    public function __construct($params) { $this->params = $params; }
    public function get_json_params() { return $this->params['JSON']; }
}

function hk_read($d, $key) { return $d[$key]; }
function hk_plain($value) { return $value; }
function hk_exists($d, $key) { return array_key_exists($key, $d); }
function hk_list($d) { ['l_helper' => $x] = $d; return $x; }
function hk_post() { return $_POST; }

class HkHolder
{
    private $data;
    private $own = ['x' => '1', 'pair' => ['x' => '1']];
    public function run()
    {
        $this->data = $_POST;
        ['l_prop' => $x] = $this->data;
        return array_key_exists('e_prop', $this->data);
    }
    public function own()
    {
        $v = hk_read($_POST, 'real') ?? '';
        ['no_own_list' => $x] = $this->own;
        $v = hk_read($_POST, 'real') ?? '';
        return array_key_exists('no_own', $this->own);
    }
}

function hk_exists_positive()
{
    $alias = $_POST;
    $out = [array_key_exists('e_direct', $_POST), array_key_exists('e_unsent', $_POST), array_key_exists('e_alias', $alias)];
    $out[] = array_key_exists('e_get', $_GET);
    $out[] = array_key_exists('e_cookie', $_COOKIE);
    $out[] = hk_exists($_POST, 'e_helper');
    $out[] = array_key_exists('e_nested', $_POST['rows']);
    $out[] = array_key_exists('e_returned', hk_post());
    $name = 'e_reference';
    $reference = &$name;
    $out[] = array_key_exists($name, $_POST);
    (new HkHolder())->run();
    return $out;
}

// Neither compiles to ZEND_ARRAY_KEY_EXISTS: PHP calls the function.
function hk_exists_called()
{
    $alias = $_POST;
    return [key_exists('e_key_exists', $_POST), \HK\exists_direct(), \HK\exists_in($alias)];
}

function hk_list_positive()
{
    $alias = $_POST;
    ['l_first' => $a, 'l_second' => $b] = $_POST;
    ['l_alias' => $c] = $alias;
    ['rows' => ['l_nested' => $d]] = $_POST;
    list('l_get' => $e) = $_GET;
    ['l_returned' => $f] = hk_post();
    foreach ($_POST['items'] as ['l_item' => $g, 'l_other' => $h]) {}
    hk_list($_POST);
    (new HkHolder())->run();
    return $a === 'pay';
}

function hk_rest($request)
{
    $json = $request->get_json_params();
    ['l_json' => $a] = $json;
    ['l_json_call' => $b] = $request->get_json_params();
    return [array_key_exists('e_json', $json), array_key_exists('e_json_call', $request->get_json_params())];
}

// No array below is request input, though each call result can take a temporary that held some just before.
function hk_negative()
{
    $config = ['x' => '1', 'pair' => ['x' => '1']];
    $out = [];
    $v = hk_read($_POST, 'real') ?? '';
    $out[] = array_key_exists('no_user_call', hk_plain($config));
    $v = hk_read($_POST, 'real') . hk_read($_POST, 'real');
    $out[] = array_key_exists('no_internal_call', json_decode('{"x":"1"}', true));
    $v = hk_read($_POST, 'real') . hk_read($_POST, 'real');
    ['no_list_user_call' => $x] = hk_plain($config);
    $v = hk_read($_POST, 'real') . hk_read($_POST, 'real');
    ['pair' => ['no_list_internal' => $y]] = json_decode('{"pair":{"x":"1"}}', true);
    return $out;
}

function hk_negative_more()
{
    $config = ['x' => '1', 'pair' => ['x' => '1']];
    $v = hk_read($_POST, 'real') . hk_read($_POST, 'real');
    [$first, $second] = explode(',', 'x,y');
    // The key comes from the request, the array does not.
    $out = [array_key_exists($_POST['real'], $config), key_exists($_POST['real'], $config), \HK\exists_in($config)];
    foreach ([['x' => '1']] as ['no_foreach' => $x]) {}
    foreach ($_POST as $key => $value) { $out[] = array_key_exists($key, $config); }
    (new HkHolder())->own();
    return $out;
}

// The answer is a boolean of PHP, not a value the client sent.
function hk_result()
{
    $config = ['x' => '1'];
    $v = hk_read($_POST, 'real') . hk_read($_POST, 'real');
    $a = array_key_exists('y', $config) === 'zz';
    $v = hk_read($_POST, 'real') . hk_read($_POST, 'real');
    $b = !array_key_exists('y', $config);
    $v = hk_read($_POST, 'real') . hk_read($_POST, 'real');
    $c = key_exists('y', $config) === 'zz';
    return [$a, $b, $c, array_key_exists('real', $_POST) === 'zz'];
}

function hk_semantics()
{
    $list = ['a' => 1, 'n' => null];
    ['a' => $a, 'n' => $n] = $list;
    [, $second] = [1, 2];
    ['s' => $s] = $_POST;
    return [$a, $n, $second, $s, array_key_exists('n', $list), array_key_exists('z', $list),
        array_key_exists('s', $_POST), array_key_exists('z', $_POST), key_exists('s', $_POST)];
}

function hookphuzz_identity_fixture($case, $argument = null) { return $case($argument); }

error_reporting(E_ALL & ~E_WARNING);
echo json_encode(@hookphuzz_identity_fixture($hkInput['case'], new WP_REST_Request(['JSON' => $hkInput['json'] ?? ['o' => '1']])));
