<?php

// The accessors are copied from WordPress; the parameter order is fixed instead of read from the request.
class WP_REST_Request
{
    protected $params;
    public function __construct($params) { $this->params = $params; }
    public function get_json_params() { return $this->params['JSON']; }
    public function get_body_params() { return $this->params['POST']; }
    public function get_query_params() { return $this->params['GET']; }
    public function get_param($key)
    {
        foreach (['JSON', 'POST', 'GET'] as $type) {
            if (isset($this->params[$type][$key])) { return $this->params[$type][$key]; }
        }
        return null;
    }
    public function get_params()
    {
        $order = array_reverse(['JSON', 'POST', 'GET', 'defaults'], true);

        $params = array();
        foreach ($order as $type) {
            foreach ((array) $this->params[$type] as $key => $value) {
                $params[$key] = $value;
            }
        }

        return $params;
    }
}

$hrInput = $_GET;
$_COOKIE = [];
$_GET = array_filter(['x' => '']); // empty, but unlike a literal [] with an address of its own, as on a real request
$_POST = array_filter(['x' => '']);

function hr_plain($value) { return $value; }
function hr_json($request) { return $request->get_json_params(); }

function hr_guards($request)
{
    $json = $request->get_json_params();
    $body = $request->get_body_params();
    $query = $request->get_query_params();
    $wrapped = hr_json($request);
    return [
        isset($json['j_isset']), empty($json['j_empty']), $json['j_coalesce'] ?? '',
        isset($body['b_isset']), empty($body['b_empty']), $body['b_coalesce'] ?? '',
        isset($query['q_isset']), empty($query['q_empty']), $query['q_coalesce'] ?? '',
        isset($wrapped['w_isset']),
    ];
}

function hr_all($request)
{
    $all = $request->get_params();
    return [isset($all['a_isset']), empty($all['a_empty']), $all['a_coalesce'] ?? ''];
}

// The plugin adds a key of its own; the ones that were sent keep their place in the request.
function hr_all_written($request)
{
    $all = $request->get_params();
    $all['own'] = '1';
    return [$all['j_sent'], $all['q_sent']];
}

// No array below is request input, though each takes a temporary or a variable that held some just before.
function hr_negative($request)
{
    $out = [];
    $json = $request->get_json_params();
    $option = hr_plain(['x' => '1']);
    $out[] = isset($option['no_user_call']);
    $json = $request->get_json_params();
    $decoded = json_decode('{"x":"1"}', true);
    $out[] = isset($decoded['no_internal_call']);
    $all = $request->get_params();
    $merged = array_merge(['x' => '1'], ['y' => '2']);
    $out[] = empty($merged['no_after_all']);
    $all = $request->get_params();
    $missing = hr_plain(null);
    $out[] = isset($missing['no_null']);
    $json = hr_plain(['x' => '1']);
    $out[] = isset($json['no_reassigned']);
    $all = ['x' => '1'];
    $out[] = isset($all['no_literal']);
    foreach ([['x' => '1']] as $json) { $out[] = isset($json['no_foreach']); }
    return $out;
}

// LearnPress: every REST course list hands get_params() to one static helper, sometimes after adding a key.
class HrCourses
{
    public static function filter($filter, array $params = [])
    {
        return [isset($params['h_isset']), empty($params['h_empty']), $params['h_coalesce'] ?? '', self::deeper($params)];
    }
    private static function deeper($params) { return isset($params['h_deeper']); }
}
function hr_json_helper($json) { return isset($json['h_json']); }

function hr_helper($request)
{
    $params = $request->get_params();
    $params['own'] = '1';
    return [HrCourses::filter(null, $params), hr_json_helper($request->get_json_params())];
}

// LearnPress: a helper adds its own keys to get_params() and returns the array.
function hr_convert($params) { $params['v_own'] = '1'; return $params; }
function hr_converted($request)
{
    $params = $request->get_params();
    $params = hr_convert($params);
    return [$params['v_sent'], $params['v_own'], isset($params['v_unsent']), empty($params['v_flag'])];
}

function hr_leaves_mark($request, $free = null) { $free = $request->get_json_params(); return 1; }
function hr_same_frame($other, $given) { return isset($given['no_same_frame']); }
function hr_same_frame_default($other, $given = null) { return isset($given['no_default_argument']); }
function hr_same_frame_variadic($other, ...$given) { return isset($given['no_variadic']); }
function hr_same_frame_static($other) { static $given = ['x' => '1']; return isset($given['no_static']); }
function hr_same_frame_global($other) { global $hrInput; return isset($hrInput['no_global']); }
function hr_first_argument($given) { return isset($given['no_first_argument']); }
function hr_extra_argument() { $local = ['x' => '1']; return isset($local['no_extra_argument']); }
function hr_same_frame_unset($other) { return isset($given['no_undefined']); }

// The variable that held a request array gets another value without a plain assignment.
function hr_negative_written($request, $rows)
{
    $out = [];
    $json = $request->get_json_params();
    foreach ($rows as $json) { $out[] = isset($json['no_foreach']); }
    $json = $request->get_json_params();
    foreach ($rows as $json => $row) { $out[] = isset($json['no_foreach_key']); }
    $json = $request->get_json_params();
    unset($json);
    $out[] = isset($json['no_unset']);
    $json = json_decode('{"x":"1"}', true);
    $out[] = isset($json['no_call_after_unset']);
    $body = $request->get_body_params();
    preg_match('/x/', 'x', $body);
    $out[] = isset($body['no_by_reference']);
    $query = $request->get_query_params();
    [$query] = $rows;
    $out[] = isset($query['no_list']);
    $all = $request->get_params();
    $all = &$rows[0];
    $out[] = isset($all['no_reference']);
    try {
        $caught = $request->get_params();
        throw new ArrayObject2(['x' => '1']);
    } catch (Exception $caught) {
        $out[] = isset($caught['no_catch']);
    }
    return $out;
}
class ArrayObject2 extends Exception implements ArrayAccess
{
    public function __construct(private $data) {}
    public function offsetExists($key): bool { return isset($this->data[$key]); }
    public function offsetGet($key): mixed { return $this->data[$key]; }
    public function offsetSet($key, $value): void {}
    public function offsetUnset($key): void {}
}

function hr_negative_other($request)
{
    $out = [hr_leaves_mark($request), hr_same_frame(1, ['x' => '1'])];
    $out[] = [hr_leaves_mark($request), hr_same_frame_default(1)];
    $out[] = [hr_leaves_mark($request), hr_same_frame_variadic(1, 2)];
    $out[] = [hr_leaves_mark($request), hr_same_frame_static(1)];
    $out[] = [hr_leaves_mark($request), hr_same_frame_global(1)];
    $out[] = [hr_leaves_mark($request), hr_same_frame_unset(1)];
    // An argument mark must not outlive its call, reach an internal function, or land on a local variable.
    $json = $request->get_json_params();
    $out[] = [hr_plain($json), hr_first_argument(['x' => '1'])];
    $out[] = [is_array($json), var_export($json, true), hr_first_argument(['x' => '1'])];
    $out[] = hr_extra_argument($json);
    return [$out, hr_negative_written($request, [['x' => '1'], ['x' => '2']])];
}

function hookphuzz_identity_fixture($case, $request) { return $case($request); }

$hrRequest = new WP_REST_Request(($hrInput['params'] ?? []) + ['JSON' => null, 'POST' => $_POST, 'GET' => $_GET, 'defaults' => []]);
echo json_encode(hookphuzz_identity_fixture($hrInput['case'], $hrRequest));
