<?php
// login.php — 单文件后端：EC 密钥管理、ECDH+HKDF 派生、AES-GCM 解密/回包
// 要求：PHP 8.x 建议；启用 openssl；支持 prime256v1；hash_hkdf 可用
header('Content-Type: application/json; charset=utf-8');

$privFile = __DIR__ . '/private.pem';
$pubFile  = __DIR__ . '/public.pem';

// —— 工具函数 ——
function json_ok($arr) { echo json_encode(['ok'=>true] + $arr, JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES); exit; }
function json_err($msg, $code=400) { http_response_code($code); echo json_encode(['ok'=>false,'error'=>$msg]); exit; }
function b64d($s) { return base64_decode($s, true); }
function b64e($b) { return base64_encode($b); }
function der_from_pem_public($pem) {
    return base64_decode(trim(preg_replace('/-----.*?-----|\s+/', '', $pem)));
}
function sha256_b64($bin) { return base64_encode(hash('sha256', $bin, true)); }
function ensure_keys() {
    global $privFile, $pubFile;
    if (file_exists($privFile) && file_exists($pubFile)) return;
    $cfg = ['private_key_type'=>OPENSSL_KEYTYPE_EC, 'curve_name'=>'prime256v1'];
    $res = openssl_pkey_new($cfg);
    if (!$res) json_err('openssl_pkey_new failed', 500);
    openssl_pkey_export($res, $privPem);
    $det = openssl_pkey_get_details($res);
    $pubPem = $det['key'];
    @file_put_contents($privFile, $privPem);
    @file_put_contents($pubFile,  $pubPem);
}
function server_priv() {
    global $privFile;
    $pem = @file_get_contents($privFile);
    $k = openssl_pkey_get_private($pem);
    if (!$k) json_err('load private.pem failed', 500);
    return $k;
}
function server_pub_pem() {
    global $pubFile;
    return @file_get_contents($pubFile);
}
function hkdf_sha256($ikm, $len, $info, $salt) {
    // hash_hkdf 在 PHP 8 通常返回二进制；旧环境可能返回十六进制，这里兜底。
    $okm = hash_hkdf('sha256', $ikm, $len, $info, $salt);
    if ($okm === false) json_err('hash_hkdf failed', 500);
    if (ctype_xdigit($okm) && strlen($okm) === $len*2) $okm = hex2bin($okm);
    return $okm;
}
function aes_gcm_decrypt($key, $iv, $aad, $ct, $tag) {
    $pt = openssl_decrypt($ct, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $aad);
    return $pt; // false 表示失败
}
function aes_gcm_encrypt($key, $iv, $aad, $pt, &$tag_out) {
    $tag_out = '';
    $ct = openssl_encrypt($pt, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag_out, $aad);
    return $ct;
}
function within_15s($ts) {
    $now = time();
    return abs($now - intval($ts)) <= 15;
}

// —— 路由：公钥获取（GET ?action=pubkey）——
if (($_GET['action'] ?? '') === 'pubkey') {
    ensure_keys();
    $pem = server_pub_pem();
    if (!$pem) json_err('no public.pem', 500);
    $der = der_from_pem_public($pem);
    $fpr = sha256_b64($der);
    json_ok(['serverSpkiPem'=>$pem, 'serverSpkiSha256'=>$fpr]);
}

// —— 处理加密请求（POST JSON）——
$raw = file_get_contents('php://input');
if (!$raw) json_err('empty body');
$j = json_decode($raw, true);
if (!$j) json_err('invalid json');

$action = $j['action'] ?? '';
$cliPem = $j['clientPubSpkiPem'] ?? '';
$salt   = b64d($j['salt_b64'] ?? '');
$iv     = b64d($j['iv_b64'] ?? '');
$aad    = b64d($j['aad_b64'] ?? '');
$ct     = b64d($j['ciphertext_b64'] ?? '');
$tag    = b64d($j['tag_b64'] ?? '');

if (!$action || !$cliPem || strlen($salt)!==16 || strlen($iv)!==12 || strlen($tag)!==16 || !$ct || !$aad) {
    json_err('missing or invalid fields');
}

// 1) ECDH：Z
ensure_keys();
$priv = server_priv();
$cliPub = openssl_pkey_get_public($cliPem);
if (!$cliPub) json_err('invalid client public key');
if (!function_exists('openssl_pkey_derive')) json_err('openssl_pkey_derive not available', 500);
$Z = openssl_pkey_derive($cliPub, $priv, 32);
if ($Z === false || strlen($Z)!==32) json_err('ECDH derive failed', 500);

// 2) HKDF：按不同 action 派生独立会话密钥
$info = "demo-{$action}-v1";
$key = hkdf_sha256($Z, 32, $info, $salt);

// 3) AES-GCM 解密（含 AAD）
$pt = aes_gcm_decrypt($key, $iv, $aad, $ct, $tag);
if ($pt === false) json_err('decrypt failed (tag mismatch?)');

$plain = json_decode($pt, true);
if (!$plain) json_err('bad plaintext json');

// 4) 核验 AAD（最少要检查 action、path/method 可按需严控）
$aad_obj = json_decode($aad, true);
if (!is_array($aad_obj) || ($aad_obj['action'] ?? '') !== $action) json_err('aad mismatch');
if (!within_15s($plain['ts'] ?? 0)) json_err('timestamp out of window');

// 5) 业务逻辑
if ($action === 'login') {
    $ok = (($plain['username'] ?? '') === 'admin') && (($plain['password'] ?? '') === '123456');
    if (!$ok) json_err('登录错误');
    // 登录成功，生成 uid（示例固定）
    $uid = '10001';
    $reply = json_encode(['login'=>'success','uid'=>$uid], JSON_UNESCAPED_UNICODE);
    $riv = random_bytes(12);
    $rtag = '';
    $rct = aes_gcm_encrypt($key, $riv, $aad, $reply, $rtag);
    json_ok([
        'msg' => '登录成功',
        'reply_ciphertext_b64' => b64e($rct),
        'reply_iv_b64' => b64e($riv),
        'reply_tag_b64' => b64e($rtag),
    ]);
}
elseif ($action === 'userinfo') {
    $uid = strval($plain['uid'] ?? '');
    if ($uid !== '10001') json_err('无此用户');
    $info = [
        'uid' => '10001',
        'username' => 'admin',
        'email' => 'admin@example.com',
        'roles' => ['admin'],
    ];
    $reply = json_encode($info, JSON_UNESCAPED_UNICODE);
    $riv = random_bytes(12);
    $rtag = '';
    $rct = aes_gcm_encrypt($key, $riv, $aad, $reply, $rtag);
    json_ok([
        'msg' => 'ok',
        'reply_ciphertext_b64' => b64e($rct),
        'reply_iv_b64' => b64e($riv),
        'reply_tag_b64' => b64e($rtag),
    ]);
}
else {
    json_err('unknown action');
}
