<?php
// 接收：clientPubSpkiPem, iv_b64, salt_b64, ciphertext_b64, tag_b64, info
// 步骤：ECDH 派生 Z -> HKDF 派生 AES-256 密钥 -> AES-GCM 解密
header('Content-Type: application/json; charset=utf-8');

function b64d($s) { return base64_decode($s); }
function b64e($b) { return base64_encode($b); }

try {
    $raw = file_get_contents('php://input');
    $j = json_decode($raw, true);
    if (!$j) throw new Exception('invalid json');

    $clientPubSpkiPem = $j['clientPubSpkiPem'] ?? null;
    $iv    = b64d($j['iv_b64'] ?? '');
    $salt  = b64d($j['salt_b64'] ?? '');
    $ct    = b64d($j['ciphertext_b64'] ?? '');
    $tag   = b64d($j['tag_b64'] ?? '');
    $info  = $j['info'] ?? 'demo-frontend-php-aesgcm';

    if (!$clientPubSpkiPem || strlen($iv)!==12 || strlen($tag)!==16 || !$salt) {
        throw new Exception('missing or invalid fields');
    }

    // 读取服务器私钥
    $privPem = file_get_contents(__DIR__ . '/private.pem');
    $serverPriv = openssl_pkey_get_private($privPem);
    if (!$serverPriv) throw new Exception('load private.pem failed');

    // 导入客户端公钥
    $clientPub = openssl_pkey_get_public($clientPubSpkiPem);
    if (!$clientPub) throw new Exception('invalid client public key');

    // ECDH 共享秘密 Z
    if (!function_exists('openssl_pkey_derive')) {
        throw new Exception('openssl_pkey_derive not available (need newer PHP/OpenSSL)');
    }
    $Z = openssl_pkey_derive($clientPub, $serverPriv, 32); // 32 bytes (P-256)
    if ($Z === false || strlen($Z) !== 32) throw new Exception('ECDH derive failed');

    // HKDF-SHA256 派生 32 字节 AES 密钥
    if (!function_exists('hash_hkdf')) throw new Exception('hash_hkdf not available');
    $key = hash_hkdf('sha256', $Z, 32, $info, $salt); // raw binary by default? -> returns raw binary in PHP 7.4+? 
    // 注意：hash_hkdf 默认返回原始二进制（PHP 8），若是旧版本需 bin2hex/hex2bin 处理；为了稳妥：
    if (!ctype_print($key)) {
        // 看起来已是二进制
    } else {
        // 保险处理（极少数环境返回十六进制）
        $key = hex2bin($key);
    }
    if (strlen($key) !== 32) throw new Exception('HKDF key length error');

    // AES-256-GCM 解密
    $aad = ''; // 本 demo 未额外 AAD
    $pt = openssl_decrypt($ct, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $aad);
    if ($pt === false) throw new Exception('decrypt failed (tag mismatch?)');

    // 可选：后端也用相同 key 加密一段回包
    $reply = '服务端已成功解密：' . $pt;
    $reply_iv  = random_bytes(12);
    $reply_tag = '';
    $reply_ct = openssl_encrypt($reply, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $reply_iv, $reply_tag, $aad);

    echo json_encode([
        'ok' => true,
        'plaintext' => $pt,
        'reply_ciphertext_b64' => base64_encode($reply_ct),
        'reply_iv_b64' => base64_encode($reply_iv),
        'reply_tag_b64' => base64_encode($reply_tag),
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

} catch (Throwable $e) {
    http_response_code(400);
    echo json_encode(['ok'=>false, 'error'=>$e->getMessage()]);
}
