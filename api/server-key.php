<?php
// 返回服务器公钥（SPKI PEM）。若不存在私钥/公钥则自动生成 prime256v1 密钥对。
header('Content-Type: application/json; charset=utf-8');

$privFile = __DIR__ . '/private.pem';
$pubFile  = __DIR__ . '/public.pem';

if (!file_exists($privFile) || !file_exists($pubFile)) {
    $config = [
        'private_key_type' => OPENSSL_KEYTYPE_EC,
        'curve_name'       => 'prime256v1', // secp256r1
    ];
    $res = openssl_pkey_new($config);
    if (!$res) {
        http_response_code(500);
        echo json_encode(['error' => 'openssl_pkey_new failed']);
        exit;
    }
    openssl_pkey_export($res, $privPem);
    $details = openssl_pkey_get_details($res);
    $pubPem = $details['key'];

    file_put_contents($privFile, $privPem);
    file_put_contents($pubFile,  $pubPem);
}

$serverSpkiPem = file_get_contents($pubFile);
echo json_encode(['serverSpkiPem' => $serverSpkiPem], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
