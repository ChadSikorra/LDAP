<?php

declare(strict_types=1);

$listener = socket_export_stream(socket_wsaprotocol_info_import(trim((string) fgets(STDIN))));
$cert = __DIR__ . '/../tests/resources/cert/test-cases/server';
stream_set_blocking($listener, false);
echo "ready\n";

while (true) {
    $read = [$listener];
    $write = $except = null;
    if (stream_select($read, $write, $except, 5) < 1) {
        continue;
    }
    $client = @stream_socket_accept($listener, 0);
    if ($client === false) {
        continue;
    }
    stream_context_set_option($client, [
        'ssl' => ['local_cert' => "$cert.crt", 'local_pk' => "$cert.key"],
    ]);
    stream_set_blocking($client, true);
    stream_set_timeout($client, 5);
    if (@stream_socket_enable_crypto($client, true, STREAM_CRYPTO_METHOD_TLS_SERVER) !== true) {
        fwrite(STDERR, 'handshake: ' . (error_get_last()['message'] ?? '') . "\n");
    } else {
        usleep(3000);
        fwrite($client, getmypid() . "\n");
    }
    fclose($client);
}
