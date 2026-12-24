<?php

declare(strict_types=1);

$children = 3;
$listener = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
$address = stream_socket_get_name($listener, false);
$socket = socket_import_stream($listener);

$processes = [];
for ($i = 0; $i < $children; $i++) {
    $process = proc_open(
        [PHP_BINARY, __DIR__ . '/listener-child.php'],
        [['pipe', 'r'], ['pipe', 'w'], ['file', sys_get_temp_dir() . "/listener-$i.log", 'w']],
        $pipes,
        null,
        null,
        ['bypass_shell' => true],
    );
    $pid = proc_get_status($process)['pid'];
    $info = socket_wsaprotocol_info_export($socket, $pid);
    fwrite($pipes[0], $info . "\n");
    echo "child $pid: ", trim((string) fgets($pipes[1])), "\n";
    $processes[] = [$process, $pipes];
}

$served = [];
$failed = 0;
for ($round = 0; $round < 20; $round++) {
    $clients = [];
    for ($i = 0; $i < 10; $i++) {
        $client = @stream_socket_client("tcp://$address", $errno, $error, 5, STREAM_CLIENT_CONNECT, stream_context_create([
            'ssl' => ['verify_peer' => false, 'verify_peer_name' => false],
        ]));
        if ($client === false) {
            $failed++;

            continue;
        }
        stream_set_timeout($client, 5);
        $clients[] = $client;
    }
    foreach ($clients as $client) {
        $isSecure = @stream_socket_enable_crypto($client, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
        $pid = $isSecure === true ? trim((string) fgets($client)) : '';
        if ($pid === '') {
            $failed++;
        } else {
            $served[$pid] = ($served[$pid] ?? 0) + 1;
        }
        fclose($client);
    }
}

echo 'served by process: ', json_encode($served), " failed=$failed\n";
foreach ($processes as $i => [$process]) {
    proc_terminate($process);
    echo substr((string) file_get_contents(sys_get_temp_dir() . "/listener-$i.log"), 0, 400);
}
exit($failed === 0 && count($served) === $children ? 0 : 1);
