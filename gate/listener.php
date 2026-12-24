<?php

declare(strict_types=1);

$has = static fn(string $flag): bool => in_array($flag, $argv, true);
$children = 3;
$listener = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
$address = stream_socket_get_name($listener, false);
$socket = socket_import_stream($listener);

$processes = [];
$exported = [];
for ($i = 0; $i < $children; $i++) {
    $process = proc_open(
        [PHP_BINARY, __DIR__ . '/listener-child.php', $has('plain') ? 'plain' : 'tls'],
        [['pipe', 'r'], ['pipe', 'w'], ['file', sys_get_temp_dir() . "/listener-$i.log", 'w']],
        $pipes,
        null,
        null,
        ['bypass_shell' => true],
    );
    $pid = proc_get_status($process)['pid'];
    $info = $has('noexport') ? 'none' : socket_wsaprotocol_info_export($socket, $pid);
    fwrite($pipes[0], $info . "\n");
    echo "child $pid: ", trim((string) fgets($pipes[1])), "\n";
    if ($has('release')) {
        socket_wsaprotocol_info_release($info);
    }
    $processes[] = [$process, $pipes];
}

$served = [];
$failed = 0;
for ($round = 0; $round < ($has('unconnected') ? 0 : 20); $round++) {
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
        $isReady = $has('plain') || @stream_socket_enable_crypto($client, true, STREAM_CRYPTO_METHOD_TLS_CLIENT) === true;
        $pid = $isReady ? trim((string) fgets($client)) : '';
        if ($pid === '') {
            $failed++;
        } else {
            $served[$pid] = ($served[$pid] ?? 0) + 1;
        }
        fclose($client);
    }
}

echo 'served=', json_encode($served), " failed=$failed\n";
foreach ($processes as [$process, $pipes]) {
    if ($has('noterminate')) {
        fclose($pipes[0]);
    } else {
        proc_terminate($process);
    }
    if ($has('close')) {
        array_map(fclose(...), array_filter($pipes, is_resource(...)));
        echo 'child exit ', proc_close($process), "\n";
    }
}
echo "end\n";
exit(0);
