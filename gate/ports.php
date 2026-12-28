<?php

declare(strict_types=1);

if (($argv[1] ?? '') === 'child') {
    [, , $how, $port, $name] = $argv;
    if ($how === 'exclusive') {
        $socket = socket_create(AF_INET, SOCK_STREAM, SOL_TCP);
        $isSet = socket_set_option($socket, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, 1);
        if (!@socket_bind($socket, '127.0.0.1', (int) $port) || !socket_listen($socket, 1024)) {
            exit("$name refused: " . trim(socket_strerror(socket_last_error($socket))) . "\n");
        }
        $listener = socket_export_stream($socket);
    } else {
        $context = stream_context_create(['socket' => $how === 'option' ? ['so_reuseaddr' => false] : []]);
        $listener = @stream_socket_server("tcp://127.0.0.1:$port", $code, $error, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $context);
        if ($listener === false) {
            exit("$name refused: $code $error\n");
        }
    }
    echo "$name listens\n";
    for ($end = microtime(true) + 6, $served = 0; microtime(true) < $end;) {
        $read = [$listener];
        $write = $except = null;
        if (stream_select($read, $write, $except, 0, 200_000) > 0 && ($client = @stream_socket_accept($listener, 0)) !== false) {
            fwrite($client, $name);
            fclose($client);
            $served++;
        }
    }
    exit("$name served $served\n");
}

printf("%s %s\n", PHP_OS_FAMILY, PHP_VERSION);
$port = 23890;
foreach (['stream', 'option', 'exclusive'] as $how) {
    if ($how === 'exclusive' && !defined('SO_EXCLUSIVEADDRUSE')) {
        echo "\nexclusive: no such constant\n";
        continue;
    }
    $port++;
    echo "\n$how, the same port opened by two processes\n";
    $children = [];
    foreach (['first', 'second'] as $name) {
        $out = tempnam(sys_get_temp_dir(), 'prt');
        $children[$name] = [
            proc_open([PHP_BINARY, __FILE__, 'child', $how, (string) $port, $name], [1 => ['file', $out, 'w'], 2 => ['file', $out, 'a']], $pipes, options: ['bypass_shell' => true]),
            $out,
        ];
        sleep(1);
    }
    $answers = [];
    for ($i = 0; $i < 20; $i++) {
        $client = @stream_socket_client("tcp://127.0.0.1:$port", $code, $error, 1);
        $answers[] = $client === false ? 'none' : (fgets($client) ?: 'empty');
    }
    foreach ($children as [$process, $out]) {
        proc_close($process);
        echo '    ', str_replace("\n", "\n    ", trim(file_get_contents($out))), "\n";
    }
    echo '    20 clients: ', json_encode(array_count_values($answers)), "\n";
}
