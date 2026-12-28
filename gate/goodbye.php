<?php

declare(strict_types=1);

if (($argv[1] ?? '') === 'serve') {
    $server = stream_socket_server('tcp://127.0.0.1:0');
    echo stream_socket_get_name($server, false), "\n";
    $client = stream_socket_accept($server, 10);
    $read = strlen((string) fread($client, 65536));
    $written = fwrite($client, 'goodbye');
    $drained = 0;
    $start = hrtime(true);
    if ($argv[2] !== 'close') {
        stream_socket_shutdown($client, STREAM_SHUT_WR);
    }
    if ($argv[2] === 'drain') {
        stream_set_timeout($client, 2);
        while (hrtime(true) - $start < 2_000_000_000 && !feof($client)) {
            $drained += strlen((string) fread($client, 65536));
        }
    }
    if ($argv[2] === 'close') {
        stream_socket_shutdown($client, STREAM_SHUT_RDWR);
    }
    fclose($client);
    printf("read %d, wrote %s, drained %d in %d ms\n", $read, var_export($written, true), $drained, (hrtime(true) - $start) / 1e6);
    exit;
}

printf("%s %s\n", PHP_OS_FAMILY, PHP_VERSION);
foreach (['close', 'half', 'drain'] as $mode) {
    foreach ([300_000, 6_000_000] as $size) {
        $told = $failed = 0;
        $last = '';
        for ($i = 0; $i < 10; $i++) {
            $child = proc_open([PHP_BINARY, __FILE__, 'serve', $mode], [1 => ['pipe', 'w']], $pipes);
            $client = stream_socket_client('tcp://' . trim((string) fgets($pipes[1])), $code, $error, 5);
            stream_set_timeout($client, 5);
            $sent = 0;
            while ($sent < $size) {
                $wrote = @fwrite($client, str_repeat('x', min(8192, $size - $sent)));
                if ($wrote === false || $wrote === 0) {
                    $failed++;
                    break;
                }
                $sent += $wrote;
            }
            $told += @fread($client, 100) === 'goodbye' ? 1 : 0;
            fclose($client);
            $last = trim((string) stream_get_contents($pipes[1]));
            proc_close($child);
        }
        printf("%-6s %9d bytes: told %2d of 10, a write failed %2d of 10; server %s\n", $mode, $size, $told, $failed, $last);
    }
}
