<?php

declare(strict_types=1);

if (isset($argv[1])) {
    [, $case] = $argv;
    $listener = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
    if ($case === 'nothing') {
        exit(0);
    }
    $socket = socket_import_stream($listener);
    if ($case === 'import') {
        exit(0);
    }
    if ($case === 'import-unset') {
        unset($socket);
        exit(0);
    }
    if ($case === 'import-close-stream') {
        unset($socket);
        fclose($listener);
        exit(0);
    }
    $info = socket_wsaprotocol_info_export($socket, getmypid());
    if ($case === 'export') {
        exit(0);
    }
    if ($case === 'export-release') {
        socket_wsaprotocol_info_release($info);
        exit(0);
    }
    $copy = socket_wsaprotocol_info_import($info);
    socket_wsaprotocol_info_release($info);
    if ($case === 'reimport') {
        exit(0);
    }
    $stream = socket_export_stream($copy);
    if ($case === 'reimport-stream') {
        exit(0);
    }
    if ($case === 'native-parent') {
        unset($stream, $copy, $socket);
        fclose($listener);
        $native = socket_create(AF_INET, SOCK_STREAM, SOL_TCP);
        socket_bind($native, '127.0.0.1', 0);
        socket_listen($native, 128);
        $info = socket_wsaprotocol_info_export($native, getmypid());
        socket_wsaprotocol_info_release($info);
        exit(0);
    }
    exit(9);
}

$cases = ['nothing', 'import', 'import-unset', 'import-close-stream', 'export', 'export-release', 'reimport', 'reimport-stream', 'native-parent'];
foreach ([['opcache.jit=function'], ['opcache.jit=disable']] as [$jit]) {
    foreach ($cases as $case) {
        $output = [];
        exec(escapeshellarg(PHP_BINARY) . " -d $jit " . escapeshellarg(__FILE__) . " $case 2>&1", $output, $code);
        printf("%s %s exit=%d (0x%X) %s\n", $jit, $case, $code, $code & 0xFFFFFFFF, implode(' ', $output));
    }
}
