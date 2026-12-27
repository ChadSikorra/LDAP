<?php

declare(strict_types=1);

$key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
$certificate = openssl_csr_sign(openssl_csr_new(['commonName' => 'probe'], $key), null, $key, 2);
openssl_x509_export($certificate, $certificateText);
openssl_pkey_export($key, $keyText);
$file = tempnam(sys_get_temp_dir(), 'probe');
file_put_contents($file, $certificateText . $keyText);
printf("%s %s %s, sockets %s\n", PHP_OS_FAMILY, PHP_VERSION, OPENSSL_VERSION_TEXT, extension_loaded('sockets') ? 'yes' : 'no');

function pair(string $file, bool $tls): array
{
    $ssl = ['local_cert' => $file, 'verify_peer' => false, 'verify_peer_name' => false];
    $listener = stream_socket_server('tcp://127.0.0.1:0', context: stream_context_create(['ssl' => $ssl]));
    $client = stream_socket_client('tcp://' . stream_socket_get_name($listener, false), context: stream_context_create(['ssl' => $ssl]));
    $server = stream_socket_accept($listener);
    stream_set_blocking($client, false);
    stream_set_blocking($server, false);
    $socket = socket_import_stream($server);
    stream_set_read_buffer($server, 0);
    $results = $tls ? [0, 0] : [true, true];
    for ($end = microtime(true) + 5; $results !== [true, true] && microtime(true) < $end; usleep(1000)) {
        $results[0] = $results[0] === true ?: @stream_socket_enable_crypto($server, true, STREAM_CRYPTO_METHOD_TLS_SERVER);
        $results[1] = $results[1] === true ?: @stream_socket_enable_crypto($client, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
    }

    return [$server, $client, $socket];
}

function isWritable($stream): bool
{
    $read = $except = null;
    $write = [$stream];

    return stream_select($read, $write, $except, 0, 20_000) === 1;
}

function fill($server, int $chunkSize): int
{
    $total = 0;
    $chunk = str_repeat('x', $chunkSize);
    while (isWritable($server) && $total < 300_000_000) {
        $total += (int) @fwrite($server, $chunk);
    }

    return $total;
}

function timed(Closure $call): string
{
    $start = hrtime(true);
    $call();

    return sprintf('%6.1f ms', (hrtime(true) - $start) / 1e6);
}

function readAll($client): string
{
    $total = 0;
    $idleSince = microtime(true);
    while (!feof($client) && microtime(true) - $idleSince < 2) {
        $data = @fread($client, 262_144);
        if ($data === false || $data === '') {
            usleep(1000);
            continue;
        }
        $total += strlen($data);
        $idleSince = microtime(true);
    }

    return sprintf('%9d, %s', $total, feof($client) ? 'end' : 'no end');
}

$cases = [
    'nothing' => [],
    'raise' => ['raise'],
    'shutdown, raise' => ['shutdown', 'raise'],
    'raise, shutdown' => ['raise', 'shutdown'],
    'raise, reset' => ['raise', 'reset'],
];
$steps = [
    'raise' => static fn($stream, Socket $socket) => socket_set_option($socket, SOL_SOCKET, SO_SNDBUF, 0x7FFFFFFF),
    'reset' => static fn($stream, Socket $socket) => socket_set_option($socket, SOL_SOCKET, SO_LINGER, ['l_onoff' => 1, 'l_linger' => 0]),
    'shutdown' => static fn($stream, Socket $socket) => stream_socket_shutdown($stream, STREAM_SHUT_RDWR),
];
foreach ([false, true] as $tls) {
    foreach ([65_536, 8_388_608] as $chunkSize) {
        foreach ($cases as $name => $names) {
            [$server, $client, $socket] = pair($file, $tls);
            $sent = fill($server, $chunkSize);
            $before = isWritable($server) ? 'yes' : 'no';
            $result = 'yes';
            $stepTime = timed(static function () use ($names, $steps, $server, $socket, &$result): void {
                foreach ($names as $step) {
                    $result = @$steps[$step]($server, $socket) ? $result : 'no';
                }
            });
            $after = isWritable($server) ? 'yes' : 'no';
            $closeTime = timed(static function () use (&$server, &$socket): void {
                $server = null;
                $socket = null;
            });
            printf(
                "RESULT %-5s chunk %7d %-16s sent %9d | writable %-3s | step %s ok %-3s writable %-3s | close %s | received %s\n",
                $tls ? 'TLS' : 'plain',
                $chunkSize,
                $name,
                $sent,
                $before,
                $stepTime,
                $result,
                $after,
                $closeTime,
                readAll($client),
            );
        }
    }
}

$connects = ['refused' => 'tcp://127.0.0.1:1', 'no answer' => 'tcp://10.255.255.1:389'];
foreach ($connects as $name => $address) {
    $stream = @stream_socket_client($address, $code, $message, flags: STREAM_CLIENT_CONNECT | STREAM_CLIENT_ASYNC_CONNECT);
    if ($stream === false) {
        printf("RESULT connect %-10s failed at once: %s\n", $name, $message);
        continue;
    }
    stream_set_blocking($stream, false);
    $read = null;
    $write = $except = [$stream];
    $waitTime = timed(static function () use (&$read, &$write, &$except): void {
        stream_select($read, $write, $except, 3);
    });
    $closeTime = timed(static function () use (&$stream, &$write, &$except): void {
        $write = $except = $stream = null;
    });
    printf("RESULT connect %-10s waited %s | close %s\n", $name, $waitTime, $closeTime);
}

$listener = stream_socket_server('tcp://127.0.0.1:0');
printf("RESULT listener close %s\n", timed(static function () use (&$listener): void {
    $listener = null;
}));

[$server, $client] = pair($file, false);
$importTime = timed(static function () use ($server): void {
    for ($i = 0; $i < 10_000; $i++) {
        socket_import_stream($server);
    }
});
printf("RESULT 10,000 imports %s\n", $importTime);
unlink($file);
