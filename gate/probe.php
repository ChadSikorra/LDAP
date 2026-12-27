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
    stream_set_read_buffer($server, 0);
    $results = $tls ? [0, 0] : [true, true];
    for ($end = microtime(true) + 5; $results !== [true, true] && microtime(true) < $end; usleep(1000)) {
        $results[0] = $results[0] === true ?: @stream_socket_enable_crypto($server, true, STREAM_CRYPTO_METHOD_TLS_SERVER);
        $results[1] = $results[1] === true ?: @stream_socket_enable_crypto($client, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
    }

    return [$server, $client];
}

function isWritable($stream): bool
{
    $read = $except = null;
    $write = [$stream];

    return stream_select($read, $write, $except, 0, 20_000) === 1;
}

function fill($server): int
{
    $total = 0;
    $chunk = str_repeat('x', 65536);
    while (isWritable($server) && $total < 300_000_000) {
        $total += (int) @fwrite($server, $chunk);
    }

    return $total;
}

function timed(Closure $call): string
{
    $start = hrtime(true);
    $call();

    return sprintf('%4d ms', (hrtime(true) - $start) / 1e6);
}

$cases = [
    'close' => [],
    'shutdown both, close' => [STREAM_SHUT_RDWR],
    'shutdown write, close' => [STREAM_SHUT_WR],
    'no linger, close' => ['linger'],
];
foreach ([false, true] as $tls) {
    foreach (['idle client', 'client that does not read', 'client that left'] as $kind) {
        foreach ($cases as $name => $steps) {
            [$server, $client] = pair($file, $tls);
            $filled = $kind === 'idle client' ? 0 : fill($server);
            if ($kind === 'client that left') {
                fclose($client);
                usleep(50_000);
            }
            $before = isWritable($server) ? 'yes' : 'no';
            $stepTime = '      -';
            $after = $before;
            foreach ($steps as $step) {
                if ($step === 'linger' && !extension_loaded('sockets')) {
                    continue;
                }
                $stepTime = timed(static fn() => $step === 'linger'
                    ? socket_set_option(socket_import_stream($server), SOL_SOCKET, SO_LINGER, ['l_onoff' => 1, 'l_linger' => 0])
                    : @stream_socket_shutdown($server, $step));
                $after = isWritable($server) ? 'yes' : 'no';
            }
            $closeTime = timed(static fn() => fclose($server));
            printf(
                "%-5s %-26s %-22s sent %9d | writable %-3s | step %s, then writable %-3s | close %s\n",
                $tls ? 'TLS' : 'plain',
                $kind,
                $name,
                $filled,
                $before,
                $stepTime,
                $after,
                $closeTime,
            );
        }
    }
}
unlink($file);
