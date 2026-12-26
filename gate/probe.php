<?php

declare(strict_types=1);

$key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
$certificate = openssl_csr_sign(openssl_csr_new(['commonName' => 'probe'], $key), null, $key, 2);
openssl_x509_export($certificate, $certificateText);
openssl_pkey_export($key, $keyText);
$file = tempnam(sys_get_temp_dir(), 'probe');
file_put_contents($file, $certificateText . $keyText);
printf("%s %s %s\n", PHP_OS_FAMILY, PHP_VERSION, OPENSSL_VERSION_TEXT);

function pair(string $file): array
{
    $ssl = ['local_cert' => $file, 'verify_peer' => false, 'verify_peer_name' => false];
    $listener = stream_socket_server('tcp://127.0.0.1:0', context: stream_context_create(['ssl' => $ssl]));
    $client = stream_socket_client('tcp://' . stream_socket_get_name($listener, false), context: stream_context_create(['ssl' => $ssl]));
    $server = stream_socket_accept($listener);
    stream_set_blocking($client, false);
    stream_set_blocking($server, false);
    stream_set_read_buffer($server, 0);
    $results = [0, 0];
    for ($end = microtime(true) + 5; $results !== [true, true] && microtime(true) < $end; usleep(1000)) {
        $results[0] = $results[0] === true ?: @stream_socket_enable_crypto($server, true, STREAM_CRYPTO_METHOD_TLS_SERVER);
        $results[1] = $results[1] === true ?: @stream_socket_enable_crypto($client, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
    }

    return [$server, $client];
}

function ready($stream, string $for): string
{
    $sets = ['read' => [], 'write' => [], 'except' => []];
    $sets[$for] = [$stream];
    $count = stream_select($sets['read'], $sets['write'], $sets['except'], 0, 5_000);

    return $count === 1 ? 'yes' : 'no';
}

function signals($server): string
{
    error_clear_last();
    $written = @fwrite($server, str_repeat('x', 1 << 20));
    $warning = error_get_last()['message'] ?? '';
    $name = stream_socket_get_name($server, true);
    $empty = @stream_socket_sendto($server, '');
    $peeked = @stream_socket_recvfrom($server, 1, STREAM_PEEK);

    return sprintf(
        'fwrite %s | warning "%s" | name %s | empty send %s | raw peek %s | eof %s | readable %s | writable %s | except %s',
        var_export($written, true),
        trim(substr($warning, 0, 90)),
        $name === false ? 'false' : 'known',
        var_export($empty, true),
        $peeked === false ? 'false' : strlen($peeked) . ' bytes',
        var_export(stream_get_meta_data($server)['eof'], true),
        ready($server, 'read'),
        ready($server, 'write'),
        ready($server, 'except'),
    );
}

foreach (['leaves', 'leaves, server has not read', 'goodbye and FIN, does not read', 'goodbye and FIN, keeps reading', 'only stops reading'] as $case) {
    [$server, $client] = pair($file);
    usleep(50_000);
    while (!in_array(fread($client, 8192), ['', false], true)) {
        continue;
    }
    echo "\n== $case\n";
    if (str_starts_with($case, 'leaves')) {
        fclose($client);
    }
    if (str_starts_with($case, 'goodbye')) {
        @stream_socket_enable_crypto($client, false);
        stream_socket_shutdown($client, STREAM_SHUT_WR);
    }
    usleep(100_000);
    if ($case !== 'leaves, server has not read') {
        printf("read %s, feof %s\n", var_export(fread($server, 8192), true), var_export(feof($server), true));
    }
    $last = '';
    for ($i = 1, $end = microtime(true) + 3; $i <= 200 && microtime(true) < $end; $i++) {
        $line = signals($server);
        if ($line !== $last) {
            echo "  $i: $line\n";
        }
        $last = $line;
        if (str_ends_with($case, 'keeps reading')) {
            stream_socket_recvfrom($client, 1 << 20);
        }
    }
    echo "  $i: ended\n";
}
