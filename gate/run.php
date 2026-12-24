<?php

declare(strict_types=1);

$root = dirname(__DIR__);
$poller = $argv[1];
$heldCount = (int) $argv[2];
$seconds = (int) ($argv[3] ?? 6);
$port = 10389;
$php = [PHP_BINARY, '-d', 'zend.assertions=-1', '-d', 'memory_limit=512M'];

$start = static function (array $command, array $env = []): array {
    $out = tempnam(sys_get_temp_dir(), 'gate');
    $err = tempnam(sys_get_temp_dir(), 'gate');
    $process = proc_open(
        $command,
        [['file', PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null', 'r'], ['file', $out, 'w'], ['file', $err, 'w']],
        $pipes,
        dirname(__DIR__),
        $env + getenv(),
        ['bypass_shell' => true],
    );

    return [$process, $out, $err];
};

$serve = static function (string $tls) use ($start, $php, $port, $poller): array {
    $server = $start(
        [...$php, 'tests/bin/ldap-backend-storage.php', '--storage=sqlite', '--runner=fiber', "--port=$port",
            '--seed-entries=1000', '--hash-scheme=ssha', '--max-connections=0', "--tls=$tls"],
        ['FIBER_POLLER' => $poller, 'SPIKE_SHARED_READS' => '1'],
    );
    $deadline = microtime(true) + 90;
    while (($probe = @stream_socket_client("tcp://127.0.0.1:$port", $errno, $error, 1)) === false) {
        if (!proc_get_status($server[0])['running'] || microtime(true) > $deadline) {
            echo "server did not start\n", file_get_contents($server[1]), file_get_contents($server[2]);
            proc_terminate($server[0]);
            exit(1);
        }
        usleep(200_000);
    }
    fclose($probe);

    return $server;
};

$stop = static function (array $server): string {
    proc_terminate($server[0], 9);
    proc_close($server[0]);

    return substr(implode(' / ', array_unique(array_filter(explode("\n", trim(file_get_contents($server[2])))))), 0, 600);
};

$percentile = static function (array $values, float $at): string {
    sort($values);

    return sprintf('%.1f', $values[(int) floor((count($values) - 1) * $at)] / 1e6);
};

printf(
    "%s PHP %s %s opcache=%s jit=%s poller=%s\n",
    PHP_OS_FAMILY,
    PHP_VERSION,
    PHP_ZTS ? 'ZTS' : 'NTS',
    var_export((bool) (opcache_get_status(false)['opcache_enabled'] ?? false), true),
    var_export((bool) (opcache_get_status(false)['jit']['on'] ?? false), true),
    $poller,
);

$failures = 0;
foreach ([['none', 'read'], ['none', 'search'], ['none', 'modify'], ['none', 'connect'], ['none', 'mixed']] as [$tls, $mix]) {
    $server = $serve($tls);
    $clients = [];
    for ($i = 0; $i < 6; $i++) {
        $clients[] = $start([...$php, 'gate/client.php', (string) $port, $tls, $mix, (string) $seconds, (string) $i]);
    }
    $latencies = $errors = [];
    foreach ($clients as [$process, $out, $err]) {
        $code = proc_close($process);
        $result = json_decode((string) file_get_contents($out), true);
        if ($result === null) {
            $errors["client exited with $code: " . substr(file_get_contents($out) . file_get_contents($err), 0, 400)] = 1;

            continue;
        }
        foreach ($result['latencies'] as $op => $values) {
            $latencies[$op] = [...($latencies[$op] ?? []), ...$values];
        }
        foreach ($result['errors'] as $error => $count) {
            $errors[$error] = ($errors[$error] ?? 0) + $count;
        }
    }
    $line = '';
    foreach ($latencies as $op => $values) {
        $line .= sprintf(' | %s p50=%s p95=%s', $op, $percentile($values, 0.5), $percentile($values, 0.95));
    }
    printf(
        "load tls=%s mix=%s ops/s=%d errors=%d%s\n",
        $tls,
        $mix,
        array_sum(array_map('count', $latencies)) / $seconds,
        array_sum($errors),
        $line,
    );
    foreach ($errors as $error => $count) {
        echo "  $count x $error\n";
        $failures += $count;
    }
    echo '  server: ', $stop($server), "\n";
}

$server = $serve('none');
[$process, $out, $err] = $start([...$php, 'gate/held.php', (string) $port, (string) $heldCount]);
proc_close($process);
echo 'held ', file_get_contents($out), file_get_contents($err), "\n";
echo '  server: ', $stop($server), "\n";

exit($failures === 0 ? 0 : 1);
