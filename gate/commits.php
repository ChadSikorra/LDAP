<?php

declare(strict_types=1);

$seconds = 1.0;
printf("%s %s, SQLite %s, temp folder %s\n", PHP_OS_FAMILY, PHP_VERSION, (new PDO('sqlite::memory:'))->query('SELECT sqlite_version()')->fetchColumn(), sys_get_temp_dir());

$measure = static function (string $title, callable $work) use ($seconds): void {
    $times = [];
    for ($end = microtime(true) + $seconds; microtime(true) < $end;) {
        $start = hrtime(true);
        $work();
        $times[] = (hrtime(true) - $start) / 1e6;
    }
    sort($times);
    printf("%-44s %8.0f a second, median %7.3f ms, slowest tenth %7.3f ms\n", $title, count($times) / $seconds, $times[intdiv(count($times), 2)], $times[(int) (count($times) * 0.9)]);
};

$payload = str_repeat('x', 600);
foreach (array_unique([sys_get_temp_dir(), getcwd()]) as $folder) {
    echo "\nin $folder\n";
    $file = "$folder/commit-probe.bin";
    $handle = fopen($file, 'w');
    $measure('write 4 KiB', static fn() => fwrite($handle, str_repeat('x', 4096)) && fflush($handle));
    $measure('write 4 KiB and sync the file', static fn() => fwrite($handle, str_repeat('x', 4096)) && fflush($handle) && fsync($handle));
    fclose($handle);
    unlink($file);

    foreach (['FULL', 'NORMAL', 'OFF'] as $synchronous) {
        foreach ([1, 10] as $perCommit) {
            $database = "$folder/commit-probe-$synchronous-$perCommit.sqlite";
            $pdo = new PDO("sqlite:$database");
            $pdo->exec('PRAGMA journal_mode = WAL');
            $pdo->exec("PRAGMA synchronous = $synchronous");
            $pdo->exec('CREATE TABLE entries (id INTEGER PRIMARY KEY, dn TEXT UNIQUE, body TEXT)');
            $insert = $pdo->prepare('INSERT INTO entries (dn, body) VALUES (?, ?)');
            $next = 0;
            $measure(sprintf('synchronous %s, %d rows a commit', $synchronous, $perCommit), static function () use ($pdo, $insert, $payload, $perCommit, &$next): void {
                $pdo->exec('BEGIN IMMEDIATE');
                for ($i = 0; $i < $perCommit; $i++) {
                    $insert->execute(['cn=' . ++$next . ',dc=foo,dc=bar', $payload]);
                }
                $pdo->exec('COMMIT');
            });
            $insert = $pdo = null;
            foreach (['', '-wal', '-shm'] as $suffix) {
                @unlink($database . $suffix);
            }
        }
    }
}
