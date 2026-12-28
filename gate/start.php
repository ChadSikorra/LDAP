<?php

declare(strict_types=1);

$root = $argv[1];
chdir($root);
@mkdir($cache = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'opcache-' . getmypid());
printf("%s %s, temp folder %s, opcache %s\n", PHP_OS_FAMILY, PHP_VERSION, sys_get_temp_dir(), extension_loaded('Zend OPcache') ? 'loaded' : 'not loaded');

$median = static function (array $times): string {
    sort($times);

    return sprintf('%6.0f ms (first %6.0f)', $times[intdiv(count($times), 2)], $GLOBALS['first']);
};
$measure = static function (string $title, callable $work) use ($median): void {
    $times = [];
    for ($i = 0; $i < 7; $i++) {
        $start = hrtime(true);
        $work();
        $times[] = (hrtime(true) - $start) / 1e6;
        $GLOBALS['first'] = $times[0];
    }
    printf("%-52s %s\n", $title, $median($times));
};
$php = static function (array $arguments): void {
    $child = proc_open([PHP_BINARY, ...$arguments], [1 => ['file', PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null', 'w']], $pipes, options: ['bypass_shell' => true]);
    proc_close($child);
};
$server = static function (array $ini, array $arguments): void {
    $child = proc_open([PHP_BINARY, ...$ini, 'tests/bin/ldap-server.php', '--transport=tcp', '--runner=fiber', ...$arguments], [1 => ['pipe', 'w'], 2 => ['file', 'php://stderr', 'w']], $pipes, options: ['bypass_shell' => true]);
    $output = '';
    while (!str_contains($output, 'server starting...') && ($line = fgets($pipes[1])) !== false) {
        $output .= $line;
    }
    proc_terminate($child);
    fclose($pipes[1]);
    proc_close($child);
};
$files = ['-dopcache.enable=1', '-dopcache.enable_cli=1', '-dopcache.file_cache=' . $cache, '-dopcache.file_cache_only=1'];

$measure('php -r', static fn() => $php(['-r', '1;']));
$measure('php with the autoloader', static fn() => $php(['-r', 'require "vendor/autoload.php";']));
$measure('server until it is ready, in memory', static fn() => $server([], []));
$measure('server until it is ready, SQLite', static fn() => $server([], ['--storage=sqlite']));
$measure('the same with an opcache file cache', static fn() => $server($files, ['--storage=sqlite']));
if (PHP_OS_FAMILY === 'Windows') {
    $measure('taskkill of nothing', static fn() => exec('taskkill /F /T /PID 999999 2>&1'));
}
