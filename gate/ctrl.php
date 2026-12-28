<?php

declare(strict_types=1);

printf("%s %s, console handler %s\n", PHP_OS_FAMILY, PHP_VERSION, function_exists('sapi_windows_set_ctrl_handler') ? 'yes' : 'no');

$show = static function (string $log): void {
    $lines = array_filter(explode("\n", (string) @file_get_contents($log)));
    $first = null;
    foreach ($lines as $line) {
        [$at, $text] = explode(' ', $line, 2);
        $first ??= (float) $at;
        printf("    %6.3f s  %s\n", (float) $at - $first, $text);
    }
};

$run = static function (string $title, array|string $command, array $options, array $events, string $log) use ($show): void {
    echo "\n$title\n";
    $out = tempnam(sys_get_temp_dir(), 'ctl');
    $child = proc_open(
        $command,
        [['file', 'NUL', 'r'], ['file', $out, 'w'], ['file', $out, 'a']],
        $pipes,
        options: $options + ['bypass_shell' => true],
    );
    $pid = proc_get_status($child)['pid'];
    sleep(2);
    foreach ($events as $event) {
        $sent = @sapi_windows_generate_ctrl_event($event, $pid);
        file_put_contents($log, sprintf("%.3f sent %d %s\n", microtime(true), $event, var_export($sent, true)), FILE_APPEND);
        usleep(1_500_000);
    }
    for ($i = 0; $i < 120 && ($status = proc_get_status($child))['running']; $i++) {
        usleep(100_000);
    }
    $show($log);
    printf("    exit code %s, wrote %s\n", $status['running'] ? 'none' : $status['exitcode'], trim((string) file_get_contents($out)));
    if ($status['running']) {
        exec("taskkill /F /T /PID $pid 2>&1");
    }
};

$log = static fn(): string => tempnam(sys_get_temp_dir(), 'log');
$child = static fn(string $mode, string $log): array => [PHP_BINARY, __DIR__ . '/ctrl-child.php', $mode, $log];
$group = ['create_process_group' => true];
$break = PHP_WINDOWS_EVENT_CTRL_BREAK;
$c = PHP_WINDOWS_EVENT_CTRL_C;

foreach (['idle', 'busy'] as $mode) {
    $file = $log();
    $run("break twice, own group, $mode", $child($mode, $file), $group, [$break, $break], $file);
}
$file = $log();
$run('break without a handler', $child('none', $file), $group, [$break], $file);
$file = $log();
$run('break after the handler is removed', $child('restored', $file), $group, [$break], $file);
$file = $log();
$run('ctrl+c to its own group', $child('idle', $file), $group, [$c], $file);

$file = $log();
$shell = 'cmd /V:ON /E:ON /D /C (' . implode(' ', array_map(static fn(string $part): string => '"' . $part . '"', $child('idle', $file))) . ')';
$run('break through a shell', $shell, $group, [$break], $file);

$file = $log();
$run('both events to a whole console of its own', [PHP_BINARY, __DIR__ . '/ctrl-console.php', 'idle', $file], ['create_new_console' => true], [], $file);
