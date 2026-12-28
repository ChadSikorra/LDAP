<?php

declare(strict_types=1);

$mode = $argv[1];
$log = $argv[2];
$say = static fn(string $line) => file_put_contents($log, sprintf("%.3f console: %s\n", microtime(true), $line), FILE_APPEND);

sapi_windows_set_ctrl_handler(static fn(int $event) => $say('event ' . $event));

$out = tempnam(sys_get_temp_dir(), 'ctl');
$child = proc_open(
    [PHP_BINARY, __DIR__ . '/ctrl-child.php', $mode, $log],
    [['file', 'NUL', 'r'], ['file', $out, 'w'], ['file', $out, 'a']],
    $pipes,
    options: ['bypass_shell' => true],
);
sleep(2);
foreach ([PHP_WINDOWS_EVENT_CTRL_BREAK, PHP_WINDOWS_EVENT_CTRL_C] as $event) {
    $say("sends $event " . var_export(@sapi_windows_generate_ctrl_event($event), true));
    usleep(1_500_000);
}
for ($i = 0; $i < 50 && ($status = proc_get_status($child))['running']; $i++) {
    usleep(100_000);
}
$say('child exit code ' . $status['exitcode'] . ', wrote ' . trim((string) file_get_contents($out)));
