<?php

declare(strict_types=1);

$mode = $argv[1];
$log = $argv[2];
$say = static fn(string $line) => file_put_contents($log, sprintf("%.3f %s\n", microtime(true), $line), FILE_APPEND);

$events = [];
$handler = static function (int $event) use (&$events, $say): void {
    $events[] = $event;
    $say('event ' . $event);
};

if ($mode !== 'none') {
    $say('handler set ' . var_export(sapi_windows_set_ctrl_handler($handler), true));
}
if ($mode === 'restored') {
    $say('handler removed ' . var_export(sapi_windows_set_ctrl_handler($handler, false), true));
}

$listener = stream_socket_server('tcp://127.0.0.1:0');
$say('ready');

$end = microtime(true) + 6;
while (microtime(true) < $end && !in_array(PHP_WINDOWS_EVENT_CTRL_C, $events, true)) {
    if ($mode === 'busy') {
        for ($i = 0, $sum = 0; $i < 1_000_000; $i++) {
            $sum += $i % 7;
        }
        continue;
    }
    $read = [$listener];
    $write = $except = null;
    stream_select($read, $write, $except, 1);
}
$say('end');
echo "output still works\n";
exit(in_array(PHP_WINDOWS_EVENT_CTRL_C, $events, true) ? 7 : 5);
