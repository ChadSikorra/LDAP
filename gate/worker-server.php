<?php

declare(strict_types=1);

use FreeDSx\EventLoop\EventLoop;

require __DIR__ . '/worker-client.php';

[, $transport, $mode, $log] = $argv;
$say = static fn(string $line) => file_put_contents($log, sprintf("%.3f %s\n", microtime(true), $line), FILE_APPEND);
$events = 0;
if ($mode === 'console') {
    sapi_windows_set_ctrl_handler(null, false);
    sapi_windows_set_ctrl_handler(static function (int $event) use (&$events): void {
        $events++;
    });
}

$loop = EventLoop::create();
$loop->run(static function () use ($loop, $transport, $mode, $say, &$events, $argv): void {
    $listener = stream_socket_server('tcp://127.0.0.1:0');
    $worker = new Worker(
        $loop,
        $transport,
        [],
        in_array('nohandler', $argv, true) ? ['nohandler'] : [],
    );
    $worker->ask('p');
    if ($mode === 'console') {
        foreach ([PHP_WINDOWS_EVENT_CTRL_BREAK, PHP_WINDOWS_EVENT_CTRL_C] as $event) {
            foreach (['idle', 'busy'] as $state) {
                if ($state === 'busy') {
                    $loop->spawn(static function () use ($loop, $event): void {
                        $loop->sleep(0.2);
                        sapi_windows_generate_ctrl_event($event);
                    });
                } else {
                    sapi_windows_generate_ctrl_event($event);
                    $loop->sleep(0.3);
                }
                try {
                    $answer = $worker->ask($state === 'busy' ? 's600' : 'ealive');
                } catch (Throwable $e) {
                    $answer = $e->getMessage();
                }
                $say("event $event while $state: $answer, server got $events");
            }
        }
        $worker->close();

        return;
    }
    $say('port ' . explode(':', stream_socket_get_name($listener, false))[1] . ' worker ' . $worker->pid . ' server ' . getmypid());
    if ($mode === 'busy') {
        $worker->ask('s6000');
    }
    $loop->sleep(30);
});
