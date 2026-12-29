<?php

declare(strict_types=1);

use FreeDSx\EventLoop\EventLoop;

require __DIR__ . '/worker-client.php';

$isWindows = PHP_OS_FAMILY === 'Windows';
$ms = static fn(int $since): float => round((hrtime(true) - $since) / 1e6, 2);
$isRunning = static function (int $pid) use ($isWindows): bool {
    if (!$isWindows) {
        return posix_kill($pid, 0);
    }
    exec("tasklist /FI \"PID eq $pid\" /NH", $lines);

    return str_contains(implode('', $lines), (string) $pid);
};
printf("%s %s\n", PHP_OS_FAMILY, PHP_VERSION);

foreach (array_slice($argv, 1) ?: ['one', 'two', 'tcp'] as $transport) {
    echo "\n== $transport\n";
    try {
        $loop = EventLoop::create();
        $loop->run(static function () use ($loop, $transport, $ms): void {
            $starts = [];
            for ($i = 0; $i < 5; $i++) {
                $since = hrtime(true);
                $worker = new Worker($loop, $transport);
                $worker->ask('p');
                $starts[] = $ms($since);
                if ($i < 4) {
                    $worker->close();
                    proc_close($worker->process);
                }
            }
            echo 'start to first answer, ms: ', implode(' ', $starts), "\n";

            foreach ([40, 4000] as $size) {
                $times = [];
                $payload = 'e' . str_repeat('a', $size);
                for ($i = 0; $i < 3000; $i++) {
                    $since = hrtime(true);
                    $worker->ask($payload);
                    $times[] = (hrtime(true) - $since) / 1e3;
                }
                sort($times);
                printf("round trip %d bytes, us: median %.0f, p99 %.0f, max %.0f\n", $size, $times[1500], $times[2970], $times[2999]);
            }

            $big = random_bytes(8_000_000);
            $since = hrtime(true);
            $isSame = $worker->ask('h' . $big) === md5($big);
            printf("8 MB there %.0f ms %s, ", $ms($since), $isSame ? 'ok' : 'BROKEN');
            $since = hrtime(true);
            $length = strlen($worker->ask('b8000000'));
            printf("8 MB back %.0f ms %s\n", $ms($since), $length === 8_000_000 ? 'ok' : 'BROKEN');

            foreach (['nothing runs' => static fn() => $loop->sleep(1), 'a worker is busy' => static fn() => $worker->ask('s1000')] as $title => $work) {
                $isBusy = true;
                $waits = [];
                $loop->spawn(static function () use ($loop, &$isBusy, &$waits, $ms): void {
                    while ($isBusy) {
                        $since = hrtime(true);
                        $loop->sleep(0.005);
                        $waits[] = $ms($since);
                    }
                });
                $work();
                $isBusy = false;
                sort($waits);
                printf("5 ms pauses of another task while %s, ms: median %.1f, longest %.1f\n", $title, $waits[intdiv(count($waits), 2)], end($waits));
            }

            $loop->spawn(static function () use ($loop, $worker): void {
                $loop->sleep(0.3);
                proc_terminate($worker->process, 9);
            });
            $since = hrtime(true);
            try {
                $worker->ask('s5000');
                echo "killed worker still answered\n";
            } catch (Throwable $e) {
                echo 'killed after 300 ms, noticed after ', $ms($since), ' ms: ', $e->getMessage(), "\n";
            }
            $worker->close();

            $worker = new Worker($loop, $transport);
            $worker->ask('p');
            $worker->close();
            $since = hrtime(true);
            while ($worker->isRunning() && $ms($since) < 3000) {
                $loop->sleep(0.005);
            }
            echo 'worker ends after the server closes the connection: ', $worker->isRunning() ? 'NO' : $ms($since) . ' ms', "\n";

            $listener = stream_socket_server('tcp://127.0.0.1:0');
            foreach ([false, true] as $shutsDown) {
                $client = stream_socket_client('tcp://' . stream_socket_get_name($listener, false));
                $accepted = stream_socket_accept($listener);
                $late = new Worker($loop, $transport);
                $late->ask('p');
                if ($shutsDown) {
                    stream_socket_shutdown($accepted, STREAM_SHUT_RDWR);
                }
                fclose($accepted);
                stream_set_timeout($client, 2);
                $since = hrtime(true);
                $got = fread($client, 1);
                echo 'client of a worker started late sees the end', $shutsDown ? ' (with a shutdown)' : '', ': ', stream_get_meta_data($client)['timed_out'] ? 'NOT WITHIN 2 s' : $ms($since) . ' ms', "\n";
                $late->close();
                fclose($client);
            }
        });
    } catch (Throwable $e) {
        echo 'FAILED: ', $e::class, ' ', $e->getMessage(), ' line ', $e->getLine(), "\n";

        continue;
    }

    foreach (['idle', 'busy'] as $mode) {
        $log = tempnam(sys_get_temp_dir(), 'wrk');
        $server = proc_open([PHP_BINARY, __DIR__ . '/worker-server.php', $transport, $mode, $log], [2 => STDERR], $pipes, null, null, ['bypass_shell' => true]);
        for ($i = 0; $i < 100 && !str_contains($line = (string) file_get_contents($log), 'server'); $i++) {
            usleep(50_000);
        }
        preg_match('/port (\d+) worker (\d+) server (\d+)/', $line, $found);
        usleep(200_000);
        $isWindows ? exec("taskkill /F /PID $found[3] 2>&1") : posix_kill((int) $found[3], SIGKILL);
        $since = hrtime(true);
        $isFree = null;
        $isGone = null;
        $reached = [0, 0];
        while (($isFree === null || $isGone === null) && $ms($since) < 9000) {
            if ($isFree === null && ($again = @stream_socket_server("tcp://127.0.0.1:$found[1]")) !== false) {
                $isFree = $ms($since);
                $clients = [];
                for ($i = 0; $i < 10; $i++) {
                    $clients[] = @stream_socket_client("tcp://127.0.0.1:$found[1]", $errno, $error, 1);
                    $reached[@stream_socket_accept($again, 0.2) === false ? 1 : 0]++;
                }
                $clients = [];
                fclose($again);
            }
            if ($isGone === null && !$isRunning((int) $found[2])) {
                $isGone = $ms($since);
            }
            usleep(20_000);
        }
        echo "server killed, worker $mode: port free after ", $isFree ?? 'NEVER', ' ms, a new server there got ', $reached[0], ' of ', array_sum($reached), ' clients, worker gone after ', $isGone ?? 'NEVER', " ms\n";
    }

    if ($isWindows) {
        foreach ([[], ['nohandler']] as $flags) {
            $log = tempnam(sys_get_temp_dir(), 'wrk');
            $server = proc_open([PHP_BINARY, __DIR__ . '/worker-server.php', $transport, 'console', $log, ...$flags], [2 => ['file', "$log.err", 'w']], $pipes, null, null, ['bypass_shell' => true, 'create_new_console' => true]);
            for ($i = 0; $i < 150 && proc_get_status($server)['running']; $i++) {
                usleep(100_000);
            }
            echo 'console events', $flags === [] ? '' : ' without a handler in the worker', ":\n";
            foreach (array_filter(explode("\n", (string) file_get_contents($log))) as $line) {
                echo '    ', substr($line, strpos($line, ' ') + 1), "\n";
            }
            echo proc_get_status($server)['running'] ? "    still running\n" : '';
            proc_terminate($server);
        }
    }
}
