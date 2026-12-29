<?php

declare(strict_types=1);

$transport = $argv[1];

if (function_exists('sapi_windows_set_ctrl_handler') && !in_array('nohandler', $argv, true)) {
    sapi_windows_set_ctrl_handler(static fn(int $event) => null);
}

if ($transport === 'tcp') {
    $in = $out = stream_socket_client('tcp://' . getenv('WORKER_ADDRESS'), $errno, $error, 5);
    stream_set_blocking($in, true);
    stream_set_timeout($in, 86400);
    fwrite($out, getenv('WORKER_TOKEN'));
} elseif ($transport === 'two') {
    $in = STDIN;
    $out = STDOUT;
} else {
    $in = $out = fopen('php://fd/0', 'r+b');
}
stream_set_read_buffer($in, 0);

$read = static function (int $length) use ($in): string {
    $data = '';
    while (strlen($data) < $length) {
        $chunk = fread($in, $length - strlen($data));
        if ($chunk === false || $chunk === '') {
            exit(0);
        }
        $data .= $chunk;
    }

    return $data;
};

while (true) {
    $message = $read(unpack('N', $read(4))[1]);
    $rest = substr($message, 1);
    $answer = match ($message[0]) {
        'e' => $rest,
        's' => (static function () use ($rest): string {
            $end = hrtime(true) + (int) $rest * 1_000_000;
            while (hrtime(true) < $end) {
                usleep(1000);
            }

            return 'slept';
        })(),
        'b' => str_repeat('x', (int) $rest),
        'h' => md5($rest),
        'p' => (string) getmypid(),
    };
    $data = pack('N', strlen($answer)) . $answer;
    while ($data !== '') {
        $written = fwrite($out, $data);
        if ($written === false || $written === 0) {
            exit(0);
        }
        $data = substr($data, $written);
    }
}
