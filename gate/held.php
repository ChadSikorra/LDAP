<?php

declare(strict_types=1);

[, $port, $count] = $argv;

$tlv = static function (int $tag, string $value): string {
    $length = strlen($value);

    return chr($tag) . ($length < 128 ? chr($length) : "\x82" . pack('n', $length)) . $value;
};
$message = static fn(int $id, string $op): string => $tlv(0x30, $tlv(0x02, chr($id)) . $op);
$bind = $message(1, $tlv(0x60, $tlv(2, "\x03") . $tlv(4, 'cn=admin,dc=foo,dc=bar') . $tlv(0x80, '12345')));
$search = $message(2, $tlv(0x63, $tlv(4, 'dc=foo,dc=bar') . $tlv(10, "\0") . $tlv(10, "\0") . $tlv(2, "\0")
    . $tlv(2, "\0") . $tlv(1, "\0") . $tlv(0x87, 'objectClass') . $tlv(0x30, '')));

$held = [];
$refused = 0;
$failed = 0;
for ($i = 0; $i < (int) $count; $i++) {
    $socket = @stream_socket_client("tcp://127.0.0.1:$port", $errno, $error, 5);
    if ($socket === false) {
        $failed++;

        continue;
    }
    stream_set_timeout($socket, 5);
    @fwrite($socket, $bind);
    $reply = (string) @fread($socket, 400);
    if (str_contains($reply, "\x0a\x01\x00")) {
        $held[] = $socket;
    } elseif (feof($socket)) {
        $refused++;
    } else {
        $failed++;
    }
}

$answered = 0;
$latencies = [];
foreach ($held as $socket) {
    $start = hrtime(true);
    fwrite($socket, $search);
    if (str_contains((string) fread($socket, 8000), 'foo')) {
        $answered++;
        $latencies[] = hrtime(true) - $start;
    }
}
sort($latencies);
echo json_encode([
    'asked' => (int) $count,
    'held' => count($held),
    'refused' => $refused,
    'failed' => $failed,
    'answered_after' => $answered,
    'p50_ms' => round(($latencies[intdiv(count($latencies), 2)] ?? 0) / 1e6, 2),
    'p99_ms' => round(($latencies[(int) (count($latencies) * 0.99)] ?? 0) / 1e6, 2),
]);
