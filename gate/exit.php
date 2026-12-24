<?php

declare(strict_types=1);

$cases = ['full', 'release', 'close', 'release close', 'plain', 'unconnected', 'unconnected release', 'noexport unconnected', 'noexport unconnected close', 'noexport unconnected noterminate'];
foreach ($cases as $case) {
    $output = [];
    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__DIR__ . '/listener.php') . " $case 2>&1", $output, $code);
    printf("%s | exit=%d (0x%X) | %s\n", $case, $code, $code & 0xFFFFFFFF, substr(implode(' ', array_slice($output, 3)), 0, 300));
}
