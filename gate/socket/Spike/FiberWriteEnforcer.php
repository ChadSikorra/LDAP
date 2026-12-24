<?php

declare(strict_types=1);

namespace FreeDSx\Socket\Spike;

use FreeDSx\Socket\Exception\ConnectionException;
use FreeDSx\Socket\Exception\WriteTimeoutException;
use FreeDSx\Socket\Timeout\BlockingSelectEnforcer;
use FreeDSx\Socket\Timeout\WriteTimeoutEnforcerInterface;

final class FiberWriteEnforcer implements WriteTimeoutEnforcerInterface
{
    public function write($stream, string $data, int $timeout): void
    {
        if (!Loop::inFiber()) {
            (new BlockingSelectEnforcer())->write($stream, $data, $timeout);

            return;
        }

        stream_set_blocking($stream, false);
        while (true) {
            error_clear_last();
            $written = @fwrite($stream, $data);
            $hasFailed = $written === false || ($written === 0 && error_get_last() !== null);
            if ($hasFailed && !$this->wouldBlock()) {
                throw new ConnectionException('Unable to write to the socket: ' . (error_get_last()['message'] ?? ''));
            }
            $data = substr($data, (int) $written);
            if ($data === '') {
                return;
            }
            if (!Loop::$current->await($stream, true, (float) $timeout)) {
                throw new WriteTimeoutException("The write operation timed out after $timeout seconds.");
            }
        }
    }

    private function wouldBlock(): bool
    {
        $message = error_get_last()['message'] ?? '';

        return str_contains($message, 'errno=10035') || str_contains($message, 'temporarily unavailable');
    }
}
