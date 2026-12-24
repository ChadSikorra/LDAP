<?php

declare(strict_types=1);

namespace FreeDSx\Socket\Spike;

interface Poller
{
    public function want($stream, int $streamId, bool $write): void;

    public function forget(int $streamId): void;

    public function wait(float $timeout): array;
}
