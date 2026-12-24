<?php

declare(strict_types=1);

namespace FreeDSx\Socket\Spike;

final class SelectPoller implements Poller
{
    private array $readers = [];

    private array $writers = [];

    private bool $warned = false;

    public function want($stream, int $streamId, bool $write): void
    {
        if ($write) {
            $this->writers[$streamId] = $stream;
        } else {
            $this->readers[$streamId] = $stream;
        }
    }

    public function forget(int $streamId): void
    {
        unset($this->readers[$streamId], $this->writers[$streamId]);
    }

    public function wait(float $timeout): array
    {
        $read = $this->readers;
        $write = $this->writers;
        $except = null;
        if ($read === [] && $write === []) {
            usleep((int) ($timeout * 1_000_000));

            return [];
        }

        $count = @stream_select(
            $read,
            $write,
            $except,
            (int) $timeout,
            (int) (fmod($timeout, 1.0) * 1_000_000),
        );
        if ($count === false) {
            if (!$this->warned) {
                $this->warned = true;
                fwrite(STDERR, 'select failed with ' . count($this->readers) . " readers\n");
            }
            usleep(1000);

            return [];
        }
        if ($count === 0) {
            return [];
        }

        $ready = [];
        foreach ($read as $id => $_) {
            unset($this->readers[$id]);
            $ready[] = [$id, false];
        }
        foreach ($write as $id => $_) {
            unset($this->writers[$id]);
            $ready[] = [$id, true];
        }

        return $ready;
    }
}
