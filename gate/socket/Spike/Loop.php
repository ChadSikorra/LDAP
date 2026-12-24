<?php

declare(strict_types=1);

namespace FreeDSx\Socket\Spike;

use Closure;
use Fiber;
use SplMinHeap;
use SplQueue;
use Throwable;

final class Loop
{
    public static ?self $current = null;

    private SplQueue $ready;

    private SplMinHeap $timers;

    private array $waiting = [];

    private array $waiters = [];

    private array $armed = [];

    private array $onEnd = [];

    public function __construct(private readonly Poller $poller)
    {
        $this->ready = new SplQueue();
        $this->timers = new SplMinHeap();
    }

    public static function inFiber(): bool
    {
        return self::$current !== null && Fiber::getCurrent() !== null;
    }

    public function onFiberEnd(Closure $listener): void
    {
        $this->onEnd[] = $listener;
    }

    public function spawn(Closure $work): void
    {
        $fiber = new Fiber(function () use ($work): void {
            try {
                $work();
            } catch (Throwable $e) {
                fwrite(STDERR, "fiber failed: $e\n");
            } finally {
                $id = spl_object_id(Fiber::getCurrent());
                foreach ($this->onEnd as $listener) {
                    $listener($id);
                }
                unset($this->armed[$id]);
            }
        });
        $this->ready->enqueue([$fiber, null]);
    }

    public function await(
        $stream,
        bool $write,
        ?float $timeout,
    ): bool {
        $fiber = Fiber::getCurrent();
        $id = spl_object_id($fiber);
        $streamId = (int) $stream;
        $side = $write ? 1 : 0;

        $this->waiters[$streamId][$side] = $id;
        $this->poller->want($stream, $streamId, $write);
        $this->arm($fiber, $id, $timeout);

        $isReady = Fiber::suspend();

        unset($this->waiting[$id], $this->waiters[$streamId][$side]);
        if (!$isReady) {
            $this->poller->forget($streamId);
        }

        return $isReady;
    }

    public function sleep(float $seconds): void
    {
        $fiber = Fiber::getCurrent();
        $id = spl_object_id($fiber);
        $this->arm($fiber, $id, $seconds);
        Fiber::suspend();
        unset($this->waiting[$id]);
    }

    public function forget(int $streamId): void
    {
        $this->poller->forget($streamId);
        unset($this->waiters[$streamId]);
    }

    public function run(): void
    {
        self::$current = $this;
        while (true) {
            for ($i = $this->ready->count(); $i > 0; $i--) {
                [$fiber, $value] = $this->ready->dequeue();
                if (!$fiber->isStarted()) {
                    $fiber->start();
                } else {
                    $fiber->resume($value);
                }
            }

            foreach ($this->poller->wait($this->pollTimeout()) as [$streamId, $write]) {
                $id = $this->waiters[$streamId][$write ? 1 : 0] ?? null;
                if ($id !== null && isset($this->waiting[$id])) {
                    $this->ready->enqueue([$this->waiting[$id][0], true]);
                    unset($this->waiting[$id]);
                }
            }
            $this->expire();
        }
    }

    private function pollTimeout(): float
    {
        if (!$this->ready->isEmpty()) {
            return 0.0;
        }
        if ($this->timers->isEmpty()) {
            return 1.0;
        }

        return min(1.0, max(0.0, $this->timers->top()[0] - microtime(true)));
    }

    private function arm(
        Fiber $fiber,
        int $id,
        ?float $timeout,
    ): void {
        $deadline = $timeout === null
            ? INF
            : microtime(true) + $timeout;
        $this->waiting[$id] = [$fiber, $deadline];

        if ($deadline === INF || ($this->armed[$id] ?? INF) <= $deadline) {
            return;
        }
        $this->armed[$id] = $deadline;
        $this->timers->insert([$deadline, $id]);
    }

    private function expire(): void
    {
        $now = microtime(true);
        while (!$this->timers->isEmpty() && $this->timers->top()[0] <= $now) {
            [$at, $id] = $this->timers->extract();
            if (($this->armed[$id] ?? null) === $at) {
                unset($this->armed[$id]);
            }
            if (!isset($this->waiting[$id])) {
                continue;
            }
            $deadline = $this->waiting[$id][1];
            if ($deadline <= $now) {
                $this->ready->enqueue([$this->waiting[$id][0], false]);
                unset($this->waiting[$id]);
            } elseif ($deadline !== INF && !isset($this->armed[$id])) {
                $this->armed[$id] = $deadline;
                $this->timers->insert([$deadline, $id]);
            }
        }
    }
}
