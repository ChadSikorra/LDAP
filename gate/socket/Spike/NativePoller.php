<?php

declare(strict_types=1);

namespace FreeDSx\Socket\Spike;

use Io\Poll\Context;
use Io\Poll\Event;
use StreamPollHandle;
use Time\Duration;

final class NativePoller implements Poller
{
    private Context $context;

    private array $watchers = [];

    private array $wanted = [];

    private array $registered = [];

    public function __construct()
    {
        $this->context = new Context();
    }

    public function backend(): string
    {
        return $this->context->getBackend()->name;
    }

    public function want($stream, int $streamId, bool $write): void
    {
        $bit = $write ? 2 : 1;
        $this->wanted[$streamId] = ($this->wanted[$streamId] ?? 0) | $bit;
        $have = $this->registered[$streamId] ?? 0;
        if (($have & $bit) !== 0) {
            return;
        }

        $mask = $have | $bit;
        if ($have === 0) {
            $this->watchers[$streamId] = $this->context->add(
                new StreamPollHandle($stream),
                self::events($mask),
                $streamId,
            );
        } else {
            $this->watchers[$streamId]->modifyEvents(self::events($mask));
        }
        $this->registered[$streamId] = $mask;
    }

    public function forget(int $streamId): void
    {
        if (isset($this->watchers[$streamId]) && $this->watchers[$streamId]->isActive()) {
            $this->watchers[$streamId]->remove();
        }
        unset($this->watchers[$streamId], $this->wanted[$streamId], $this->registered[$streamId]);
    }

    public function wait(float $timeout): array
    {
        if ($this->watchers === []) {
            usleep((int) ($timeout * 1_000_000));

            return [];
        }

        $ready = [];
        $events = $this->context->wait(Duration::fromMicroseconds((int) ceil($timeout * 1_000_000)));
        foreach ($events as $watcher) {
            $id = $watcher->getData();
            $wanted = $this->wanted[$id] ?? 0;
            $closed = $watcher->hasTriggered(Event::Error) || $watcher->hasTriggered(Event::HangUp);
            $fired = 0;
            if ($closed || $watcher->hasTriggered(Event::Read)) {
                $fired |= 1;
            }
            if ($closed || $watcher->hasTriggered(Event::Write)) {
                $fired |= 2;
            }
            if (($wanted & $fired & 1) !== 0) {
                $ready[] = [$id, false];
            }
            if (($wanted & $fired & 2) !== 0) {
                $ready[] = [$id, true];
            }
            $left = $wanted & ~$fired;
            $this->wanted[$id] = $left;

            if (($wanted & $fired) === 0 && $left === 0) {
                $this->forget($id);
            } elseif (($wanted & $fired) === 0) {
                $watcher->modifyEvents(self::events($left));
                $this->registered[$id] = $left;
            } elseif (($fired & 2) !== 0 && ($this->registered[$id] & 2) !== 0) {
                $watcher->modifyEvents([Event::Read]);
                $this->registered[$id] = 1;
            }
        }

        return $ready;
    }

    private static function events(int $mask): array
    {
        $events = [];
        if (($mask & 1) !== 0) {
            $events[] = Event::Read;
        }
        if (($mask & 2) !== 0) {
            $events[] = Event::Write;
        }

        return $events;
    }
}
