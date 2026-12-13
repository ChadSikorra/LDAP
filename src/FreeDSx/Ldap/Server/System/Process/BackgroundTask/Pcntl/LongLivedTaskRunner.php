<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl;

use FreeDSx\Ldap\Exception\ForkFailedException;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\TaskFailedReason;
use FreeDSx\Ldap\Server\System\Clock\ClockInterface;
use FreeDSx\Ldap\Server\System\Clock\EpochMicroseconds;
use FreeDSx\Ldap\Server\System\Clock\SystemClock;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedTask;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\TaskLifecycle;
use FreeDSx\Ldap\Server\System\Process\Child\ChildExit;
use FreeDSx\Ldap\Server\System\Process\Child\ChildProcess;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartPolicy;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartTracker;

/**
 * Runs each long-lived task in a process of its own until shutdown, starting it again whenever it ends before then.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class LongLivedTaskRunner
{
    /**
     * @var array<int, LongLivedTaskState>
     */
    private array $states = [];

    private bool $isStopping = false;

    /**
     * @param list<LongLivedTask> $tasks
     */
    public function __construct(
        private readonly TaskProcesses $processes,
        private readonly array $tasks,
        private readonly RestartPolicy $restartPolicy,
        private readonly TaskLifecycle $lifecycle,
        private readonly ClockInterface $clock = new SystemClock(),
    ) {}

    public function start(): void
    {
        foreach ($this->tasks as $index => $task) {
            $state = $this->states[$index] ??= new LongLivedTaskState(new RestartTracker($this->restartPolicy));

            $this->launch(
                $task,
                $state,
            );
        }
    }

    /**
     * Folds in what each running task has reported, reaps any that exited, and starts again any that are due.
     */
    public function tick(): void
    {
        $now = $this->now();

        foreach ($this->tasks as $index => $task) {
            $state = $this->states[$index] ?? null;
            if ($state === null) {
                continue;
            }

            // A shutdown signal handled mid-check can clear the state's child.
            $child = $state->child;
            if ($child !== null) {
                $this->reap(
                    $task,
                    $state,
                    $child,
                    $now,
                );

                continue;
            }
            if ($state->restartAt !== null && $now >= $state->restartAt) {
                $this->launch(
                    $task,
                    $state,
                );
            }
        }
    }

    /**
     * Starts no task again, reports those running or waiting to start as stopped, and hands back their processes.
     *
     * @return list<ChildProcess>
     */
    public function stop(): array
    {
        $this->isStopping = true;
        $children = [];

        foreach ($this->tasks as $index => $task) {
            $state = $this->states[$index] ?? null;
            if ($state === null) {
                continue;
            }
            if ($state->child !== null || $state->restartAt !== null) {
                $this->reportStopped(
                    $task,
                    $state,
                );
            }
            if ($state->child !== null) {
                $children[] = $state->child;
            }

            $state->child = null;
            $state->restartAt = null;
        }

        return $children;
    }

    /**
     * In a freshly forked process: close its copies of the tasks' channels and forget those tasks.
     */
    public function releaseInherited(): void
    {
        foreach ($this->states as $state) {
            $state->child?->getReporter()?->close();
        }
        $this->states = [];
    }

    private function reap(
        LongLivedTask $task,
        LongLivedTaskState $state,
        ChildProcess $child,
        float $now,
    ): void {
        $exit = $this->processes->exitOf($child);
        if ($exit === null) {
            $child->getReporter()?->collect();

            return;
        }

        $state->child = null;
        $child->getReporter()?->release();
        if ($this->settleIfStopping($task, $state)) {
            return;
        }

        $this->recordExit(
            $task->name,
            $exit,
        );
        $this->scheduleRestart(
            $state,
            $now - $state->startedAt,
            $now,
        );
        $this->settleIfStopping(
            $task,
            $state,
        );
    }

    /**
     * Reports the task stopped and drops its restart, for a stop handled mid-reap that found neither to act on.
     *
     * @return bool whether the tasks are stopping
     */
    private function settleIfStopping(
        LongLivedTask $task,
        LongLivedTaskState $state,
    ): bool {
        if (!$this->isStopping) {
            return false;
        }

        $state->restartAt = null;
        $this->reportStopped(
            $task,
            $state,
        );

        return true;
    }

    private function recordExit(
        string $name,
        ChildExit $exit,
    ): void {
        if ($exit->exitCode === TaskProcesses::REPORTED_FAILURE_EXIT_CODE) {
            $this->lifecycle->failedAsReported($name);

            return;
        }
        if ($exit->signal !== null) {
            $this->lifecycle->failed(
                $name,
                TaskFailedReason::Killed,
                [EventContext::SIGNAL => $exit->signal],
            );

            return;
        }

        $this->lifecycle->failed(
            $name,
            TaskFailedReason::Exited,
            $exit->exitCode === null
                ? []
                : [EventContext::EXIT_CODE => $exit->exitCode],
        );
    }

    /**
     * Starts the task in a fresh process, or schedules another try when it cannot be started.
     */
    private function launch(
        LongLivedTask $task,
        LongLivedTaskState $state,
    ): void {
        if ($this->isStopping) {
            return;
        }

        try {
            $this->processes->start(
                $task->name,
                static function () use ($task): void {
                    ($task->make)()->run();
                },
                function (ChildProcess $child) use ($state): void {
                    $state->child = $child;
                    $state->startedAt = $this->now();
                },
            );
        } catch (ForkFailedException $e) {
            $this->notStarted(
                $task,
                $state,
                $e,
            );

            return;
        }
        if ($this->endIfStopping($state)) {
            return;
        }

        $state->restartAt = null;

        // A stop handled since the check took the child and reported the task stopped.
        if ($state->child === null) {
            return;
        }

        $this->lifecycle->started(
            $task->name,
            $state->restarts,
        );
    }

    private function notStarted(
        LongLivedTask $task,
        LongLivedTaskState $state,
        ForkFailedException $cause,
    ): void {
        if ($this->isStopping) {
            return;
        }

        $this->lifecycle->failed(
            $task->name,
            TaskFailedReason::NotStarted,
            cause: $cause,
        );
        $this->scheduleRestart(
            $state,
            0.0,
            $this->now(),
        );
    }

    /**
     * Ends a child started as the tasks began stopping, since a stop handled before it was tracked found nothing to end.
     *
     * @return bool whether the tasks are stopping
     */
    private function endIfStopping(LongLivedTaskState $state): bool
    {
        if (!$this->isStopping) {
            return false;
        }

        $child = $state->child;
        $state->child = null;
        if ($child !== null) {
            $this->processes->end([$child]);
        }

        return true;
    }

    private function scheduleRestart(
        LongLivedTaskState $state,
        float $ranForSeconds,
        float $now,
    ): void {
        $state->restartAt = $now + $state->restarts->ended((int) ($ranForSeconds * 1000));
    }

    /**
     * Reports the task stopped once, whether the stop or a reap that a stop interrupted saw it last.
     */
    private function reportStopped(
        LongLivedTask $task,
        LongLivedTaskState $state,
    ): void {
        if ($state->isStopReported) {
            return;
        }

        $state->isStopReported = true;
        $this->lifecycle->stopped($task->name);
    }

    /**
     * The current time in seconds.
     */
    private function now(): float
    {
        return EpochMicroseconds::fromDateTime($this->clock->now()) / 1_000_000;
    }
}
