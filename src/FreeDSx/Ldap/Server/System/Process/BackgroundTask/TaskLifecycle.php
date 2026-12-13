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

namespace FreeDSx\Ldap\Server\System\Process\BackgroundTask;

use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Logging\TaskFailedReason;
use FreeDSx\Ldap\Server\Metrics\MetricsRecorderInterface;
use FreeDSx\Ldap\Server\Metrics\Observation\TaskObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\TaskTransition;
use FreeDSx\Ldap\Server\Metrics\Recorder\NullMetricsRecorder;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartTracker;
use Throwable;

use function time;

/**
 * Logs and counts each start, failure, restart and stop of a background task, the same way under every runner.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class TaskLifecycle
{
    public function __construct(
        private readonly EventLogger $events = new EventLogger(null),
        private readonly MetricsRecorderInterface $metrics = new NullMetricsRecorder(),
    ) {}

    /**
     * Records a start on the task's tracker, then logs and counts it as a restart unless it is the first.
     */
    public function started(
        string $task,
        RestartTracker $tracker,
    ): void {
        $tracker->started();
        if ($tracker->restarts() === 0) {
            $this->events->record(
                ServerEvent::TaskStarted,
                [EventContext::TASK => $task],
            );
            $this->observe(
                $task,
                TaskTransition::Started,
            );

            return;
        }

        $this->events->record(
            ServerEvent::TaskRestarted,
            [
                EventContext::TASK => $task,
                EventContext::RESTARTS => $tracker->restarts(),
                EventContext::CONSECUTIVE_FAILURES => $tracker->earlyEnds(),
                EventContext::BACKOFF_SECONDS => $tracker->delay(),
            ],
        );
        $this->observe(
            $task,
            TaskTransition::Restarted,
        );
    }

    /**
     * Logs a long-lived task's failure and counts it.
     *
     * @param array<string, scalar> $context
     */
    public function failed(
        string $task,
        TaskFailedReason $reason,
        array $context = [],
        ?Throwable $cause = null,
    ): void {
        $this->logFailure(
            $task,
            $reason,
            $context,
            $cause,
        );
        $this->failedAsReported($task);
    }

    /**
     * Counts a long-lived task's failure that its own process already logged.
     */
    public function failedAsReported(string $task): void
    {
        $this->observe(
            $task,
            TaskTransition::Failed,
        );
    }

    /**
     * Logs a failure without counting it, as for a periodic task or from within the task's own process.
     *
     * @param array<string, scalar> $context
     */
    public function logFailure(
        string $task,
        TaskFailedReason $reason,
        array $context = [],
        ?Throwable $cause = null,
    ): void {
        $this->events->record(
            ServerEvent::TaskFailed,
            [
                EventContext::TASK => $task,
                EventContext::REASON => $reason->value,
            ] + $context,
            cause: $cause,
        );
    }

    public function stopped(string $task): void
    {
        $this->events->record(
            ServerEvent::TaskStopped,
            [EventContext::TASK => $task],
        );
        $this->observe(
            $task,
            TaskTransition::Stopped,
        );
    }

    private function observe(
        string $task,
        TaskTransition $transition,
    ): void {
        $this->metrics->taskObserved(new TaskObservation(
            $task,
            $transition,
            time(),
        ));
    }
}
