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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl;

use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\Metrics\Observation\TaskState;
use FreeDSx\Ldap\Server\Metrics\Recorder\InMemoryMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsDelta;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsRollupCoordinator;
use FreeDSx\Ldap\Server\Metrics\Snapshot\JournalMetrics;
use FreeDSx\Ldap\Server\System\Clock\ExponentialBackoff;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedRunnableInterface;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedTask;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\LongLivedTaskRunner;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\TaskProcesses;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\TaskLifecycle;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartPolicy;
use FreeDSx\Ldap\Server\System\Process\Child\ChildExit;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Logging\CallbackLogger;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\Child\ScriptedChildReporters;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\Child\UnforkedChildForker;

use function sprintf;

use const SIGKILL;

final class LongLivedTaskRunnerTest extends TestCase
{
    use RequiresExtensionsTrait;

    private InMemoryMetricsRecorder $recorder;

    private RecordingLogger $eventLog;

    private TaskLifecycle $lifecycle;

    private FrozenClock $clock;

    private UnforkedChildForker $forker;

    private LongLivedTaskRunner $subject;

    protected function setUp(): void
    {
        $this->requirePcntl();
        $this->requirePosix();

        $this->recorder = new InMemoryMetricsRecorder();
        $this->eventLog = new RecordingLogger();
        $this->lifecycle = new TaskLifecycle(
            new EventLogger(
                $this->eventLog,
                EventLogPolicy::default(),
            ),
            $this->recorder,
        );
        $this->clock = FrozenClock::fromString('2026-01-01T00:00:00Z');
        $this->forker = new UnforkedChildForker();
        $this->subject = $this->runnerWith(
            $this->processesWith($this->forker),
            $this->lifecycle,
        );
    }

    public function test_a_long_lived_tasks_last_metrics_are_counted_once_its_child_exits(): void
    {
        $this->subject->start();
        $this->subject->tick();

        self::assertSame(
            1,
            $this->recorder->snapshot()->journal->pruneSuccesses,
        );
    }

    public function test_a_task_whose_process_ended_starts_again_once_its_delay_has_passed(): void
    {
        $this->subject->start();
        $this->subject->tick();
        $this->subject->tick();
        $startsBeforeTheDelay = $this->forker->starts;

        $this->advance(500);
        $this->subject->tick();

        self::assertSame(
            [1, 2, ['exited'], [0.5]],
            [
                $startsBeforeTheDelay,
                $this->forker->starts,
                $this->eventLog->valuesOf(
                    ServerEvent::TaskFailed,
                    EventContext::REASON,
                ),
                $this->eventLog->valuesOf(
                    ServerEvent::TaskRestarted,
                    EventContext::BACKOFF_SECONDS,
                ),
            ],
        );
    }

    public function test_each_early_end_in_a_row_doubles_the_wait_before_the_next_start(): void
    {
        $this->subject->start();
        foreach ([500, 1_000, 2_000] as $delay) {
            $this->subject->tick();
            $this->advance($delay);
            $this->subject->tick();
        }

        self::assertSame(
            [
                [0.5, 1.0, 2.0],
                [1, 2, 3],
            ],
            [
                $this->eventLog->valuesOf(
                    ServerEvent::TaskRestarted,
                    EventContext::BACKOFF_SECONDS,
                ),
                $this->eventLog->valuesOf(
                    ServerEvent::TaskRestarted,
                    EventContext::RESTARTS,
                ),
            ],
        );
    }

    public function test_a_task_that_ran_past_the_early_end_window_starts_again_without_waiting(): void
    {
        $this->subject->start();
        $this->advance(60_000);
        $this->subject->tick();
        $this->subject->tick();

        self::assertSame(
            [2, [0.0]],
            [
                $this->forker->starts,
                $this->eventLog->valuesOf(
                    ServerEvent::TaskRestarted,
                    EventContext::BACKOFF_SECONDS,
                ),
            ],
        );
    }

    public function test_a_task_that_could_not_be_forked_is_tried_again(): void
    {
        $forker = new UnforkedChildForker(failingStarts: 1);
        $runner = $this->runnerWith(
            $this->processesWith($forker),
            $this->lifecycle,
        );

        $runner->start();
        $this->advance(500);
        $runner->tick();

        self::assertSame(
            [1, ['not_started'], ['replica-sync']],
            [
                $forker->starts,
                $this->eventLog->valuesOf(
                    ServerEvent::TaskFailed,
                    EventContext::REASON,
                ),
                $this->eventLog->valuesOf(
                    ServerEvent::TaskStarted,
                    EventContext::TASK,
                ),
            ],
        );
    }

    public function test_a_stop_cancels_the_restart_a_task_waits_for(): void
    {
        $this->subject->start();
        $this->subject->tick();

        $this->subject->stop();
        $this->advance(1_000);
        $this->subject->tick();

        self::assertSame(
            [1, ['replica-sync']],
            [
                $this->forker->starts,
                $this->eventLog->valuesOf(
                    ServerEvent::TaskStopped,
                    EventContext::TASK,
                ),
            ],
        );
    }

    public function test_a_stop_handled_while_a_restart_forks_is_not_followed_by_the_restart(): void
    {
        $this->subject->start();
        $this->subject->tick();
        $this->advance(500);
        $this->forker->onStart = function (): void {
            $this->subject->stop();
        };

        $this->subject->tick();

        self::assertSame(
            [[], ['replica-sync'], TaskState::Stopped],
            [
                $this->eventLog->valuesOf(
                    ServerEvent::TaskRestarted,
                    EventContext::TASK,
                ),
                $this->eventLog->valuesOf(
                    ServerEvent::TaskStopped,
                    EventContext::TASK,
                ),
                $this->recorder->snapshot()->tasks['replica-sync']->state ?? null,
            ],
        );
    }

    public function test_the_metrics_show_a_task_waiting_to_restart_then_running_again(): void
    {
        $this->subject->start();
        $this->subject->tick();
        $waiting = $this->recorder->snapshot()->tasks['replica-sync'] ?? null;

        $this->advance(500);
        $this->subject->tick();
        $restarted = $this->recorder->snapshot()->tasks['replica-sync'] ?? null;

        self::assertSame(
            [
                [TaskState::Restarting, 0, 1],
                [TaskState::Running, 1, 1],
            ],
            [
                [$waiting?->state, $waiting?->restarts, $waiting?->failures],
                [$restarted?->state, $restarted?->restarts, $restarted?->failures],
            ],
        );
    }

    public function test_a_stop_handled_while_a_failure_is_logged_still_reports_the_task_stopped(): void
    {
        $lifecycle = new TaskLifecycle(
            new EventLogger(
                new CallbackLogger(
                    $this->eventLog,
                    function (array $context): void {
                        if (($context[EventContext::EVENT] ?? null) === ServerEvent::TaskFailed->value) {
                            $this->subject->stop();
                        }
                    },
                ),
                EventLogPolicy::default(),
            ),
            $this->recorder,
        );
        $this->subject = $this->runnerWith(
            $this->processesWith($this->forker),
            $lifecycle,
        );

        $this->subject->start();
        $this->subject->tick();
        $this->advance(1_000);
        $this->subject->tick();

        self::assertSame(
            [1, ['replica-sync'], TaskState::Stopped],
            [
                $this->forker->starts,
                $this->eventLog->valuesOf(
                    ServerEvent::TaskStopped,
                    EventContext::TASK,
                ),
                $this->recorder->snapshot()->tasks['replica-sync']->state ?? null,
            ],
        );
    }

    public function test_a_task_whose_process_was_killed_is_logged_with_the_signal(): void
    {
        $runner = $this->runnerEndingWith(new ChildExit(signal: SIGKILL));

        $runner->start();
        $runner->tick();

        self::assertSame(
            [['killed'], [SIGKILL]],
            [
                $this->eventLog->valuesOf(
                    ServerEvent::TaskFailed,
                    EventContext::REASON,
                ),
                $this->eventLog->valuesOf(
                    ServerEvent::TaskFailed,
                    EventContext::SIGNAL,
                ),
            ],
        );
    }

    public function test_a_failure_the_task_logged_itself_is_counted_without_being_logged_again(): void
    {
        $runner = $this->runnerEndingWith(new ChildExit(exitCode: TaskProcesses::REPORTED_FAILURE_EXIT_CODE));

        $runner->start();
        $runner->tick();

        self::assertSame(
            [[], 1],
            [
                $this->eventLog->valuesOf(
                    ServerEvent::TaskFailed,
                    EventContext::REASON,
                ),
                $this->recorder->snapshot()->tasks['replica-sync']->failures ?? null,
            ],
        );
    }

    private function runnerEndingWith(ChildExit $exit): LongLivedTaskRunner
    {
        $processes = $this->getMockBuilder(TaskProcesses::class)
            ->setConstructorArgs([
                $this->forker,
                $this->lifecycle,
            ])
            ->onlyMethods(['exitOf'])
            ->getMock();
        $processes
            ->method('exitOf')
            ->willReturn($exit);

        return $this->runnerWith(
            $processes,
            $this->lifecycle,
        );
    }

    private function processesWith(UnforkedChildForker $forker): TaskProcesses
    {
        return new TaskProcesses(
            childForker: $forker,
            lifecycle: $this->lifecycle,
            reporters: new ScriptedChildReporters(
                new MetricsRollupCoordinator($this->recorder),
                new MetricsDelta(journal: new JournalMetrics(pruneSuccesses: 1)),
            ),
        );
    }

    private function runnerWith(
        TaskProcesses $processes,
        TaskLifecycle $lifecycle,
    ): LongLivedTaskRunner {
        return new LongLivedTaskRunner(
            processes: $processes,
            tasks: [new LongLivedTask(
                'replica-sync',
                fn(): LongLivedRunnableInterface => $this->createMock(LongLivedRunnableInterface::class),
            )],
            restartPolicy: new RestartPolicy(
                new ExponentialBackoff(
                    base: 0.5,
                    max: 30.0,
                    jitter: 0.0,
                ),
                earlyEndMilliseconds: 60_000,
            ),
            lifecycle: $lifecycle,
            clock: $this->clock,
        );
    }

    private function advance(int $milliseconds): void
    {
        $this->clock->setTo($this->clock->now()->modify(sprintf(
            '+%d milliseconds',
            $milliseconds,
        )));
    }
}
