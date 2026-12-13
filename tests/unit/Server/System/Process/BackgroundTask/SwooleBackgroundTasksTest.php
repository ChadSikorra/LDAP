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

namespace Tests\Unit\FreeDSx\Ldap\Server\System\Process\BackgroundTask;

use Closure;
use FreeDSx\Ldap\Server\Logging\EventContext;
use FreeDSx\Ldap\Server\Logging\EventLogger;
use FreeDSx\Ldap\Server\Logging\EventLogPolicy;
use FreeDSx\Ldap\Server\Logging\ServerEvent;
use FreeDSx\Ldap\Server\System\Clock\ExponentialBackoff;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\CoroutineStoppableSleeper;
use FreeDSx\Ldap\Server\System\Clock\Sleeper\StoppableSleeperInterface;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\LongLivedTask;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\PeriodicTask;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\SwooleBackgroundTasks;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\TaskLifecycle;
use FreeDSx\Ldap\Server\System\Process\Restart\RestartPolicy;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Swoole\Coroutine;
use Tests\Support\FreeDSx\Ldap\Clock\FrozenClock;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\ClockAdvancingSleeper;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\BackgroundTask\CallbackRunnable;

use function microtime;

final class SwooleBackgroundTasksTest extends TestCase
{
    use RequiresExtensionsTrait;

    private const MAX_RUNS = 20;

    private RecordingLogger $eventLog;

    private FrozenClock $clock;

    private ClockAdvancingSleeper $sleeper;

    /**
     * Every instance the long-lived task made, in the order it made them.
     *
     * @var list<CallbackRunnable>
     */
    private array $instances = [];

    private ?SwooleBackgroundTasks $subject = null;

    /**
     * Set once the task has run more often than any test needs, when it is stopped to end a test that would loop.
     */
    private bool $hasRunAway = false;

    protected function setUp(): void
    {
        $this->requireSwoole();

        $this->eventLog = new RecordingLogger();
        $this->clock = FrozenClock::fromString('2026-01-01T00:00:00Z');
        $this->sleeper = new ClockAdvancingSleeper($this->clock);
    }

    public function test_a_long_lived_task_that_throws_is_recorded_with_its_cause_and_started_again_afresh(): void
    {
        $this->start($this->tasksRunning(function (int $run): void {
            if ($run === 1) {
                throw new RuntimeException('Task failure.');
            }

            $this->subject?->stop();
        }));

        self::assertSame(
            [['error'], [RuntimeException::class], [1], 2],
            [
                $this->eventLog->valuesOf(
                    ServerEvent::TaskFailed,
                    EventContext::REASON,
                ),
                $this->eventLog->valuesOf(
                    ServerEvent::TaskFailed,
                    EventContext::EXCEPTION_CLASS,
                ),
                $this->eventLog->valuesOf(
                    ServerEvent::TaskRestarted,
                    EventContext::RESTARTS,
                ),
                count($this->instances),
            ],
        );
    }

    public function test_a_long_lived_task_that_returns_before_shutdown_is_recorded_as_exited_and_started_again(): void
    {
        $this->start($this->tasksRunning(function (int $run): void {
            if ($run === 2) {
                $this->subject?->stop();
            }
        }));

        self::assertSame(
            [['exited'], [1]],
            [
                $this->eventLog->valuesOf(
                    ServerEvent::TaskFailed,
                    EventContext::REASON,
                ),
                $this->eventLog->valuesOf(
                    ServerEvent::TaskRestarted,
                    EventContext::RESTARTS,
                ),
            ],
        );
    }

    public function test_a_long_lived_task_that_returns_after_shutdown_is_only_recorded_as_started_and_stopped(): void
    {
        $this->start($this->tasksRunning(function (): void {
            $this->subject?->stop();
        }));

        self::assertSame(
            [
                ServerEvent::TaskStarted->value,
                ServerEvent::TaskStopped->value,
            ],
            $this->eventLog->events(),
        );
    }

    public function test_each_early_end_in_a_row_doubles_the_wait_before_the_next_start(): void
    {
        $this->start($this->tasksRunning(function (int $run): void {
            if ($run === 4) {
                $this->subject?->stop();
            }
        }));

        self::assertSame(
            [0.5, 1.0, 2.0],
            $this->sleeper->durations,
        );
    }

    public function test_a_task_that_ran_past_the_early_end_window_starts_again_without_waiting(): void
    {
        $this->start($this->tasksRunning(function (int $run): void {
            if ($run === 2) {
                $this->subject?->stop();

                return;
            }

            $this->clock->setTo($this->clock->now()->modify('+60 seconds'));
        }));

        self::assertSame(
            [0.0],
            $this->sleeper->durations,
        );
    }

    public function test_a_stop_reaches_the_instance_that_is_running(): void
    {
        $subject = $this->tasksRunning(static function (
            int $run,
            CallbackRunnable $instance,
        ): void {
            for ($wait = 0; $wait < 1_000 && $instance->stops === 0; $wait++) {
                Coroutine::sleep(0.001);
            }
        });

        Coroutine\run(static function () use ($subject): void {
            $subject->start();
            Coroutine::create(static function () use ($subject): void {
                Coroutine::sleep(0.01);
                $subject->stop();
            });
        });

        self::assertSame(
            [1, []],
            [
                $this->instances[0]->stops ?? null,
                $this->eventLog->valuesOf(
                    ServerEvent::TaskFailed,
                    EventContext::REASON,
                ),
            ],
        );
    }

    public function test_a_stop_ends_the_wait_before_a_restart(): void
    {
        $subject = $this->tasksRunning(
            static function (): void {},
            new CoroutineStoppableSleeper(),
        );
        $started = microtime(true);

        Coroutine\run(static function () use ($subject): void {
            $subject->start();
            Coroutine::create(static function () use ($subject): void {
                Coroutine::sleep(0.01);
                $subject->stop();
            });
        });

        self::assertSame(
            [1, []],
            [
                count($this->instances),
                $this->eventLog->valuesOf(
                    ServerEvent::TaskRestarted,
                    EventContext::RESTARTS,
                ),
            ],
        );
        self::assertLessThan(
            0.4,
            microtime(true) - $started,
        );
    }

    public function test_a_stop_ends_a_periodic_wait_without_running_the_task_again(): void
    {
        $runs = 0;
        $subject = new SwooleBackgroundTasks(
            periodicTasks: [
                new PeriodicTask(
                    'test-periodic',
                    2.0,
                    static function () use (&$runs): void {
                        $runs++;
                    },
                ),
            ],
            longLivedTasks: [],
            restartPolicy: $this->restartPolicy(),
            lifecycle: $this->lifecycle(),
        );
        $started = microtime(true);

        Coroutine\run(static function () use ($subject): void {
            $subject->start();
            Coroutine::create(static function () use ($subject): void {
                Coroutine::sleep(0.01);
                $subject->stop();
            });
        });

        self::assertSame(
            0,
            $runs,
        );
        self::assertLessThan(
            1.0,
            microtime(true) - $started,
        );
    }

    /**
     * @param Closure(int, CallbackRunnable): void $run is given which run of the task this is, counted from 1.
     */
    private function tasksRunning(
        Closure $run,
        ?StoppableSleeperInterface $sleeper = null,
    ): SwooleBackgroundTasks {
        $this->subject = new SwooleBackgroundTasks(
            periodicTasks: [],
            longLivedTasks: [
                new LongLivedTask(
                    'test-task',
                    function () use ($run): CallbackRunnable {
                        $runNumber = count($this->instances) + 1;
                        if ($runNumber > self::MAX_RUNS) {
                            $this->hasRunAway = true;
                            $this->subject?->stop();
                        }

                        $instance = new CallbackRunnable(
                            static function (CallbackRunnable $instance) use ($run, $runNumber): void {
                                $run(
                                    $runNumber,
                                    $instance,
                                );
                            },
                        );
                        $this->instances[] = $instance;

                        return $instance;
                    },
                ),
            ],
            restartPolicy: $this->restartPolicy(),
            lifecycle: $this->lifecycle(),
            restartSleeper: $sleeper ?? $this->sleeper,
            clock: $this->clock,
        );

        return $this->subject;
    }

    private function restartPolicy(): RestartPolicy
    {
        return new RestartPolicy(
            new ExponentialBackoff(
                base: 0.5,
                max: 30.0,
                jitter: 0.0,
            ),
            earlyEndMilliseconds: 60_000,
        );
    }

    private function lifecycle(): TaskLifecycle
    {
        return new TaskLifecycle(new EventLogger(
            $this->eventLog,
            EventLogPolicy::default(),
        ));
    }

    private function start(SwooleBackgroundTasks $subject): void
    {
        Coroutine\run(static function () use ($subject): void {
            $subject->start();
        });

        self::assertFalse(
            $this->hasRunAway,
            'The task kept being started after it should have stopped.',
        );
    }
}
