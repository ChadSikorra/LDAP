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
use FreeDSx\Ldap\Server\Metrics\Recorder\InMemoryMetricsRecorder;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsDelta;
use FreeDSx\Ldap\Server\Metrics\Rollup\MetricsRollupCoordinator;
use FreeDSx\Ldap\Server\Metrics\Snapshot\JournalMetrics;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\PeriodicTaskRunner;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\Pcntl\TaskProcesses;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\PeriodicTask;
use FreeDSx\Ldap\Server\System\Process\BackgroundTask\TaskLifecycle;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Logging\RecordingLogger;
use Tests\Support\FreeDSx\Ldap\RequiresExtensionsTrait;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\Child\ScriptedChildReporters;
use Tests\Support\FreeDSx\Ldap\Server\System\Process\Child\UnforkedChildForker;

final class PeriodicTaskRunnerTest extends TestCase
{
    use RequiresExtensionsTrait;

    private InMemoryMetricsRecorder $recorder;

    private RecordingLogger $eventLog;

    private PeriodicTaskRunner $subject;

    protected function setUp(): void
    {
        $this->requirePcntl();
        $this->requirePosix();

        $this->recorder = new InMemoryMetricsRecorder();
        $this->eventLog = new RecordingLogger();
        $this->subject = $this->runnerWith(new UnforkedChildForker());
    }

    public function test_a_periodic_tasks_journal_prunes_are_counted_once_its_child_is_reaped(): void
    {
        $this->subject->tick();
        $beforeReaping = $this->recorder->snapshot()->journal->pruneSuccesses;
        $this->subject->tick();

        self::assertSame(
            0,
            $beforeReaping,
        );
        self::assertSame(
            1,
            $this->recorder->snapshot()->journal->pruneSuccesses,
        );
    }

    public function test_a_run_that_cannot_be_forked_is_logged_and_left_to_the_next_interval(): void
    {
        $forker = new UnforkedChildForker(failingStarts: 1);
        $runner = $this->runnerWith($forker);

        $runner->tick();
        $runner->tick();

        self::assertSame(
            [['not_started'], 1],
            [
                $this->eventLog->valuesOf(
                    ServerEvent::TaskFailed,
                    EventContext::REASON,
                ),
                $forker->starts,
            ],
        );
    }

    private function runnerWith(UnforkedChildForker $forker): PeriodicTaskRunner
    {
        return new PeriodicTaskRunner(
            new TaskProcesses(
                childForker: $forker,
                reporters: new ScriptedChildReporters(
                    new MetricsRollupCoordinator($this->recorder),
                    new MetricsDelta(journal: new JournalMetrics(pruneSuccesses: 1)),
                ),
            ),
            [new PeriodicTask(
                'journal-retention',
                0.0,
                static function (): void {},
            )],
            new TaskLifecycle(new EventLogger(
                $this->eventLog,
                EventLogPolicy::default(),
            )),
        );
    }
}
