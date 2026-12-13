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

namespace FreeDSx\Ldap\Server\Metrics\Snapshot;

use FreeDSx\Ldap\Server\Metrics\Observation\TaskObservation;
use FreeDSx\Ldap\Server\Metrics\Observation\TaskState;
use FreeDSx\Ldap\Server\Metrics\Observation\TaskTransition;

use function is_string;

/**
 * Whether a long-lived background task is running, and how often it failed and was restarted.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class TaskMetrics
{
    /**
     * @param int $lastFailureAt Last time the task failed (Unix timestamp), or 0 when it never has.
     */
    public function __construct(
        public TaskState $state,
        public int $restarts = 0,
        public int $failures = 0,
        public int $lastFailureAt = 0,
    ) {}

    public function after(TaskObservation $observation): self
    {
        $hasFailed = $observation->transition === TaskTransition::Failed;

        return new self(
            state: TaskState::after($observation->transition),
            restarts: $observation->transition === TaskTransition::Restarted
                ? $this->restarts + 1
                : $this->restarts,
            failures: $hasFailed
                ? $this->failures + 1
                : $this->failures,
            lastFailureAt: $hasFailed
                ? $observation->at
                : $this->lastFailureAt,
        );
    }

    /**
     * @return array<string, int|string>
     */
    public function toArray(): array
    {
        return [
            'state' => $this->state->value,
            'restarts' => $this->restarts,
            'failures' => $this->failures,
            'last_failure_at' => $this->lastFailureAt,
        ];
    }

    /**
     * Returns null when the data names no known state.
     *
     * @param array<array-key, mixed> $data
     */
    public static function fromArray(array $data): ?self
    {
        $state = $data['state'] ?? null;
        $state = is_string($state)
            ? TaskState::tryFrom($state)
            : null;

        if ($state === null) {
            return null;
        }

        return new self(
            state: $state,
            restarts: SnapshotValue::toInt($data['restarts'] ?? null),
            failures: SnapshotValue::toInt($data['failures'] ?? null),
            lastFailureAt: SnapshotValue::toInt($data['last_failure_at'] ?? null),
        );
    }
}
