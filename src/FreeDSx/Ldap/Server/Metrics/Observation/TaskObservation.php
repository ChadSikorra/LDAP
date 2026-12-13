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

namespace FreeDSx\Ldap\Server\Metrics\Observation;

/**
 * A long-lived background task that started, failed, was restarted or stopped.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class TaskObservation
{
    /**
     * @param int $at when it happened (Unix timestamp).
     */
    public function __construct(
        public string $task,
        public TaskTransition $transition,
        public int $at,
    ) {}
}
