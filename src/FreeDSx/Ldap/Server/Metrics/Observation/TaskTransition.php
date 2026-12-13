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
 * A change in whether a long-lived background task is running.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
enum TaskTransition: string
{
    case Started = 'started';

    /**
     * The task ended before shutdown and waits to start again.
     */
    case Failed = 'failed';

    case Restarted = 'restarted';

    case Stopped = 'stopped';
}
