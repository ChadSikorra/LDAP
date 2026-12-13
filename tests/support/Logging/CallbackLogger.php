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

namespace Tests\Support\FreeDSx\Ldap\Logging;

use Closure;
use Psr\Log\AbstractLogger;
use Psr\Log\LoggerInterface;
use Stringable;

/**
 * Passes each record to another logger, then runs a callback with its context, as something handled mid-write would.
 */
final class CallbackLogger extends AbstractLogger
{
    /**
     * @param Closure(array<array-key, mixed>): void $afterLog
     */
    public function __construct(
        private readonly LoggerInterface $logger,
        private readonly Closure $afterLog,
    ) {}

    /**
     * @param mixed[] $context
     */
    public function log(
        $level,
        Stringable|string $message,
        array $context = [],
    ): void {
        $this->logger->log(
            $level,
            $message,
            $context,
        );
        ($this->afterLog)($context);
    }
}
