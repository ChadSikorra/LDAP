<?php

declare(strict_types=1);

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber;

use FreeDSx\Ldap\Server\System\Clock\Sleeper\SleeperInterface;
use FreeDSx\Socket\Spike\Loop;

final class FiberSleeper implements SleeperInterface
{
    public function sleep(float $seconds): void
    {
        if (Loop::inFiber()) {
            Loop::$current->sleep($seconds);

            return;
        }
        usleep((int) ($seconds * 1_000_000));
    }
}
