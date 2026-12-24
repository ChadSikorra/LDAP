<?php

declare(strict_types=1);

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Writer;

use Fiber;
use Swoole\Coroutine;

final class WriteScope
{
    private ?int $owner = null;

    private int $depth = 0;

    public function enter(): void
    {
        $this->owner = self::me();
        $this->depth++;
    }

    public function leave(): void
    {
        $this->depth--;

        if ($this->depth === 0) {
            $this->owner = null;
        }
    }

    public function isActive(): bool
    {
        return $this->depth > 0
            && $this->owner === self::me();
    }

    private static function me(): int
    {
        $fiber = Fiber::getCurrent();
        if ($fiber !== null) {
            return spl_object_id($fiber);
        }

        return class_exists(Coroutine::class, false)
            ? Coroutine::getCid()
            : -1;
    }
}
