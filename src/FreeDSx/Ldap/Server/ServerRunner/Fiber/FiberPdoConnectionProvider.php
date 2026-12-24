<?php

declare(strict_types=1);

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber;

use Closure;
use Fiber;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoConnectionProviderInterface;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Connection\PdoTxState;
use PDO;

final class FiberPdoConnectionProvider implements PdoConnectionProviderInterface
{
    public static ?self $instance = null;

    private array $connections = [];

    private array $txStates = [];

    private array $releaseListeners = [];

    private readonly bool $isShared;

    public function __construct(private readonly Closure $factory)
    {
        self::$instance = $this;
        $this->isShared = getenv('SPIKE_SHARED_READS') === '1';
    }

    public function get(): PDO
    {
        $id = $this->id();
        if (isset($this->txStates[$id]) && $this->txStates[$id]->isReplaceable()) {
            $this->release($id);
        }
        if (isset($this->txStates[$id])) {
            $this->txStates[$id]->assertUsable();
        }
        if (!isset($this->connections[$id])) {
            $this->connections[$id] = ($this->factory)();
            $this->txStates[$id] = new PdoTxState();
        }

        return $this->connections[$id];
    }

    public function onConnectionReleased(Closure $listener): void
    {
        $this->releaseListeners[] = $listener;
    }

    public function txState(): PdoTxState
    {
        $id = $this->id();
        if (!isset($this->txStates[$id])) {
            $this->get();
        }

        return $this->txStates[$id];
    }

    public function reset(): void
    {
        foreach (array_keys($this->connections) as $id) {
            $this->release($id);
        }
    }

    public function discard(): void
    {
        $id = $this->id();
        if (isset($this->txStates[$id])) {
            $this->txStates[$id]->lost = true;
        }
    }

    public function release(int $id): void
    {
        $pdo = $this->connections[$id] ?? null;
        unset($this->connections[$id], $this->txStates[$id]);
        if ($pdo === null) {
            return;
        }
        foreach ($this->releaseListeners as $listener) {
            $listener($pdo);
        }
    }

    private function id(): int
    {
        $fiber = Fiber::getCurrent();

        return $fiber === null || $this->isShared
            ? 0
            : spl_object_id($fiber);
    }
}
