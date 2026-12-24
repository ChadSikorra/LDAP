<?php

declare(strict_types=1);

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber;

use FreeDSx\Ldap\Server\Logging\ConnectionContext;
use FreeDSx\Ldap\Server\ServerRunner\RunnerConfiguration;
use FreeDSx\Ldap\Server\ServerRunner\ServerRunnerInterface;
use FreeDSx\Ldap\Server\SocketServerFactory;
use FreeDSx\Socket\Socket;
use FreeDSx\Socket\Spike\Loop;
use FreeDSx\Socket\Spike\NativePoller;
use FreeDSx\Socket\Spike\SelectPoller;
use Throwable;

final class FiberServerRunner implements ServerRunnerInterface
{
    private int $active = 0;

    private int $cap = PHP_INT_MAX;

    public function __construct(
        private readonly RunnerConfiguration $configuration,
        private readonly SocketServerFactory $socketServerFactory,
    ) {}

    public function run(): void
    {
        FiberPdoConnectionProvider::$instance?->reset();
        $poller = new SelectPoller();
        if (getenv('FIBER_POLLER') === 'native') {
            $poller = new NativePoller();
            fwrite(STDERR, 'poller ' . $poller->backend() . "\n");
        } else {
            $this->cap = PHP_OS_FAMILY === 'Windows' ? 250 : 1000;
            fwrite(STDERR, "poller select, cap $this->cap\n");
        }

        $loop = new Loop($poller);
        $loop->onFiberEnd(static fn(int $id) => FiberPdoConnectionProvider::$instance?->release($id));
        $loop->spawn(fn() => $this->accept($loop));
        $loop->run();
    }

    private function accept(Loop $loop): void
    {
        $server = $this->socketServerFactory->makeAndBind();
        $listener = (fn() => $this->socket)->call($server);
        $this->configuration->options()->getOnServerReady()?->__invoke();
        while (true) {
            if (!$loop->await($listener, false, null)) {
                continue;
            }
            while (($socket = $server->accept(0.0)) !== null) {
                $server->removeClient($socket);
                if ($this->active >= $this->cap) {
                    $socket->close();

                    continue;
                }
                $this->active++;
                $loop->spawn(fn() => $this->handle($loop, $socket));
            }
        }
    }

    private function handle(Loop $loop, Socket $socket): void
    {
        $stream = (fn() => $this->socket)->call($socket);
        $streamId = (int) $stream;
        stream_set_blocking($stream, false);
        stream_set_read_buffer($stream, 0);

        try {
            if ($this->socketServerFactory->isTlsHandshakeDeferred()) {
                $socket->encrypt(true);
            }
            $this->configuration->protocolFactory()->make(
                $socket,
                ConnectionContext::forSocket($socket, connId: $streamId),
            )->handle();
        } catch (Throwable $e) {
            fwrite(STDERR, 'client: ' . $e->getMessage() . "\n");
        } finally {
            $loop->forget($streamId);
            $socket->close();
            $this->active--;
        }
    }
}
