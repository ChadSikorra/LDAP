<?php

declare(strict_types=1);

use FreeDSx\EventLoop\EventLoop;

require getenv('VENDOR') . '/autoload.php';

final class Worker
{
    public mixed $process;

    public mixed $in;

    public mixed $out;

    public int $pid;

    public function __construct(
        private readonly EventLoop $loop,
        private readonly string $transport,
        array $options = [],
        array $flags = [],
    ) {
        $listener = null;
        $token = bin2hex(random_bytes(16));
        $environment = getenv();
        if ($transport === 'tcp') {
            $listener = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
            $environment['WORKER_ADDRESS'] = stream_socket_get_name($listener, false);
            $environment['WORKER_TOKEN'] = $token;
        }
        $null = PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null';
        $this->process = proc_open(
            [PHP_BINARY, __DIR__ . '/worker-child.php', $transport, ...$flags],
            match ($transport) {
                'one' => [['socket'], ['file', $null, 'w'], STDERR],
                'two' => [['socket'], ['socket'], STDERR],
                'tcp' => [['file', $null, 'r'], ['file', $null, 'w'], STDERR],
            },
            $pipes,
            null,
            $environment,
            $options + ['bypass_shell' => true],
        );
        $this->pid = proc_get_status($this->process)['pid'];
        if ($listener !== null) {
            $loop->awaitReadable($listener, 5.0);
            $loop->release($listener);
            $pipes = [stream_socket_accept($listener, 0)];
            fclose($listener);
        }
        $this->in = $pipes[0];
        $this->out = $pipes[1] ?? $pipes[0];
        foreach ([$this->in, $this->out] as $stream) {
            stream_set_blocking($stream, false);
            stream_set_read_buffer($stream, 0);
        }
        if ($listener !== null && $this->read(32) !== $token) {
            throw new RuntimeException('wrong token');
        }
    }

    public function ask(string $message): string
    {
        $data = pack('N', strlen($message)) . $message;
        while ($data !== '') {
            $written = @fwrite($this->in, $data);
            if ($written === false) {
                throw new RuntimeException('worker gone (write)');
            }
            $data = substr($data, $written);
            if ($data !== '') {
                $this->loop->awaitWritable($this->in);
            }
        }

        return $this->read(unpack('N', $this->read(4))[1]);
    }

    public function close(): void
    {
        foreach ($this->in === $this->out ? [$this->in] : [$this->in, $this->out] as $stream) {
            $this->loop->release($stream);
            fclose($stream);
        }
    }

    public function isRunning(): bool
    {
        return proc_get_status($this->process)['running'];
    }

    private function read(int $length): string
    {
        $data = '';
        while (strlen($data) < $length) {
            $chunk = @fread($this->out, $length - strlen($data));
            if (is_string($chunk) && $chunk !== '') {
                $data .= $chunk;

                continue;
            }
            if ($chunk === false || feof($this->out)) {
                throw new RuntimeException('worker gone (read)');
            }
            $this->loop->awaitReadable($this->out);
        }

        return $data;
    }
}
