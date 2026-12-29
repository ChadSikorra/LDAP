<?php

declare(strict_types=1);

use FreeDSx\Ldap\Server\ServerRunner\RunnerMode;
use Symfony\Component\Console\Output\ConsoleOutput;
use Tests\Performance\FreeDSx\Ldap\Config;
use Tests\Performance\FreeDSx\Ldap\Config\Backend;
use Tests\Performance\FreeDSx\Ldap\Config\FeatureLevel;
use Tests\Performance\FreeDSx\Ldap\Config\RunSettings;
use Tests\Performance\FreeDSx\Ldap\Config\SearchSettings;
use Tests\Performance\FreeDSx\Ldap\Config\SeedSettings;
use Tests\Performance\FreeDSx\Ldap\Config\ServerSettings;
use Tests\Performance\FreeDSx\Ldap\Report\Report;
use Tests\Performance\FreeDSx\Ldap\Server\ServerManager;
use Tests\Performance\FreeDSx\Ldap\Stats\StatsCollector;
use Tests\Performance\FreeDSx\Ldap\Stats\StatsSnapshot;
use Tests\Performance\FreeDSx\Ldap\Workload\Connector;
use Tests\Performance\FreeDSx\Ldap\Workload\Mix\WorkloadMix;
use Tests\Performance\FreeDSx\Ldap\Workload\WorkerFactory;
use Tests\Support\FreeDSx\Ldap\Server\Command\PasswordHash;

require getcwd() . '/vendor/autoload.php';
ini_set('memory_limit', '1G');

if ($argv[1] === 'child') {
    $config = unserialize((string) file_get_contents($argv[2]));
    $id = (int) $argv[3];
    mt_srand(1234 + $id);
    $connector = Connector::forConfig($config);
    $stats = new StatsCollector();
    $worker = (new WorkerFactory($config, new WorkloadMix($config->run->mix), $connector))->create($id, $stats);
    $client = $connector->connect();
    fwrite(STDOUT, '1');
    [$from, $until] = explode(' ', trim((string) fgets(STDIN)));
    $worker->run($client, (float) $from, (float) $until);
    $stats->stopRecording();
    $worker->disconnect($client);
    file_put_contents($argv[4], serialize($stats->snapshot(0.0)));
    exit(0);
}

$o = getopt('', ['features:', 'runner:', 'clients:', 'duration:', 'seed:', 'hash:', 'port:', 'mix:', 'no-jit']);
$features = FeatureLevel::from($o['features'] ?? 'baseline');
$seed = (int) ($o['seed'] ?? 1000);
$jit = !isset($o['no-jit']);
$config = new Config(
    server: new ServerSettings(
        backend: Backend::from('sqlite'),
        runner: RunnerMode::from($o['runner'] ?? 'fiber'),
        port: (int) ($o['port'] ?? 10391),
        journal: $features->journal(),
        tls: $features->tls(),
        passwordHash: PasswordHash::from($o['hash'] ?? 'ssha'),
        passwordPolicy: $features->passwordPolicy(),
    ),
    run: new RunSettings(
        clients: (int) ($o['clients'] ?? 8),
        duration: (int) ($o['duration'] ?? 10),
        warmup: 2,
        mix: $o['mix'] ?? $features->mix(),
        jit: $jit,
    ),
    seed: new SeedSettings(entries: $seed),
    search: new SearchSettings(value: SearchSettings::valueFor($seed)),
);

$server = new ServerManager($config, 60);
$began = microtime(true);
$server->start();
printf(
    "== %s PHP %s | %s | %d entries | %s | jit=%s | started and seeded in %.1fs\n",
    PHP_OS_FAMILY,
    PHP_VERSION,
    $features->value,
    $seed,
    $config->server->passwordHash->value,
    $jit ? 'on' : 'off',
    microtime(true) - $began,
);

$dir = sys_get_temp_dir() . '/fiber-load-' . getmypid();
mkdir($dir);
file_put_contents("$dir/config", serialize($config));
$flags = $jit
    ? ['-dopcache.enable_cli=1', '-dopcache.jit_buffer_size=128M', '-dopcache.jit=function']
    : ['-dopcache.enable_cli=1', '-dopcache.jit=disable'];
$children = [];
for ($i = 0; $i < $config->run->clients; $i++) {
    $process = proc_open(
        [PHP_BINARY, ...$flags, __FILE__, 'child', "$dir/config", (string) $i, "$dir/$i"],
        [['pipe', 'r'], ['pipe', 'w'], STDERR],
        $pipes,
        getcwd(),
        null,
        ['bypass_shell' => true],
    );
    $children[] = [$process, $pipes];
}
foreach ($children as $i => [, $pipes]) {
    if (fread($pipes[1], 1) !== '1') {
        fwrite(STDERR, "client $i did not connect\n");
    }
}
$from = microtime(true) + 2;
foreach ($children as [, $pipes]) {
    fwrite($pipes[0], sprintf("%.6f %.6f\n", $from, $from + $config->run->duration));
}
$snapshots = [];
foreach ($children as $i => [$process, $pipes]) {
    fclose($pipes[0]);
    stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    $code = proc_close($process);
    if ($code !== 0 || !is_file("$dir/$i")) {
        fwrite(STDERR, "client $i ended with $code\n");
        continue;
    }
    $snapshots[] = unserialize((string) file_get_contents("$dir/$i"), ['allowed_classes' => [StatsSnapshot::class]]);
    unlink("$dir/$i");
}
$elapsed = microtime(true) - $from;
unlink("$dir/config");
rmdir($dir);
(new Report($config, new WorkloadMix($config->run->mix), StatsSnapshot::merge($snapshots, $elapsed)))->render(new ConsoleOutput());
$diagnostics = $server->diagnostics();
echo $diagnostics === '' ? "server output: none\n" : "server output:\n" . substr($diagnostics, -1500) . "\n";
$server->stop();
