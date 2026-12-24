<?php

declare(strict_types=1);

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Operation\Request\ModifyRequest;
use FreeDSx\Ldap\Search\Filters;

require __DIR__ . '/../vendor/autoload.php';

[, $port, $tls, $mix, $seconds, $worker] = $argv;

$connect = static function () use ($port, $tls): LdapClient {
    $client = new LdapClient(
        (new ClientOptions())
            ->setServers(['127.0.0.1'])
            ->setPort((int) $port)
            ->setSslValidateCert(false)
            ->setUseSsl($tls === 'ldaps')
            ->setTimeoutRead(8),
    );
    $client->bind('cn=admin,dc=foo,dc=bar', '12345');

    return $client;
};

$client = $connect();
$dns = [];
foreach ($client->search(Operations::search(Filters::startsWith('cn', 'seed-1'), 'cn')->base('dc=foo,dc=bar')) as $entry) {
    $dns[] = (string) $entry->getDn();
}
mt_srand((int) $worker);

$run = static function (string $op) use (&$client, $connect, $dns): void {
    $dn = $dns[mt_rand(0, count($dns) - 1)];
    match ($op) {
        'read' => $client->readOrFail($dn),
        'search' => $client->search(Operations::search(Filters::startsWith('cn', 'seed-1'))->base('dc=foo,dc=bar')),
        'modify' => $client->sendAndReceive(new ModifyRequest($dn, Change::replace(new Attribute('description', 'v' . mt_rand())))),
        'connect' => $connect()->unbind(),
    };
};

$latencies = [];
$errors = [];
$warmUntil = hrtime(true) + 1_000_000_000;
$until = $warmUntil + (int) $seconds * 1_000_000_000;
while (($start = hrtime(true)) < $until) {
    $roll = mt_rand(1, 100);
    $op = $mix === 'read'
        ? 'read'
        : match (true) {
            $roll <= 65 => 'read',
            $roll <= 80 => 'search',
            $roll <= 90 => 'modify',
            default => 'connect',
        };
    try {
        $run($op);
        if ($start >= $warmUntil) {
            $latencies[$op][] = hrtime(true) - $start;
        }
    } catch (Throwable $e) {
        $key = $op . ': ' . $e::class . ': ' . $e->getMessage();
        $errors[$key] = ($errors[$key] ?? 0) + 1;
        $client = $connect();
    }
}

echo json_encode(['latencies' => $latencies, 'errors' => $errors]);
