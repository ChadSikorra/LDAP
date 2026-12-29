<?php
$b = function (string $n, int $times, string $unit, callable $f) { $best = INF; for ($r = 0; $r < 3; $r++) { $t = hrtime(true); $f($times); $best = min($best, hrtime(true) - $t); } printf("%s=%.2f ", $n, $best / $times / ($unit === 'us' ? 1e3 : 1e6)); };
printf("%s %s %s %s: ", PHP_OS_FAMILY, PHP_VERSION, php_uname('m'), $argv[1]);
class P { public array $k = []; public function __construct(public string $n, public ?P $p = null) {} public function name(): string { return strtolower($this->n); } }
$b('objects_us', 200000, 'us', function (int $n) { $p = null; for ($i = 0; $i < $n; $i++) { $q = new P('Cn' . $i, $i % 50 ? $p : null); $q->k[$q->name()] = [$i, substr($q->n, 1)]; $p = $q; } });
$b('strings_us', 200000, 'us', function (int $n) { $s = str_repeat("\x30\x0c\x02\x01\x05\x04\x03abc", 20); $x = 0; for ($i = 0; $i < $n; $i++) { $x += ord($s[$i % 200]); $y = substr($s, $i % 100, 10) . chr($x & 127); } });
$f = sys_get_temp_dir() . '/base3-' . getmypid() . '.sqlite'; $d = new PDO("sqlite:$f"); $d->exec('PRAGMA journal_mode=WAL'); $d->exec('PRAGMA synchronous=NORMAL'); $d->exec('CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)');
$b('commit_us', 200, 'us', function (int $n) use ($d) { for ($i = 0; $i < $n; $i++) $d->exec("INSERT INTO t (v) VALUES ('" . str_repeat('x', 500) . "')"); });
$s = $d->prepare('SELECT v FROM t WHERE id = ?'); $b('read_us', 10000, 'us', function (int $n) use ($s) { for ($i = 0; $i < $n; $i++) { $s->execute([$i % 200 + 1]); $s->fetchAll(); } });
$b('prepare_us', 5000, 'us', function (int $n) use ($d) { for ($i = 0; $i < $n; $i++) { $q = $d->prepare('SELECT v FROM t WHERE id = ? AND v <> ?'); $q->execute([5, 'a']); $q->fetchAll(); } });
$s = $q = $d = null; unlink($f);
$l = stream_socket_server('tcp://127.0.0.1:0'); $c = stream_socket_client('tcp://' . stream_socket_get_name($l, false)); $a = stream_socket_accept($l);
$b('roundtrip_us', 5000, 'us', function (int $n) use ($c, $a) { for ($i = 0; $i < $n; $i++) { fwrite($c, 'x'); fread($a, 1); fwrite($a, 'y'); fread($c, 1); } });
$b('select_us', 5000, 'us', function (int $n) use ($c) { for ($i = 0; $i < $n; $i++) { $r = null; $w = [$c]; $e = null; stream_select($r, $w, $e, 0); } });
$b('hrtime_us', 100000, 'us', function (int $n) { for ($i = 0; $i < $n; $i++) hrtime(true); });
$b('fiber_us', 50000, 'us', function (int $n) { $f = new Fiber(function () { while (true) Fiber::suspend(); }); $f->start(); for ($i = 0; $i < $n; $i++) $f->resume(); });
echo "\n";
