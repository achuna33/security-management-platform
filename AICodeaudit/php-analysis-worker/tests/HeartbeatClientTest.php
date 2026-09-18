<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\Heartbeat\HeartbeatClient;
use PHPUnit\Framework\TestCase;

final class HeartbeatClientTest extends TestCase
{
    public function testSendOncePostsTokenAndRequiredFields(): void
    {
        $capture = tempnam(sys_get_temp_dir(), 'hb-cap-');
        $stub = tempnam(sys_get_temp_dir(), 'hb-stub-');
        file_put_contents($stub, '<?php
$raw = file_get_contents("php://input");
file_put_contents(getenv("HB_CAPTURE"), json_encode([
    "token" => $_SERVER["HTTP_X_HEARTBEAT_TOKEN"] ?? "",
    "body" => $raw,
]));
http_response_code(200);
header("Content-Type: application/json");
echo "{\"accepted\":true,\"serverTime\":1,\"intervalSeconds\":15}";
');
        $port = self::freePort();
        $cmd = sprintf(
            'HB_CAPTURE=%s php -S 127.0.0.1:%d %s',
            escapeshellarg($capture),
            $port,
            escapeshellarg($stub)
        );
        $proc = proc_open($cmd, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        self::assertIsResource($proc);
        usleep(200000);
        try {
            $client = new HeartbeatClient(
                'http://127.0.0.1:' . $port,
                'hb-secret',
                15,
                18087,
                'boot-php-1',
                'php-analysis-worker',
            );
            self::assertTrue($client->sendOnce(false));
            $captured = json_decode((string) file_get_contents($capture), true);
            self::assertIsArray($captured);
            self::assertSame('hb-secret', $captured['token']);
            $body = json_decode((string) $captured['body'], true);
            self::assertSame('PHP_SAST', $body['engineCode']);
            self::assertSame('php-analysis-worker:18087', $body['instanceKey']);
            self::assertSame('boot-php-1', $body['bootId']);
            self::assertSame('php-analysis-worker', $body['hostname']);
            self::assertSame(18087, $body['port']);
        } finally {
            proc_terminate($proc);
            proc_close($proc);
            @unlink($stub);
            @unlink($capture);
        }
    }

    public function testEmptyUrlDoesNotPost(): void
    {
        $client = new HeartbeatClient('', 'tok', 15, 18087, 'boot', 'host');
        self::assertFalse($client->sendOnce(false));
    }

    public function testStub5xxDoesNotThrow(): void
    {
        $stub = tempnam(sys_get_temp_dir(), 'hb-stub5-');
        file_put_contents($stub, '<?php http_response_code(500); echo "no";');
        $port = self::freePort();
        $proc = proc_open(
            sprintf('php -S 127.0.0.1:%d %s', $port, escapeshellarg($stub)),
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes
        );
        usleep(200000);
        try {
            $client = new HeartbeatClient('http://127.0.0.1:' . $port, 'tok', 15, 18087, 'boot', 'host');
            self::assertFalse($client->sendOnce(false));
        } finally {
            proc_terminate($proc);
            proc_close($proc);
            @unlink($stub);
        }
    }

    public function testOnceCliPostsToStub(): void
    {
        $capture = tempnam(sys_get_temp_dir(), 'hb-cli-cap-');
        $stub = tempnam(sys_get_temp_dir(), 'hb-cli-stub-');
        file_put_contents($stub, '<?php
$raw = file_get_contents("php://input");
file_put_contents(getenv("HB_CAPTURE"), json_encode([
    "token" => $_SERVER["HTTP_X_HEARTBEAT_TOKEN"] ?? "",
    "body" => $raw,
]));
http_response_code(200);
header("Content-Type: application/json");
echo "{\"accepted\":true,\"serverTime\":1,\"intervalSeconds\":15}";
');
        $port = self::freePort();
        $server = proc_open(
            sprintf(
                'HB_CAPTURE=%s php -S 127.0.0.1:%d %s',
                escapeshellarg($capture),
                $port,
                escapeshellarg($stub)
            ),
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes
        );
        self::assertIsResource($server);
        usleep(200000);
        $cli = dirname(__DIR__) . '/bin/heartbeat.php';
        self::assertFileExists($cli);
        try {
            $cmd = sprintf(
                'ENGINE_HEARTBEAT_SERVER_URL=%s ENGINE_HEARTBEAT_TOKEN=%s PHP_WORKER_PORT=18087 php %s --once',
                escapeshellarg('http://127.0.0.1:' . $port),
                escapeshellarg('hb-secret'),
                escapeshellarg($cli)
            );
            $cliProc = proc_open($cmd, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $cliPipes);
            self::assertIsResource($cliProc);
            $status = proc_close($cliProc);
            self::assertSame(0, $status);
            $captured = json_decode((string) file_get_contents($capture), true);
            self::assertIsArray($captured);
            self::assertSame('hb-secret', $captured['token']);
            $body = json_decode((string) $captured['body'], true);
            self::assertIsArray($body);
            self::assertSame('PHP_SAST', $body['engineCode']);
            self::assertSame(18087, $body['port']);
            self::assertNotSame('', $body['instanceKey'] ?? '');
            self::assertNotSame('', $body['bootId'] ?? '');
            self::assertNotSame('', $body['hostname'] ?? '');
            self::assertStringContainsString(':18087', (string) $body['instanceKey']);
        } finally {
            proc_terminate($server);
            proc_close($server);
            @unlink($stub);
            @unlink($capture);
        }
    }

    private static function freePort(): int
    {
        $sock = stream_socket_server('tcp://127.0.0.1:0');
        $name = stream_socket_get_name($sock, false);
        fclose($sock);
        return (int) explode(':', $name)[1];
    }
}
