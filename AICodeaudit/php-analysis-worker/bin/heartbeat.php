#!/usr/bin/env php
<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use AICodeaudit\PhpAnalysisWorker\Heartbeat\HeartbeatClient;

$once = in_array('--once', $argv, true);
$client = HeartbeatClient::fromEnv();

if ($client->serverUrl() === '') {
    fwrite(STDERR, "ENGINE_HEARTBEAT_SERVER_URL empty; heartbeat client not started\n");
    exit($once ? 0 : 0);
}

$running = true;
if (function_exists('pcntl_signal')) {
    pcntl_async_signals(true);
    $stop = static function () use (&$running, $client): void {
        $running = false;
        $client->sendOnce(true);
    };
    pcntl_signal(SIGTERM, $stop);
    pcntl_signal(SIGINT, $stop);
}

if ($once) {
    $client->sendOnce(false);
    exit(0);
}

// 失败统计与限频日志由 HeartbeatClient::recordOutcome 统一维护（含 meta 上报）
while ($running) {
    $ok = $client->sendOnce(false);
    $fails = $client->failsStreak();
    if ($ok) {
        $delay = (int) ($client->intervalSeconds() * (0.8 + (mt_rand(0, 400) / 1000)));
    } else {
        $delay = min(60, $client->intervalSeconds() * (2 ** min($fails, 3)));
    }
    sleep(max(1, $delay));
}
