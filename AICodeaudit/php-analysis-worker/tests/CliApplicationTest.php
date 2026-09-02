<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Tests;

use AICodeaudit\PhpAnalysisWorker\CliApplication;
use PHPUnit\Framework\TestCase;

final class CliApplicationTest extends TestCase
{
    public function testGeneratesLaravelFacts(): void
    {
        $project = __DIR__ . '/fixtures/laravel-demo';
        $output = sys_get_temp_dir() . '/php-facts-' . uniqid('', true) . '.json';

        $code = (new CliApplication())->run([
            'php-analyze',
            '--project',
            $project,
            '--output',
            $output,
            '--framework',
            'auto',
        ]);

        self::assertSame(0, $code);
        self::assertFileExists($output);

        $facts = json_decode((string) file_get_contents($output), true);
        self::assertIsArray($facts);
        self::assertSame('php-facts-v1', $facts['schemaVersion']);
        self::assertSame('PHP', $facts['project']['language']);
        self::assertSame('LARAVEL', $facts['project']['framework']);
        self::assertSame(['App\\' => 'app/'], $facts['project']['composer']['psr4']);

        self::assertNotEmpty($facts['symbols']);
        self::assertTrue($this->containsSymbol($facts['symbols'], 'method', 'App\\Http\\Controllers\\UserController::show'));

        self::assertNotEmpty($facts['routes']);
        self::assertSame('/users/{id}', $facts['routes'][0]['uri']);
        self::assertSame('UserController@show', $facts['routes'][0]['action']);

        self::assertTrue($this->containsCall($facts['calls'], 'DB::select'));
        self::assertSame([], $facts['parseErrors']);
    }

    /**
     * @param list<array<string, mixed>> $symbols
     */
    private function containsSymbol(array $symbols, string $kind, string $fqcn): bool
    {
        foreach ($symbols as $symbol) {
            if (($symbol['kind'] ?? null) === $kind && ($symbol['fqcn'] ?? null) === $fqcn) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param list<array<string, mixed>> $calls
     */
    private function containsCall(array $calls, string $target): bool
    {
        foreach ($calls as $call) {
            if (($call['to'] ?? null) === $target) {
                return true;
            }
        }
        return false;
    }
}
