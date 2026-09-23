<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Schema;

use AICodeaudit\PhpAnalysisWorker\Symbol\FactsSymbolsAccess;

final class FactsDocument implements FactsSymbolsAccess
{
    /**
     * @param array<string, mixed> $project
     */
    public function __construct(private array $project)
    {
    }

    /** @var list<array<string, mixed>> */
    private array $symbols = [];

    /** @var list<array<string, mixed>> */
    private array $routes = [];

    /** @var list<array<string, mixed>> */
    private array $calls = [];

    /** @var list<array<string, mixed>> */
    private array $findings = [];

    /** @var list<array<string, mixed>> */
    private array $parseErrors = [];

    /** @var list<array<string, mixed>> */
    private array $warnings = [];

    /**
     * @param array<string, mixed> $symbol
     */
    public function addSymbol(array $symbol): void
    {
        $this->symbols[] = $symbol;
    }

    /**
     * @param array<string, mixed> $route
     */
    public function addRoute(array $route): void
    {
        $this->routes[] = $route;
    }

    /**
     * @param array<string, mixed> $call
     */
    public function addCall(array $call): void
    {
        $this->calls[] = $call;
    }

    /**
     * @param array<string, mixed> $finding
     */
    public function addFinding(array $finding): void
    {
        $this->findings[] = $finding;
    }

    public function addParseError(string $file, string $message, int $line = 0): void
    {
        $this->parseErrors[] = [
            'file' => $file,
            'line' => $line,
            'message' => $message,
        ];
    }

    public function addWarning(string $code, string $message): void
    {
        $this->warnings[] = [
            'code' => $code,
            'message' => $message,
        ];
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function symbols(): array
    {
        return $this->symbols;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function calls(): array
    {
        return $this->calls;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function routes(): array
    {
        return $this->routes;
    }

    /**
     * @param list<array<string, mixed>> $symbols
     */
    public function replaceSymbols(array $symbols): void
    {
        $this->symbols = $symbols;
    }

    /**
     * @param list<array<string, mixed>> $calls
     */
    public function replaceCalls(array $calls): void
    {
        $this->calls = $calls;
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'schemaVersion' => 'php-facts-v1',
            'project' => $this->project,
            'symbols' => $this->symbols,
            'routes' => $this->routes,
            'calls' => $this->calls,
            'findings' => $this->findings,
            'parseErrors' => $this->parseErrors,
            'warnings' => $this->warnings,
        ];
    }
}
