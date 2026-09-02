<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Schema;

final class FactsDocument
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
    private array $parseErrors = [];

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

    public function addParseError(string $file, string $message, int $line = 0): void
    {
        $this->parseErrors[] = [
            'file' => $file,
            'line' => $line,
            'message' => $message,
        ];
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
            'parseErrors' => $this->parseErrors,
        ];
    }
}
