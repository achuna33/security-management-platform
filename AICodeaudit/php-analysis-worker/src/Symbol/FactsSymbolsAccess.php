<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Symbol;

/** FactsDocument 的符号/调用访问门面（避免索引器直接依赖文档实现）。 */
interface FactsSymbolsAccess
{
    /** @return list<array<string, mixed>> */
    public function symbols(): array;

    /** @return list<array<string, mixed>> */
    public function calls(): array;

    /** @param list<array<string, mixed>> $symbols */
    public function replaceSymbols(array $symbols): void;

    /** @param list<array<string, mixed>> $calls */
    public function replaceCalls(array $calls): void;
}
