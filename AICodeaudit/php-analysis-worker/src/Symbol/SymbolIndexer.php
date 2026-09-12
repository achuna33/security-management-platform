<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Symbol;

/**
 * 符号索引器：为 facts 的 symbols 补 logicalId、合并 trait 方法、解析 calls 边。
 *
 * 解析策略（§6.4 调用类型矩阵）：
 * - function：精确 fqcn，其次唯一短名；
 * - static：类 fqcn（大小写不敏感）+ 方法，含单层父类回退；
 * - instance：仅 $this->method()（类内解析）；其余保持 unresolved + LOW 置信。
 */
final class SymbolIndexer
{
    public function build(FactsSymbolsAccess $facts): SymbolIndex
    {
        $index = new SymbolIndex();
        $symbols = $facts->symbols();
        $this->registerSymbols($index, $symbols);
        $this->mergeTraitMethods($index);
        $facts->replaceSymbols($symbols);

        $calls = $facts->calls();
        $this->resolveCalls($index, $calls);
        $facts->replaceCalls($calls);
        return $index;
    }

    /**
     * @param list<array<string, mixed>> $symbols
     */
    private function registerSymbols(SymbolIndex $index, array &$symbols): void
    {
        // §1.3.3 唯一性：同文件同名符号（单文件多类/类与函数同名）碰撞时，
        // 方法以短类名限定 Class::method（与 Taint\CallableCollector 同一规则，四处一致）
        $nameCounts = [];
        foreach ($symbols as $symbol) {
            $file = (string) ($symbol['file'] ?? '');
            $name = (string) ($symbol['name'] ?? '');
            if (($symbol['kind'] ?? '') !== 'class' && $name !== '') {
                $nameCounts[$file][$name] = ($nameCounts[$file][$name] ?? 0) + 1;
            }
        }
        foreach ($symbols as &$symbol) {
            $kind = $symbol['kind'] ?? '';
            $file = (string) ($symbol['file'] ?? '');
            $name = (string) ($symbol['name'] ?? '');
            if ($kind === 'class') {
                $fqcn = strtolower(ltrim((string) ($symbol['fqcn'] ?? ''), '\\'));
                if ($fqcn !== '') {
                    $index->classesByFqcn[$fqcn] = $symbol;
                    $short = strtolower((string) ($symbol['name'] ?? ''));
                    $index->classByShortName[$short] = isset($index->classByShortName[$short])
                        && $index->classByShortName[$short] !== $fqcn ? '' : $fqcn;
                }
                continue;
            }
            if ($name === '') {
                continue;
            }
            $collision = ($nameCounts[$file][$name] ?? 0) > 1;
            $classShort = '';
            $className = (string) ($symbol['className'] ?? $symbol['fqcn'] ?? '');
            if ($className !== '' && str_contains($className, '\\')) {
                $classShort = substr($className, strrpos($className, '\\') + 1);
            } else {
                $classShort = $className;
            }
            $symbol['logicalId'] = $index->methodLogicalId($file, $name,
                $collision && ($symbol['kind'] ?? '') === 'method' ? $classShort : null);
            $fqcnLower = strtolower(ltrim((string) ($symbol['fqcn'] ?? ''), '\\'));
            if ($kind === 'method') {
                $index->methodsByFqcn[$fqcnLower] = $symbol;
                $classLower = strtolower(ltrim((string) ($symbol['className'] ?? ''), '\\'));
                if ($classLower !== '') {
                    $index->methodsByClass[$classLower][strtolower($name)] = $symbol;
                }
            } elseif ($kind === 'function') {
                $index->functionsByFqcn[$fqcnLower] = $symbol;
                $short = strtolower($name);
                $index->functionByShortName[$short] = isset($index->functionByShortName[$short])
                    && $index->functionByShortName[$short] !== $fqcnLower ? '' : $fqcnLower;
            }
            $index->symbolByLogicalId[$symbol['logicalId']] = $symbol;
        }
        unset($symbol);
    }

    /**
     * trait 方法合并到使用类：类方法表补 trait 方法（logicalId 指向 trait 文件，
     * 与 §6.4「trait 方法映射到使用类」一致；同签名本类方法优先）。
     * TraitUse 记录的可能是短名（未解析 use 导入），FQCN 未命中时按尾部段回退。
     */
    private function mergeTraitMethods(SymbolIndex $index): void
    {
        foreach ($index->classesByFqcn as $classLower => $classSymbol) {
            $traits = $classSymbol['traits'] ?? [];
            if (!is_array($traits)) {
                continue;
            }
            foreach ($traits as $traitFqcn) {
                $traitLower = strtolower(ltrim((string) $traitFqcn, '\\'));
                $traitMethods = $index->methodsByClass[$traitLower]
                    ?? $this->traitMethodsBySuffix($index, $traitLower);
                foreach ($traitMethods as $methodLower => $traitMethod) {
                    if (isset($index->methodsByClass[$classLower][$methodLower])) {
                        continue;
                    }
                    $index->methodsByClass[$classLower][$methodLower] = $traitMethod;
                }
            }
        }
    }

    /** @return array<string, array<string, mixed>> */
    private function traitMethodsBySuffix(SymbolIndex $index, string $traitLower): array
    {
        foreach ($index->methodsByClass as $candidate => $methods) {
            if (str_ends_with($candidate, '\\' . $traitLower)) {
                return $methods;
            }
        }
        return [];
    }

    /**
     * @param list<array<string, mixed>> $calls
     */
    private function resolveCalls(SymbolIndex $index, array &$calls): void
    {
        foreach ($calls as &$call) {
            $file = (string) ($call['file'] ?? '');
            $from = (string) ($call['from'] ?? '');
            $call['callerLogicalId'] = $index->callerLogicalId($from, $file);

            $kind = (string) ($call['kind'] ?? '');
            $to = (string) ($call['to'] ?? '');
            $call['calleeLogicalId'] = $this->resolveCallee($index, $kind, $to, $from);
            if ($call['calleeLogicalId'] !== null && ($call['confidence'] ?? '') === 'LOW') {
                // 解析成功的边不再是低置信（原本仅因目标动态而 LOW 的）
                $call['confidence'] = 'MEDIUM';
            }
        }
        unset($call);
    }

    private function resolveCallee(SymbolIndex $index, string $kind, string $to, string $from): ?string
    {
        if ($to === '' || $to === '<dynamic>') {
            return null;
        }
        if ($kind === 'function') {
            return $index->resolveFunctionTarget($to);
        }
        if ($kind === 'static') {
            $sep = strpos($to, '::');
            if ($sep === false) {
                return null;
            }
            $class = substr($to, 0, $sep);
            $method = substr($to, $sep + 2);
            return $this->resolveStaticClass($index, $class, $method);
        }
        if ($kind === 'instance') {
            // 仅 $this->method()（类内）与 trait 内 $this 调用
            if (preg_match('/^\$this->(\w+)$/i', $to, $m) !== 1) {
                return null;
            }
            $callerClass = $this->classOfCaller($index, $from);
            return $callerClass !== null
                ? $index->resolveThisTarget($callerClass, $m[1])
                : null;
        }
        return null;
    }

    private function resolveStaticClass(SymbolIndex $index, string $class, string $method): ?string
    {
        $classLower = strtolower(ltrim($class, '\\'));
        if (isset($index->classesByFqcn[$classLower])) {
            return $index->resolveStaticTarget($class, $method);
        }
        $short = strtolower($class);
        if (str_contains($short, '\\')) {
            $short = substr($short, strrpos($short, '\\') + 1);
        }
        $fqcn = $index->classByShortName[$short] ?? null;
        if ($fqcn !== null && $fqcn !== '') {
            return $index->resolveStaticTarget($fqcn, $method);
        }
        return null;
    }

    private function classOfCaller(SymbolIndex $index, string $from): ?string
    {
        $sep = strpos($from, '::');
        if ($sep === false) {
            return null;
        }
        $class = substr($from, 0, $sep);
        $classLower = strtolower(ltrim($class, '\\'));
        return isset($index->classesByFqcn[$classLower]) ? $class : null;
    }
}
