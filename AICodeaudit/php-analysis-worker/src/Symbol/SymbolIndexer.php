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
        $index->buildHierarchyIndexes();
        $index->buildReturnTypesIndex();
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
                // T-04 文件级 Source 遮蔽：文件 → 命名空间映射（resolveFunctionTargetFor）
                if ($file !== '' && !isset($index->fileNamespace[$file])) {
                    $index->fileNamespace[$file] = (string) ($symbol['namespace'] ?? '');
                }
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
            $resolved = $this->resolveCalleeTargets($index, $kind, $to, $from, $call);
            if ($resolved !== []) {
                $call['calleeLogicalId'] = $resolved[0];
                if (count($resolved) > 1) {
                    // M-P1 多态/动态多目标：主目标 + 备选（图侧扇出语义，v1.2 契约）
                    $call['alternateCallees'] = array_slice($resolved, 1);
                    $call['polymorphic'] = true;
                }
                if (($call['confidence'] ?? '') === 'LOW') {
                    // 解析成功的边不再是低置信（原本仅因目标动态而 LOW 的）
                    $call['confidence'] = 'MEDIUM';
                }
            }
        }
        unset($call);
    }

    /**
     * 调用目标解析（M-P1 扩展）：返回 logicalId 列表（多态/动态多目标）。
     *
     * @param array<string, mixed> $call 携带 extractor 提示（receiverType/methodNameLiteral/dynamicName/classLiteral/functionNameLiteral）
     * @return list<string>
     */
    private function resolveCalleeTargets(SymbolIndex $index, string $kind, string $to, string $from, array $call): array
    {
        if ($to === '' || $to === '<dynamic>') {
            $to = '';
        }
        if ($kind === 'function') {
            $literal = (string) ($call['functionNameLiteral'] ?? '');
            $target = $literal !== '' ? $literal : $to;
            if ($target === '') {
                return [];
            }
            $file = (string) ($call['file'] ?? '');
            $id = $file !== '' ? $index->resolveFunctionTargetFor($file, $target) : null;
            if ($id === null) {
                $id = $index->resolveFunctionTarget($target);
            }
            return $id !== null ? [$id] : [];
        }
        if ($kind === 'static') {
            $class = (string) ($call['classLiteral'] ?? '');
            if ($class === '') {
                $sep = strpos($to, '::');
                if ($sep === false) {
                    return [];
                }
                $class = substr($to, 0, $sep);
            }
            $method = '';
            $sep = strpos($to, '::');
            if ($sep !== false) {
                $method = substr($to, $sep + 2);
            }
            if ($method === '') {
                return [];
            }
            $callerClass = $this->classOfCaller($index, $from);
            // M-defect3 static:: 晚静态绑定：运行时类不可静态确定 → 与实例多态同口径，
            // 返回定义类+子类覆写的 may 并集（alternateCallees 扇出）。extractor 侧
            // qualifyName 保留 'static' 字面（self/parent 绑定定义类，不走 LSB）。
            if (strtolower($class) === 'static') {
                if ($callerClass === null) {
                    return [];
                }
                return $index->resolveLateStaticBindingTargets($callerClass, $method);
            }
            $classFqcn = $index->resolveTypeHintToFqcn($class, $callerClass);
            $id = $this->resolveStaticClass($index, $classFqcn, $method);
            if ($id === null && $classFqcn !== $class) {
                $id = $this->resolveStaticClass($index, $class, $method);
            }
            if ($id === null) {
                // M-defect4 __callStatic 兜底：未定义静态方法 → 最近祖先的 __callStatic
                return $index->magicCallStaticFallback($classFqcn !== '' ? $classFqcn : $class, $method);
            }
            return [$id];
        }
        if ($kind === 'instance') {
            // 1) $this->method()（类内，含 trait 合并与父类）
            if (preg_match('/^\$this->(\w+)$/i', $to, $m) === 1) {
                $callerClass = $this->classOfCaller($index, $from);
                if ($callerClass !== null) {
                    $targets = $index->resolveInstanceTargets($callerClass, $m[1]);
                    if ($targets !== []) {
                        return $targets;
                    }
                    // 类内未命中且无 __call：保持未解析（父类在外部文件时由 receiverType 路径兜底）
                }
            }
            $receiverType = (string) ($call['receiverType'] ?? '');
            if ($receiverType === '') {
                // P1 二段解析：接收者来自「调用赋值」（$var = $obj->method(); $var->other()）
                // 或链式调用（$typed->factory()->handle()）——按全局返回类型表取类型并集
                $returnOf = $call['receiverReturnOf'] ?? null;
                if (is_array($returnOf) && isset($returnOf['target'])) {
                    $callerClass = $this->classOfCaller($index, $from);
                    $methodLower = strtolower((string) ($call['methodNameLiteral'] ?? ''));
                    if ($methodLower === '' && preg_match('/->(\$?\w+)$/i', $to, $m) === 1 && $m[1][0] !== '$') {
                        $methodLower = strtolower($m[1]);
                    }
                    if ($methodLower !== '') {
                        foreach ($index->returnTypesOfCall((string) $returnOf['target'], $callerClass) as $type) {
                            $targets = $index->resolveInstanceTargets($type, $methodLower);
                            if ($targets !== []) {
                                return $targets;
                            }
                        }
                    }
                }
                return [];
            }
            $methodName = (string) ($call['methodNameLiteral'] ?? '');
            if ($methodName === '') {
                if ($to !== '' && preg_match('/->(\$?\w+)$/i', $to, $m) === 1 && $m[1][0] !== '$') {
                    $methodName = $m[1];
                } elseif ($to !== '' && preg_match('/^\w+$/', $to) === 1) {
                    // 链式调用的 to 是裸方法名（接收者为调用表达式时 extractor 无接收者文本），
                    // 有 receiverType/receiverReturnOf 提示时不落入动态名扇出（假多态边）
                    $methodName = $to;
                }
            }
            if ($methodName !== '') {
                // 2) 已知接收类型 + 方法名：精确或多态实现并集
                return $index->resolveInstanceTargets($receiverType, $methodName);
            }
            // 3) 动态方法名（未知字面量）：接收类型全部 public 方法候选（扇出上限内）
            $candidates = $index->publicMethodTargets($receiverType);
            if ($candidates !== []) {
                return $candidates;
            }
            return [];
        }
        return [];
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
        $resolved = $index->resolveTypeHintToFqcn($class, null);
        $classLower = strtolower(ltrim($resolved, '\\'));
        if (isset($index->classesByFqcn[$classLower])) {
            return $resolved;
        }
        return null;
    }
}
