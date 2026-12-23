<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Symbol;

/**
 * 跨文件符号索引：逻辑 ID、类/函数映射、调用解析。
 *
 * 逻辑签名约定（docs/php-commercial-grade-sast-execution-guide.md §1.3.3）：
 *   方法/函数节点 logicalId = php:相对路径#符号名（行号段可缺省）；
 *   文件顶层作用域 = php:相对路径#file-scope。
 * calls.from 的 "FQCN::method" 形态经本索引转换为 logicalId。
 */
final class SymbolIndex
{
    /** 继承链遍历上限（跨文件父类方法解析；单层回退会断多层继承链）。 */
    private const MAX_ANCESTOR_DEPTH = 16;

    /** @var array<string, array<string, mixed>> key: method symbol fqcn（FQCN::method）小写 */
    public array $methodsByFqcn = [];

    /** @var array<string, array<string, mixed>> key: function symbol fqcn 小写 */
    public array $functionsByFqcn = [];

    /** @var array<string, string> key: 函数短名小写 => fqcn（重名时置空串表示歧义） */
    public array $functionByShortName = [];

    /** @var array<string, array<string, mixed>> key: class fqcn 小写 => class symbol */
    public array $classesByFqcn = [];

    /** @var array<string, string> key: class 短名小写 => fqcn（重名置空串） */
    public array $classByShortName = [];

    /** @var array<string, string> T-04 文件 => 顶层命名空间（函数符号注册时登记） */
    public array $fileNamespace = [];

    /** @var array<string, array<string, array<string, mixed>>> class fqcn 小写 => [method 小写 => symbol] */
    public array $methodsByClass = [];

    /** @var array<string, array<string, mixed>> key: logicalId => symbol */
    public array $symbolByLogicalId = [];

    /** @var array<string, list<string>> 类 fqcn 小写 => 直接+传递接口 fqcn 小写 */
    public array $interfacesOf = [];

    /** @var array<string, list<string>> 接口 fqcn 小写 => 实现类 fqcn 小写（含传递闭包） */
    public array $implementorsOf = [];

    /** @var array<string, list<string>> 父类 fqcn 小写 => 子类 fqcn 小写（抽象父类多态分发用） */
    public array $childrenOf = [];

    /** @var array<string, list<string>> key: method symbol fqcn（FQCN::method 小写）=> returnTypes */
    public array $returnTypesByMethod = [];

    public function methodLogicalId(string $file, string $name, ?string $classShort = null): string
    {
        // classShort 非空 = 同文件同名碰撞限定（Class::method）；惯例形态不变
        return 'php:' . $file . '#' . ($classShort !== null && $classShort !== '' ? $classShort . '::' . $name : $name);
    }

    /**
     * 实例调用多态解析（M-P1）：返回目标 logicalId 列表（首元素为主目标）。
     * - 普通类：自身（含 trait 合并/父类单级回退）命中 → 单目标；未命中且定义 __call → 魔术兜底；
     * - 接口/抽象类：全部实现/子类的同名方法（may 并集），无一会师时 __call 兜底。
     * @return list<string>
     */
    public function resolveInstanceTargets(string $classOrInterface, string $method): array
    {
        $root = $this->normalizeTypeFqcn($classOrInterface);
        $methodLower = strtolower($method);
        if (isset($this->classesByFqcn[$root]) && !$this->isPolymorphicRoot($root)) {
            $direct = $this->resolveStaticTarget($classOrInterface, $method);
            if ($direct !== null) {
                return [$direct];
            }
            return $this->magicCallFallback($root, $methodLower);
        }
        // 接口/抽象类：实现者（含传递）并集；抽象父类另并入子类闭包
        $targets = [];
        $roots = array_merge(
            $this->implementorsOf[$root] ?? [],
            $this->childrenOf[$root] ?? []
        );
        foreach (array_unique($roots) as $impl) {
            $symbol = $this->methodsByClass[$impl][$methodLower] ?? null;
            if ($symbol !== null) {
                $targets[] = $symbol['logicalId'];
            }
        }
        if ($targets !== []) {
            return $targets;
        }
        return $this->magicCallFallback($root, $methodLower);
    }

    /**
     * 动态方法名候选（M-P1 `$obj->$m()` 未知形态）：接收类型（接口则全部实现）
     * 的 public 方法并集，扇出上限截断（防图膨胀）。
     * @return list<string>
     */
    public function publicMethodTargets(string $classOrInterface, int $cap = 20): array
    {
        $root = $this->normalizeTypeFqcn($classOrInterface);
        $classes = isset($this->classesByFqcn[$root]) && !$this->isPolymorphicRoot($root)
            ? [$root]
            : array_values(array_unique(array_merge(
                $this->implementorsOf[$root] ?? [],
                $this->childrenOf[$root] ?? []
            )));
        $targets = [];
        foreach ($classes as $class) {
            foreach ($this->methodsByClass[$class] ?? [] as $symbol) {
                if (($symbol['visibility'] ?? 'public') !== 'public') {
                    continue;
                }
                $nameLower = strtolower((string) ($symbol['name'] ?? ''));
                if ($nameLower === '__construct' || str_starts_with($nameLower, '__')) {
                    continue;
                }
                $targets[] = $symbol['logicalId'];
                if (count($targets) >= $cap) {
                    return $targets;
                }
            }
        }
        return $targets;
    }

    /** 类型名归一：小写 FQCN；未命中全名时按唯一短名回退（use 导入后以短名类型提示）。 */
    private function normalizeTypeFqcn(string $class): string
    {
        $lower = strtolower(ltrim($class, '\\'));
        if (isset($this->classesByFqcn[$lower])) {
            return $lower;
        }
        $short = str_contains($lower, '\\') ? substr($lower, strrpos($lower, '\\') + 1) : $lower;
        $byShort = $this->classByShortName[$short] ?? null;
        return $byShort !== null && $byShort !== '' ? $byShort : $lower;
    }

    /** 接口或抽象类（多态分发根）。 */
    public function isPolymorphicRoot(string $fqcnLower): bool
    {
        $symbol = $this->classesByFqcn[$this->normalizeTypeFqcn($fqcnLower)] ?? null;
        if ($symbol === null) {
            return false;
        }
        return ($symbol['isInterface'] ?? false) === true
            || ($symbol['abstract'] ?? false) === true;
    }

    /**
     * M-defect4 __callStatic 魔术兜底（静态调用未命中定义方法时的 PHP 魔术语义）：
     * C::undefinedM($x) → C（或最近祖先）::__callStatic。与实例 __call 兜底同口径，
     * 沿祖先链最近优先（继承的 __callStatic 同样触发）。
     * @return list<string>
     */
    public function magicCallStaticFallback(string $class, string $method): array
    {
        $methodLower = strtolower($method);
        if ($methodLower === '') {
            return [];
        }
        foreach ($this->ancestorClassFqcnChain($class) as $classLower) {
            $magic = $this->methodsByClass[$classLower]['__callstatic'] ?? null;
            if ($magic !== null) {
                return [$magic['logicalId']];
            }
        }
        return [];
    }

    /**
     * M-defect3 static:: 晚静态绑定目标集（may 并集，与实例方法多态同口径）：
     * LSB 的运行时类静态不可确定——定义类（含继承最近命中）+ 全部子类闭包内的
     * 覆写（private 不参与 LSB 分发）都按 may 登记为候选，主目标在前。
     * 全部落空时回退 __callStatic（static::undefined 亦触发魔术兜底）。
     * @return list<string>
     */
    public function resolveLateStaticBindingTargets(string $class, string $method): array
    {
        $targets = [];
        $direct = $this->resolveStaticTarget($class, $method);
        if ($direct !== null) {
            $targets[] = $direct;
        }
        $methodLower = strtolower($method);
        $root = $this->normalizeTypeFqcn($class);
        $seen = [$root => true];
        $queue = $this->childrenOf[$root] ?? [];
        while ($queue !== []) {
            $child = array_shift($queue);
            if (isset($seen[$child])) {
                continue;
            }
            $seen[$child] = true;
            $symbol = $this->methodsByClass[$child][$methodLower] ?? null;
            if ($symbol !== null && ($symbol['visibility'] ?? 'public') !== 'private') {
                $targets[] = (string) $symbol['logicalId'];
            }
            foreach ($this->childrenOf[$child] ?? [] as $grand) {
                $queue[] = $grand;
            }
        }
        $targets = array_values(array_unique($targets));
        if ($targets !== []) {
            return $targets;
        }
        return $this->magicCallStaticFallback($class, $method);
    }

    /** @return list<string> __call 魔术兜边（类自身或首个定义 __call 的实现者） */
    private function magicCallFallback(string $rootLower, string $methodLower): array
    {
        if ($methodLower === '') {
            return [];
        }
        $rootLower = $this->normalizeTypeFqcn($rootLower);
        $classes = isset($this->classesByFqcn[$rootLower]) && !$this->isPolymorphicRoot($rootLower)
            ? [$rootLower]
            : array_values(array_unique(array_merge(
                $this->implementorsOf[$rootLower] ?? [],
                $this->childrenOf[$rootLower] ?? []
            )));
        foreach ($classes as $class) {
            $magic = $this->methodsByClass[$class]['__call'] ?? null;
            if ($magic !== null) {
                return [$magic['logicalId']];
            }
        }
        return [];
    }

    /**
     * 构建 implements 传递闭包与实现/子类倒排（M-P1）。
     * 接口 extends 接口的父接口并入 interfacesOf；实现类的接口继承由实现者向下传递。
     */
    public function buildHierarchyIndexes(): void
    {
        // 直接关系：class implements（含接口 extends 父接口并入父接口集）
        $direct = [];
        foreach ($this->classesByFqcn as $fqcn => $symbol) {
            $list = [];
            foreach ((array) ($symbol['interfaces'] ?? []) as $iface) {
                $list[] = strtolower(ltrim((string) $iface, '\\'));
            }
            if (($symbol['isInterface'] ?? false) === true && !empty($symbol['parent'])) {
                // 接口 extends 接口：父接口按接口语义并入
                $list[] = strtolower(ltrim((string) $symbol['parent'], '\\'));
            }
            $direct[$fqcn] = array_values(array_unique($list));
        }
        // 传递闭包（带环防护）
        foreach (array_keys($this->classesByFqcn) as $fqcn) {
            $seen = [];
            $queue = $direct[$fqcn] ?? [];
            while ($queue !== []) {
                $iface = array_shift($queue);
                if ($iface === '' || isset($seen[$iface])) {
                    continue;
                }
                $seen[$iface] = true;
                foreach ($direct[$iface] ?? [] as $parentIface) {
                    $queue[] = $parentIface;
                }
            }
            $this->interfacesOf[$fqcn] = array_keys($seen);
        }
        // 倒排
        foreach ($this->interfacesOf as $fqcn => $ifaces) {
            foreach ($ifaces as $iface) {
                $this->implementorsOf[$iface][] = $fqcn;
            }
        }
        foreach ($this->classesByFqcn as $fqcn => $symbol) {
            if (!empty($symbol['parent'])) {
                $this->childrenOf[strtolower(ltrim((string) $symbol['parent'], '\\'))][] = $fqcn;
            }
        }
    }

    /**
     * 自 class 起沿 extends 向上（含自身），用于跨文件继承方法解析。
     *
     * @return list<string> 小写 FQCN，近子类优先
     */
    public function ancestorClassFqcnChain(string $class): array
    {
        $chain = [];
        $current = $this->normalizeTypeFqcn($class);
        $seen = [];
        for ($i = 0; $i < self::MAX_ANCESTOR_DEPTH; $i++) {
            if ($current === '' || isset($seen[$current])) {
                break;
            }
            $seen[$current] = true;
            $chain[] = $current;
            $classSymbol = $this->classesByFqcn[$current] ?? null;
            if ($classSymbol === null || empty($classSymbol['parent'])) {
                break;
            }
            $parentRaw = strtolower(ltrim((string) $classSymbol['parent'], '\\'));
            if (in_array($parentRaw, ['self', 'static', 'parent'], true)) {
                break;
            }
            $current = $this->normalizeTypeFqcn($parentRaw);
        }
        return $chain;
    }

    /**
     * 形参/属性类型提示 → 可用于 resolveInstanceTargets 的 FQCN 文本。
     * 补全同命名空间短名（跨文件 DI 常见断链点）。
     */
    public function resolveTypeHintToFqcn(string $hint, ?string $contextClassFqcn): string
    {
        $hint = trim($hint, '\\');
        if ($hint === '') {
            return '';
        }
        $lower = strtolower($hint);
        if ($lower === 'self' || $lower === 'static') {
            return ltrim((string) $contextClassFqcn, '\\');
        }
        if ($lower === 'parent') {
            $ctx = $this->normalizeTypeFqcn((string) $contextClassFqcn);
            $sym = $this->classesByFqcn[$ctx] ?? null;
            return ltrim((string) ($sym['parent'] ?? ''), '\\');
        }
        if (str_contains($hint, '\\')) {
            return $hint;
        }
        $contextClassFqcn = ltrim((string) $contextClassFqcn, '\\');
        if ($contextClassFqcn !== '' && str_contains($contextClassFqcn, '\\')) {
            $ns = substr($contextClassFqcn, 0, (int) strrpos($contextClassFqcn, '\\'));
            $candidateLower = strtolower($ns . '\\' . $hint);
            if (isset($this->classesByFqcn[$candidateLower])) {
                return $ns . '\\' . $hint;
            }
        }
        $byShort = $this->classByShortName[$lower] ?? null;
        if ($byShort !== null && $byShort !== '') {
            $sym = $this->classesByFqcn[$byShort] ?? null;
            if (is_array($sym) && !empty($sym['fqcn'])) {
                return (string) $sym['fqcn'];
            }
        }
        return $hint;
    }

    /**
     * P1 返回类型索引：方法/函数符号的 returnTypes（原生声明 + docblock @return）
     * 归一为小写 'FQCN::method' 键，供 receiverReturnOf 二段解析查表。
     */
    public function buildReturnTypesIndex(): void
    {
        foreach ($this->methodsByFqcn as $fqcnLower => $symbol) {
            $types = $symbol['returnTypes'] ?? [];
            if (is_array($types) && $types !== []) {
                $this->returnTypesByMethod[$fqcnLower] = $types;
            }
        }
    }

    /**
     * 来源调用 → 返回类型并集（P1 二段解析）。
     * target 形态：'FQCN::method'（小写化后查表）/ '->method'（类内 $this->method()，
     * 按 caller 类回退）/ 函数 fqcn（函数返回类型）。
     * @return list<string>
     */
    public function returnTypesOfCall(string $target, ?string $callerClassFqcn): array
    {
        $targetLower = strtolower(ltrim($target, '\\'));
        if ($targetLower === '') {
            return [];
        }
        if (isset($this->returnTypesByMethod[$targetLower])) {
            return $this->returnTypesByMethod[$targetLower];
        }
        if (str_starts_with($targetLower, '->') && $callerClassFqcn !== null) {
            // 类内 $this->method()：沿祖先链查返回类型
            foreach ($this->ancestorClassFqcnChain($callerClassFqcn) as $classLower) {
                $key = $classLower . '::' . substr($targetLower, 2);
                if (isset($this->returnTypesByMethod[$key])) {
                    return $this->returnTypesByMethod[$key];
                }
            }
            return [];
        }
        // 短名类静态（use 导入后 FQCN::method 已在 extractor 侧限定；此处兜底唯一短名）
        $sep = strpos($targetLower, '::');
        if ($sep !== false) {
            $classShort = strtolower(substr($targetLower, 0, $sep));
            $fqcn = $this->classByShortName[$classShort] ?? null;
            if ($fqcn !== null && $fqcn !== '') {
                $key = $fqcn . '::' . substr($targetLower, $sep + 2);
                if (isset($this->returnTypesByMethod[$key])) {
                    return $this->returnTypesByMethod[$key];
                }
            }
        }
        return [];
    }

    public function resolveStaticTarget(string $class, string $method): ?string
    {
        $methodLower = strtolower($method);
        $roots = $this->ancestorClassFqcnChain($class);
        if ($roots === [] && $class !== '') {
            $fallback = strtolower(ltrim($class, '\\'));
            if (!str_contains($fallback, '\\')) {
                $short = $this->classByShortName[$fallback] ?? null;
                if ($short !== null && $short !== '') {
                    $fallback = $short;
                }
            }
            $roots = [$fallback];
        }
        foreach ($roots as $classLower) {
            $symbol = $this->methodsByClass[$classLower][$methodLower] ?? null;
            if ($symbol !== null) {
                return $symbol['logicalId'];
            }
        }
        return null;
    }

    public function resolveFunctionTarget(string $name): ?string
    {
        $lower = strtolower(ltrim($name, '\\'));
        if (isset($this->functionsByFqcn[$lower])) {
            return $this->functionsByFqcn[$lower]['logicalId'];
        }
        // 短名（无命名空间调用 + use 导入）：仅唯一时解析
        $fqcn = $this->functionByShortName[$lower] ?? null;
        if ($fqcn !== null && $fqcn !== '' && isset($this->functionsByFqcn[$fqcn])) {
            return $this->functionsByFqcn[$fqcn]['logicalId'];
        }
        return null;
    }

    /**
     * T-04 调用文件作用域的函数解析（PHP 函数解析序）：同命名空间用户定义 →
     * 全局命名空间用户定义；皆无则 null（内置/框架函数）。用于框架 Source
     * （request/input/param）的遮蔽判定——项目级误杀改为按调用方命名空间判定。
     * 注意：不做 use function 短名回退（全局调用不可见命名空间函数，保守不误杀 Source）。
     */
    public function resolveFunctionTargetFor(string $file, string $name): ?string
    {
        $lower = strtolower(ltrim($name, '\\'));
        if ($lower === '') {
            return null;
        }
        if (str_contains($lower, '\\') && isset($this->functionsByFqcn[$lower])) {
            return $this->functionsByFqcn[$lower]['logicalId'] ?? null;
        }
        $short = str_contains($lower, '\\') ? substr($lower, strrpos($lower, '\\') + 1) : $lower;
        $ns = strtolower(trim((string) ($this->fileNamespace[$file] ?? ''), '\\'));
        if ($ns !== '') {
            $sym = $this->functionsByFqcn[$ns . '\\' . $short] ?? null;
            if (is_array($sym) && !empty($sym['logicalId'])) {
                return $sym['logicalId'];
            }
        }
        $globalSym = $this->functionsByFqcn[$short] ?? null;
        if (is_array($globalSym) && !empty($globalSym['logicalId'])) {
            return $globalSym['logicalId'];
        }
        return null;
    }

    /** $this->method() 解析：当前类（含 trait 合并与单层父类）。 */
    public function resolveThisTarget(string $classFqcn, string $method): ?string
    {
        return $this->resolveStaticTarget($classFqcn, $method);
    }

    /** call.from（FQCN::method / 函数 fqcn / file-scope）=> logicalId。 */
    public function callerLogicalId(string $from, string $file): ?string
    {
        if (str_starts_with($from, 'php:')) {
            return $from;
        }
        $lower = strtolower(ltrim($from, '\\'));
        if (isset($this->methodsByFqcn[$lower])) {
            return $this->methodsByFqcn[$lower]['logicalId'];
        }
        if (isset($this->functionsByFqcn[$lower])) {
            return $this->functionsByFqcn[$lower]['logicalId'];
        }
        // 兜底：from 无法对应符号（如 trait 内方法调用点）时按文件 file-scope 处理
        return $this->methodLogicalId($file, 'file-scope');
    }
}
