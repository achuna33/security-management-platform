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

    /** @var array<string, array<string, array<string, mixed>>> class fqcn 小写 => [method 小写 => symbol] */
    public array $methodsByClass = [];

    /** @var array<string, array<string, mixed>> key: logicalId => symbol */
    public array $symbolByLogicalId = [];

    public function methodLogicalId(string $file, string $name, ?string $classShort = null): string
    {
        // classShort 非空 = 同文件同名碰撞限定（Class::method）；惯例形态不变
        return 'php:' . $file . '#' . ($classShort !== null && $classShort !== '' ? $classShort . '::' . $name : $name);
    }

    public function resolveStaticTarget(string $class, string $method): ?string
    {
        $classLower = strtolower(ltrim($class, '\\'));
        $methodLower = strtolower($method);
        if (!isset($this->classesByFqcn[$classLower]) && !str_contains($classLower, '\\')) {
            // 短类名回退（use 导入后以短名调用）；歧义（空串）不解析
            $short = $this->classByShortName[$classLower] ?? null;
            if ($short !== null && $short !== '') {
                $classLower = $short;
            }
        }
        $symbol = $this->methodsByClass[$classLower][$methodLower] ?? null;
        if ($symbol !== null) {
            return $symbol['logicalId'];
        }
        // 父类单层回退（继承链常见一层）；trait 方法已在索引期合并进类方法表
        $classSymbol = $this->classesByFqcn[$classLower] ?? null;
        if ($classSymbol !== null && !empty($classSymbol['parent'])) {
            $parentLower = strtolower(ltrim((string) $classSymbol['parent'], '\\'));
            $parentSymbol = $this->methodsByClass[$parentLower][$methodLower] ?? null;
            if ($parentSymbol !== null) {
                return $parentSymbol['logicalId'];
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
