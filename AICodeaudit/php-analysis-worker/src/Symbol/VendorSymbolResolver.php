<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Symbol;

/**
 * M-defect6 vendor 按需符号解析：
 * PathScanner 整目录跳过 vendor（历史决策：全量 vendor 有性能与模板噪声问题），导致
 * 业务代码 → 框架/vendor 的调用、继承、接口链在边界截断。本器依据 composer autoload
 * 映射把「被业务引用的未解析类/接口/trait/函数」定位到定义文件，供管线只解析被引用
 * 的 vendor 文件并登记进 SymbolIndex。
 *
 * 映射来源（按优先级）：
 * 1. vendor/composer/autoload_psr4.json（JSON 变体，存在即用）；
 * 2. vendor/composer/autoload_psr4.php / autoload_classmap.php / autoload_files.php
 *    （composer 生成的 return-array 单表文件，安全 tokenizer 解析，支持
 *    $vendorDir/$baseDir 变量定义与 __DIR__/dirname() 拼接）；
 * 3. composer.json 的 autoload 段（psr-4 与 files；vendor/composer 未生成 dump 时的兜底）。
 *
 * 红线：
 * - 不执行任何目标代码（PHP 数组映射文件仅按 token 白名单提取字符串字面量表达式，
 *   出现白名单外 token 即放弃解析——fail-closed）；
 * - 没有 composer autoload 映射时不做任何额外扫描（available() = false）；
 * - 只按「业务引用到了什么」解析对应文件，不做全量 vendor 扫描；
 * - 解析结果仅供符号登记与类型推断，vendor 文件永不产出 finding（管线不将其
 *   加入污点分析文件集）。
 */
final class VendorSymbolResolver
{
    /** 单 run 按需解析 vendor 文件上限（防引用爆炸；命中后余量符号保持未解析）。 */
    public const MAX_VENDOR_FILES = 300;

    /** PSR-4 前缀遍历上限（防极端映射表扫描退化）。 */
    private const MAX_PSR4_KEYS = 20000;

    private ?array $psr4 = null;
    /** @var array<string, string>|null classmap：类名 => 文件（小写索引另建） */
    private ?array $classMap = null;
    private ?array $classMapLower = null;
    /** @var list<string> autoload_files（函数定义文件，如 helpers.php） */
    private array $autoloadFiles = [];
    private bool $mapsLoaded = false;

    /** @var array<string, ?string> 类名（小写）=> 定义文件缓存 */
    private array $classFileCache = [];

    public function __construct(private string $projectPath)
    {
    }

    /** 是否存在可用 composer autoload 映射（无映射 = 管线不做任何额外扫描）。 */
    public function available(): bool
    {
        $this->loadMaps();
        return ($this->psr4 !== null && $this->psr4 !== [])
            || ($this->classMap !== null && $this->classMap !== [])
            || $this->autoloadFiles !== [];
    }

    /**
     * 类/接口/trait FQCN → 定义文件绝对路径；未命中 null。
     * classmap 精确命中（大小写不敏感）优先，其次 PSR-4 最长前缀映射。
     */
    public function resolveClassFile(string $fqcn): ?string
    {
        $this->loadMaps();
        $normalized = ltrim(trim($fqcn), '\\');
        if ($normalized === '') {
            return null;
        }
        $lower = strtolower($normalized);
        if (array_key_exists($lower, $this->classFileCache)) {
            return $this->classFileCache[$lower];
        }
        $file = $this->classMapHit($lower) ?? $this->psr4Hit($normalized);
        $this->classFileCache[$lower] = $file;
        return $file;
    }

    /**
     * 函数定义文件候选（composer autoload_files 表；PHP 对函数无 PSR 映射，
     * helpers/bootstrap 形态依赖 files 表）。@return list<string>
     */
    public function functionFiles(): array
    {
        $this->loadMaps();
        return $this->autoloadFiles;
    }

    private function loadMaps(): void
    {
        if ($this->mapsLoaded) {
            return;
        }
        $this->mapsLoaded = true;
        $composerDir = $this->projectPath . '/vendor/composer';
        // 1) 单表文件：JSON 变体优先，PHP return-array 变体逐表兜底
        $psr4 = $this->loadPsr4Table($composerDir);
        if ($psr4 !== null) {
            $this->psr4 = $psr4;
        }
        $classMap = $this->parseDataArrayFile($composerDir . '/autoload_classmap.php');
        if ($classMap !== null) {
            $this->classMap = $classMap;
        }
        $files = $this->parseDataArrayFile($composerDir . '/autoload_files.php');
        if ($files !== null) {
            $this->autoloadFiles = $this->stringList(array_values($files));
        }
        // 2) composer.json autoload 段兜底（vendor/composer 未生成 dump 时的最后来源；
        //    classmap 目录条目不扫描——红线：不做映射之外的额外扫描）
        if (($this->psr4 === null || $this->psr4 === [])
            && ($this->classMap === null || $this->classMap === [])
            && $this->autoloadFiles === []) {
            $this->loadComposerJsonAutoload();
        }
        if (is_array($this->classMap)) {
            $this->classMapLower = [];
            foreach ($this->classMap as $class => $file) {
                if (is_string($file) && $file !== '') {
                    $this->classMapLower[strtolower((string) $class)] = $file;
                }
            }
        }
    }

    /** @param list<mixed> $values @return list<string> */
    private function stringList(array $values): array
    {
        $out = [];
        foreach ($values as $value) {
            if (is_string($value) && $value !== '') {
                $out[] = $value;
            }
        }
        return array_values(array_unique($out));
    }

    private function classMapHit(string $lower): ?string
    {
        if ($this->classMapLower === null) {
            return null;
        }
        $hit = $this->classMapLower[$lower] ?? null;
        // 存在性校验：映射文件缺失（陈旧 dump/路径漂移）按未命中处理，不产出无效路径
        return is_string($hit) && $hit !== '' && is_file($hit) ? $hit : null;
    }

    private function psr4Hit(string $normalized): ?string
    {
        if ($this->psr4 === null || $this->psr4 === []) {
            return null;
        }
        $lower = strtolower($normalized);
        $best = null;
        $bestLen = -1;
        $i = 0;
        foreach ($this->psr4 as $prefix => $dirs) {
            if (++$i > self::MAX_PSR4_KEYS) {
                break;
            }
            $prefixText = rtrim(ltrim((string) $prefix, '\\'), '\\');
            if ($prefixText === '') {
                continue;
            }
            $prefixLower = strtolower($prefixText) . '\\';
            if (!str_starts_with($lower . '\\', $prefixLower)) {
                continue;
            }
            if (strlen($prefixLower) <= $bestLen) {
                continue;
            }
            $bestLen = strlen($prefixLower);
            $best = is_array($dirs) ? $dirs : [$dirs];
        }
        if ($best === null) {
            return null;
        }
        // 前缀长度含尾部分隔符：suffix 为原大小写 FQCN 中前缀之后的相对类名段
        $suffix = substr($normalized, $bestLen);
        if ($suffix === false || $suffix === '') {
            return null; // 类名恰为命名空间前缀本身：无文件可映射
        }
        $relative = str_replace('\\', '/', $suffix);
        foreach ($best as $dir) {
            if (!is_string($dir) || $dir === '') {
                continue;
            }
            $candidate = rtrim($dir, '/') . '/' . $relative . '.php';
            if (is_file($candidate)) {
                return $candidate;
            }
        }
        return null;
    }

    /** autoload_psr4（JSON 变体优先，PHP 数组变体回退）。@return array<string, mixed>|null */
    private function loadPsr4Table(string $composerDir): ?array
    {
        $jsonPath = $composerDir . '/autoload_psr4.json';
        if (is_file($jsonPath)) {
            $decoded = json_decode((string) @file_get_contents($jsonPath), true);
            if (is_array($decoded)) {
                return $decoded;
            }
        }
        return $this->parseDataArrayFile($composerDir . '/autoload_psr4.php');
    }

    /** composer.json autoload 段兜底：psr-4（相对项目根）+ files；classmap 目录条目不扫。 */
    private function loadComposerJsonAutoload(): void
    {
        $path = $this->projectPath . '/composer.json';
        if (!is_file($path)) {
            return;
        }
        $decoded = json_decode((string) @file_get_contents($path), true);
        if (!is_array($decoded)) {
            return;
        }
        $autoload = $decoded['autoload'] ?? null;
        if (!is_array($autoload)) {
            return;
        }
        $psr4 = $autoload['psr-4'] ?? null;
        if (is_array($psr4) && $psr4 !== []) {
            $mapped = [];
            foreach ($psr4 as $prefix => $dirs) {
                $dirs = is_array($dirs) ? $dirs : [$dirs];
                $abs = [];
                foreach ($dirs as $dir) {
                    if (is_string($dir) && $dir !== '') {
                        $absDir = $this->projectPath . '/' . ltrim(str_replace('\\', '/', trim($dir)), '/');
                        if (is_dir($absDir)) {
                            $abs[] = $absDir;
                        }
                    }
                }
                if ($abs !== []) {
                    $mapped[(string) $prefix] = $abs;
                }
            }
            if ($mapped !== []) {
                $this->psr4 = $mapped;
            }
        }
        $files = $autoload['files'] ?? null;
        if (is_array($files)) {
            $candidates = [];
            foreach ($files as $file) {
                if (is_string($file) && $file !== '') {
                    $abs = $this->projectPath . '/' . ltrim(str_replace('\\', '/', $file), '/');
                    if (is_file($abs)) {
                        $candidates[] = $abs;
                    }
                }
            }
            $this->autoloadFiles = array_values(array_unique($candidates));
        }
    }

    // ---------------------------------------------------------------- 安全数组解析

    /**
     * 安全解析 composer 生成的 return-array 数据文件（autoload_psr4.php 等）。
     * 顶层只允许：注释/空白、`$var = <纯标量拼接>;` 变量定义（$vendorDir/$baseDir）、
     * `return <数组字面量>;`；数组元素为字符串/整数及 __DIR__、dirname()、已定义局部
     * 变量的 '.' 拼接。出现任何白名单外 token（class/函数调用/运算符等）立即放弃
     * （fail-closed，绝不执行目标代码）。
     *
     * @return array<string|int, mixed>|null 键 => 值（值为字符串或字符串列表）
     */
    private function parseDataArrayFile(string $path): ?array
    {
        $code = @file_get_contents($path);
        if ($code === false || $code === '') {
            return null;
        }
        $tokens = @token_get_all($code);
        if ($tokens === []) {
            return null;
        }
        $ctx = new class {
            public string $dirOf = '';
            /** @var array<string, string> 顶层变量定义（$vendorDir/$baseDir 形态） */
            public array $vars = [];
        };
        $ctx->dirOf = dirname($path);
        $count = count($tokens);
        $cursor = 0;
        while ($cursor < $count) {
            $token = $tokens[$cursor];
            if (is_array($token)
                && in_array($token[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_OPEN_TAG], true)) {
                $cursor++;
                continue;
            }
            if (is_array($token) && $token[0] === T_VARIABLE) {
                // 顶层变量定义：$vendorDir = dirname(__DIR__);
                $varName = $token[1];
                $cursor++;
                $this->skipTrivia($tokens, $cursor);
                if (($tokens[$cursor] ?? null) !== '=') {
                    return null;
                }
                $cursor++;
                $value = $this->parseDataScalar($tokens, $cursor, $ctx);
                if ($value === null) {
                    return null;
                }
                $ctx->vars[$varName] = $value;
                continue;
            }
            if (is_array($token) && $token[0] === T_RETURN) {
                $cursor++;
                $value = $this->parseDataValue($tokens, $cursor, $ctx);
                if ($value === null) {
                    return null;
                }
                while ($cursor < $count) {
                    $tail = $tokens[$cursor];
                    if (is_array($tail)
                        && in_array($tail[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
                        $cursor++;
                        continue;
                    }
                    if ($tail === ';' || (is_array($tail) && $tail[0] === T_CLOSE_TAG)) {
                        return is_array($value) ? $value : null;
                    }
                    return null;
                }
                // 标量 return 形态下 ';' 已由 parseDataScalar 消费——EOF 视为成功
                return is_array($value) ? $value : null;
            }
            return null; // 白名单外（class/namespace/函数调用等）：放弃解析
        }
        return null;
    }

    /**
     * 解析一个数据值（数组字面量或标量拼接表达式）。
     * @param list<mixed> $tokens
     * @return array<string|int, mixed>|string|null
     */
    private function parseDataValue(array $tokens, int &$cursor, object $ctx): array|string|null
    {
        $this->skipTrivia($tokens, $cursor);
        $token = $tokens[$cursor] ?? null;
        // `array(` 是 T_ARRAY 保留字 token（T_STRING 分支仅为防御性兼容）
        if ($token === '[' || (is_array($token)
                && ($token[0] === T_ARRAY || $token[0] === T_STRING)
                && strtolower($token[1]) === 'array')) {
            return $this->parseDataArray($tokens, $cursor, $ctx);
        }
        return $this->parseDataScalar($tokens, $cursor, $ctx);
    }

    /**
     * 解析数组字面量 [k => v, ...] 或 array(k => v, ...)。
     * @param list<mixed> $tokens
     * @return array<string|int, mixed>|null
     */
    private function parseDataArray(array $tokens, int &$cursor, object $ctx): ?array
    {
        $this->skipTrivia($tokens, $cursor);
        $token = $tokens[$cursor] ?? null;
        $isBracket = $token === '[';
        $isParenArray = is_array($token)
            && ($token[0] === T_ARRAY || $token[0] === T_STRING)
            && strtolower($token[1]) === 'array';
        if (!$isBracket && !$isParenArray) {
            return null;
        }
        if ($isParenArray) {
            $cursor++;
            $this->skipTrivia($tokens, $cursor);
            if (($tokens[$cursor] ?? null) !== '(') {
                return null;
            }
        }
        $cursor++;
        $map = [];
        while (true) {
            $this->skipTrivia($tokens, $cursor);
            $token = $tokens[$cursor] ?? null;
            if ($token === null) {
                return null;
            }
            if ($token === ']' || $token === ')') {
                $cursor++;
                return $map;
            }
            if ($token === ',') {
                $cursor++;
                continue;
            }
            $value = $this->parseDataValue($tokens, $cursor, $ctx);
            if ($value === null) {
                return null;
            }
            $this->skipTrivia($tokens, $cursor);
            $token = $tokens[$cursor] ?? null;
            // '=>' 是 T_DOUBLE_ARROW 数组 token（PHP 8），须按 token id 判定
            $isArrow = is_array($token) && $token[0] === T_DOUBLE_ARROW;
            if ($isArrow) {
                if (!is_string($value) && !is_int($value)) {
                    return null; // 键必须是标量
                }
                $cursor++;
                $this->skipTrivia($tokens, $cursor);
                $element = $this->parseDataValue($tokens, $cursor, $ctx);
                if ($element === null) {
                    return null;
                }
                $map[$value] = $element;
            } elseif ($token === ',' || $token === ']' || $token === ')') {
                $map[] = $value;
                continue;
            } else {
                return null; // 元素后只允许 => / 分隔 / 闭合
            }
        }
    }

    /**
     * 解析标量拼接表达式：字符串/__DIR__/dirname()/已定义变量 由 '.' 连接；
     * 遇非白名单 token（变量赋值 '=' 除外的操作、嵌套数组等）返回 null。
     * @param list<mixed> $tokens
     */
    private function parseDataScalar(array $tokens, int &$cursor, object $ctx): ?string
    {
        $parts = [];
        while (true) {
            $this->skipTrivia($tokens, $cursor);
            $token = $tokens[$cursor] ?? null;
            if ($token === null) {
                break;
            }
            if (is_array($token)) {
                if ($token[0] === T_CONSTANT_ENCAPSED_STRING) {
                    $parts[] = $this->unquoteString($token[1]);
                    $cursor++;
                    continue;
                }
                if ($token[0] === T_DIR) {
                    $parts[] = $ctx->dirOf;
                    $cursor++;
                    continue;
                }
                if ($token[0] === T_STRING && strtolower($token[1]) === 'dirname') {
                    $value = $this->parseDirname($tokens, $cursor, $ctx);
                    if ($value === null) {
                        return null;
                    }
                    $parts[] = $value;
                    continue;
                }
                if ($token[0] === T_VARIABLE) {
                    $value = $ctx->vars[$token[1]] ?? null;
                    if ($value === null) {
                        return null; // 未定义变量引用（白名单外）
                    }
                    $parts[] = $value;
                    $cursor++;
                    continue;
                }
                break; // 标量结束（交回调用方判 => / , / 闭合）
            }
            if ($token === '.') {
                $cursor++;
                continue;
            }
            if ($token === ';') {
                // 语句终结（顶层变量定义形态）；数组元素内不会出现，直接消费
                $cursor++;
                break;
            }
            break; // '=>'、','、闭合符等交回调用方
        }
        return $parts === [] ? null : implode('', $parts);
    }

    /** dirname(<纯标量>) 解析，返回目录值；cursor 停在右括号之后。 @param list<mixed> $tokens */
    private function parseDirname(array $tokens, int &$cursor, object $ctx): ?string
    {
        $cursor++; // dirname
        $this->skipTrivia($tokens, $cursor);
        if (($tokens[$cursor] ?? null) !== '(') {
            return null;
        }
        $cursor++;
        $depth = 1;
        $parts = [];
        while ($cursor < count($tokens)) {
            $token = $tokens[$cursor];
            if ($token === '(') {
                $depth++;
                $cursor++;
                continue;
            }
            if ($token === ')') {
                $depth--;
                if ($depth === 0) {
                    $cursor++;
                    return dirname(implode('', $parts));
                }
                $cursor++;
                continue;
            }
            if (is_array($token)) {
                if ($token[0] === T_WHITESPACE) {
                    $cursor++;
                    continue;
                }
                if ($token[0] === T_DIR) {
                    $parts[] = $ctx->dirOf;
                    $cursor++;
                    continue;
                }
                if ($token[0] === T_VARIABLE) {
                    $value = $ctx->vars[$token[1]] ?? null;
                    if ($value === null) {
                        return null;
                    }
                    $parts[] = $value;
                    $cursor++;
                    continue;
                }
                if ($token[0] === T_CONSTANT_ENCAPSED_STRING) {
                    $parts[] = $this->unquoteString($token[1]);
                    $cursor++;
                    continue;
                }
                return null;
            }
            if ($token === '.') {
                $cursor++;
                continue;
            }
            return null;
        }
        return null;
    }

    /** @param list<mixed> $tokens */
    private function skipTrivia(array $tokens, int &$cursor): void
    {
        while ($cursor < count($tokens)
            && is_array($tokens[$cursor])
            && in_array($tokens[$cursor][0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
            $cursor++;
        }
    }

    /** PHP 字符串字面量去引号（composer 映射文件为单引号形态，转义面有限）。 */
    private function unquoteString(string $literal): string
    {
        if (strlen($literal) < 2) {
            return $literal;
        }
        $quote = $literal[0];
        $inner = substr($literal, 1, -1);
        if ($quote === '"') {
            // 双引号映射值极少见且不含插值（composer 生成物）；按字面剥离，
            // 含插值特征的值不会被 is_file 采信（定位失败即不解析）
            return str_replace(['\\"', '\\\\', '\\$'], ['"', '\\', '$'], $inner);
        }
        return str_replace(["\\'", '\\\\'], ["'", '\\'], $inner);
    }
}
