<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Ast;

use PhpParser\Node;

/**
 * include/require 目标路径静态求值器（TODO-066 ADR-A/ADR-E）。
 *
 * 纯函数、无状态、无流依赖——图侧（extractor 档案化）与污点侧（内联触发）共用。
 * 求值白名单：字符串字面量、__DIR__、__FILE__、dirname() 包裹、'.' 拼接；
 * 后处理 '\'→'/'、'.'/'..' 段折叠；结果须在项目根内且文件存在，否则 null（诚实 unresolved）。
 * 变量/函数调用等不可静态求值形态返回 null——动态路径的攻击面由 file-inclusion sink 兜底。
 */
final class IncludePathResolver
{
    /**
     * @return string|null 被包含文件的项目根相对路径（正斜杠）；不可解析/越界/不存在为 null
     */
    public static function resolve(Node\Expr $expr, string $currentFileRelative, string $projectRoot): ?string
    {
        $raw = self::evaluate($expr, $currentFileRelative);
        if ($raw === null || $raw === '') {
            return null;
        }
        return self::normalizeInsideRoot($raw, $projectRoot);
    }

    /** @return string|null 待归一的路径文本（相对或绝对） */
    private static function evaluate(Node\Expr $expr, string $currentFileRelative): ?string
    {
        if ($expr instanceof Node\Scalar\String_) {
            return $expr->value;
        }
        if ($expr instanceof Node\Scalar\MagicConst\Dir) {
            return dirname($currentFileRelative) === '.' ? '' : dirname($currentFileRelative);
        }
        if ($expr instanceof Node\Scalar\MagicConst\File) {
            return $currentFileRelative;
        }
        if ($expr instanceof Node\Expr\FuncCall && $expr->name instanceof Node\Name
            && strcasecmp($expr->name->getLast(), 'dirname') === 0) {
            $args = CallArgs::of($expr);
            if (!isset($args[0])) {
                return null;
            }
            $inner = self::evaluate($args[0]->value, $currentFileRelative);
            if ($inner === null) {
                return null;
            }
            $dir = dirname($inner);
            return $dir === '.' ? '' : $dir;
        }
        if ($expr instanceof Node\Expr\BinaryOp\Concat) {
            $left = self::evaluate($expr->left, $currentFileRelative);
            $right = self::evaluate($expr->right, $currentFileRelative);
            if ($left === null || $right === null) {
                return null;
            }
            return $left . $right;
        }
        return null;
    }

    /** 段折叠 + 根内存在性校验；绝对路径按 realpath 相对化（出根拒绝）。 */
    private static function normalizeInsideRoot(string $raw, string $projectRoot): ?string
    {
        $normalized = str_replace('\\', '/', $raw);
        $tryPath = static function (string $candidate) use ($projectRoot): ?string {
            $real = realpath($candidate);
            if ($real === false || !is_file($real)) {
                return null;
            }
            return self::relativeToRoot($real, $projectRoot);
        };
        $rootPrefix = rtrim(str_replace('\\', '/', $projectRoot), '/');
        if (str_starts_with($normalized, '/')) {
            // 伪绝对（__DIR__ 为根时空串拼接 '/x.php'）优先按根相对解析（may 语义不漏报方向）；
            // 根内不存在再按真绝对路径校验（出根拒绝）。
            return $tryPath($rootPrefix . $normalized)
                ?? (is_file($normalized) ? $tryPath($normalized) : null);
        }
        $segments = [];
        foreach (explode('/', $normalized) as $segment) {
            if ($segment === '' || $segment === '.') {
                continue;
            }
            if ($segment === '..') {
                array_pop($segments); // 折叠越界时弹出空栈，段数归零后由根内校验兜底
                continue;
            }
            $segments[] = $segment;
        }
        $relative = implode('/', $segments);
        if ($relative === '') {
            return null;
        }
        return $tryPath($rootPrefix . '/' . $relative);
    }

    /** realpath 相对化 + 出根拒绝（symlink 逃逸防护）。 */
    private static function relativeToRoot(string $real, string $projectRoot): ?string
    {
        $rootReal = realpath($projectRoot);
        if ($rootReal === false) {
            return null;
        }
        $rootReal = rtrim(str_replace('\\', '/', $rootReal), '/') . '/';
        $realNormalized = str_replace('\\', '/', $real);
        if (!str_starts_with($realNormalized, $rootReal)) {
            return null; // 越界（../ 逃逸或根外绝对路径）
        }
        $relative = substr($realNormalized, strlen($rootReal));
        return $relative === '' ? null : $relative;
    }
}
