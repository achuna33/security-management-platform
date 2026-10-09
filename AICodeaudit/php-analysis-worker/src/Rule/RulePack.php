<?php

declare(strict_types=1);

namespace AICodeaudit\PhpAnalysisWorker\Rule;

use AICodeaudit\PhpAnalysisWorker\Taint\TaintRules;

/**
 * 规则包外置（三期 M-Q0/M-P4）：Sink 表运行时覆盖层。
 *
 * 契约：JSON `{ "version": 1, "sinks": [ { "ruleCode", "type", "severity", "targets": ["mysqli_query", ...] } ] }`。
 * 合并语义（分层铁律）：**内置优先防降级**——仅新增内置表没有的 target 键，绝不覆盖内置规则；
 * 校验失败整体拒绝（fail-closed，报错说明原因），不加载半包。
 *
 * target 键与内置同构：小写调用目标（函数名 / class::method / ->method），
 * 精确匹配非正则（无 ReDoS 面）；数量与包大小上限防滥用。
 */
final class RulePack
{
    public const MAX_PACK_BYTES = 65536;   // 64KB
    public const MAX_RULES = 100;
    public const MAX_TARGETS_PER_RULE = 200;

    private function __construct()
    {
    }

    /**
     * 解析+校验+应用（写入 TaintRules overlay）。
     *
     * 契约（M1.4 起扩展）：JSON `{ "version": 1,
     *   "sinks": [ { "ruleCode", "type", "severity", "targets": [...] } ],
     *   "sanitizers": { "myCleanFunc": "numeric", ... } }`。
     * sanitizers 段可选：键为小写调用目标，值为上下文档位
     * （numeric|filterNumeric|xss|cmd|file，与内置 Sanitizer 表同构）——客户侧私有净化函数登记。
     *
     * @return array{applied: int, rules: int, sanitizers: int} 应用成功的 sink 数、规则数与 sanitizer 数
     * @throws \InvalidArgumentException 校验失败（整包拒绝）
     */
    public static function apply(?string $json): array
    {
        TaintRules::setOverlaySinks([]);
        TaintRules::setOverlaySanitizers([]);
        if ($json === null || trim($json) === '') {
            return ['applied' => 0, 'rules' => 0, 'sanitizers' => 0];
        }
        if (strlen($json) > self::MAX_PACK_BYTES) {
            throw new \InvalidArgumentException('规则包超过 64KB 上限（当前 ' . strlen($json) . ' 字节）');
        }
        $decoded = json_decode($json, true);
        if (!is_array($decoded)) {
            throw new \InvalidArgumentException('规则包不是合法 JSON 对象');
        }
        $sinks = $decoded['sinks'] ?? null;
        $sanitizers = $decoded['sanitizers'] ?? [];
        if ((!is_array($sinks) || $sinks === []) && $sanitizers === []) {
            throw new \InvalidArgumentException('规则包缺少非空 sinks 数组或 sanitizers 对象');
        }
        if (!is_array($sanitizers)) {
            throw new \InvalidArgumentException('sanitizers 必须是对象（调用目标 => 上下文档位）');
        }
        if (is_array($sinks) && count($sinks) > self::MAX_RULES) {
            throw new \InvalidArgumentException('规则包规则数超过上限 ' . self::MAX_RULES);
        }
        if (count($sanitizers) > self::MAX_TARGETS_PER_RULE) {
            throw new \InvalidArgumentException('sanitizers 条目数超过上限 ' . self::MAX_TARGETS_PER_RULE);
        }
        $sanitizerOverlay = [];
        $appliedSanitizers = 0;
        foreach ($sanitizers as $name => $context) {
            $key = self::targetKey((string) $name);
            $context = (string) $context;
            if ($key === '') {
                throw new \InvalidArgumentException("sanitizers 键非法：{$name}（仅允许字母数字与 :: -> _ . \\ $）");
            }
            if (!in_array($context, TaintRules::SANITIZER_CONTEXTS, true)) {
                throw new \InvalidArgumentException(
                    "sanitizers[{$name}] 档位非法：{$context}（允许 " . implode('|', TaintRules::SANITIZER_CONTEXTS) . '）');
            }
            if (isset(TaintRules::BUILTIN_SANITIZER_KEYS()[$key])) {
                continue; // 内置优先防降级：内置键不可覆盖
            }
            $sanitizerOverlay[$key] = $context;
            $appliedSanitizers++;
        }
        $overlay = [];
        $applied = 0;
        foreach (is_array($sinks) ? $sinks : [] as $rule) {
            if (!is_array($rule)) {
                throw new \InvalidArgumentException('sinks[] 项必须是对象');
            }
            $ruleCode = self::identifier((string) ($rule['ruleCode'] ?? ''));
            $type = self::identifier((string) ($rule['type'] ?? ''));
            $severity = strtolower((string) ($rule['severity'] ?? 'medium'));
            if ($ruleCode === '' || $type === '') {
                throw new \InvalidArgumentException('规则缺少 ruleCode/type（规则标识仅允许 [A-Za-z0-9._-]）');
            }
            if (!in_array($severity, ['critical', 'high', 'medium', 'low'], true)) {
                throw new \InvalidArgumentException("规则 {$ruleCode} severity 非法（critical|high|medium|low）");
            }
            $targets = $rule['targets'] ?? null;
            if (!is_array($targets) || $targets === []) {
                throw new \InvalidArgumentException("规则 {$ruleCode} 缺少非空 targets 数组");
            }
            if (count($targets) > self::MAX_TARGETS_PER_RULE) {
                throw new \InvalidArgumentException("规则 {$ruleCode} targets 超过上限 " . self::MAX_TARGETS_PER_RULE);
            }
            foreach ($targets as $target) {
                $key = self::targetKey((string) $target);
                if ($key === '') {
                    throw new \InvalidArgumentException(
                        "规则 {$ruleCode} target 非法：{$target}（仅允许字母数字与 :: -> _ . \\ $）");
                }
                if (isset(TaintRules::BUILTIN_SINK_KEYS()[$key])) {
                    continue; // 内置优先防降级：内置键不可覆盖
                }
                if (!isset($overlay[$key])) {
                    $overlay[$key] = ['rule' => $ruleCode, 'type' => strtoupper($type), 'severity' => $severity];
                    $applied++;
                }
            }
        }
        TaintRules::setOverlaySinks($overlay);
        TaintRules::setOverlaySanitizers($sanitizerOverlay);
        return ['applied' => $applied, 'rules' => is_array($sinks) ? count($sinks) : 0, 'sanitizers' => $appliedSanitizers];
    }

    /** 规则标识（ruleCode/type）：[A-Za-z0-9._-] */
    private static function identifier(string $raw): string
    {
        return preg_match('~^[A-Za-z0-9._-]+$~', $raw) === 1 ? $raw : '';
    }

    /** Sink target 键归一：小写、去空白；字符白名单（函数名/::/->/_/./\$ 与命名空间分隔） */
    private static function targetKey(string $raw): string
    {
        $key = strtolower(trim($raw));
        if ($key === '' || strlen($key) > 128) {
            return '';
        }
        if (preg_match('~^[a-z0-9_:\\\\>$.\-]+$~', $key) !== 1) {
            return '';
        }
        return $key;
    }
}
