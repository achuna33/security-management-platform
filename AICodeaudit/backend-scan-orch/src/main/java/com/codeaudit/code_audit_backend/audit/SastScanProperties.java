package com.codeaudit.code_audit_backend.audit;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * 内置 SAST（Neo4j 规则）扫描性能配置。
 */
@Data
@Component
@ConfigurationProperties(prefix = "scan.sast")
public class SastScanProperties {

    /** 并行执行的 SAST 规则数上限 */
    private int ruleParallelism = 4;

    /** 单条规则调用链最大跳数（variable-length path 上界） */
    private int callChainMaxDepth = 12;

    /** 单条规则返回的原始路径数上限 */
    private int callChainLimit = 100;

    /** 调用链查询命中 callChainLimit 后自动扩容的硬上限 */
    private int callChainAutoExpandMaxLimit = 1000;

    /** true=单条多跳 Cypher；false=回退逐跳扩展（兼容） */
    private boolean variableLengthPathEnabled = true;

    /**
     * Neo4j SAST 调用链查询超时（秒），防止大项目无限阻塞。
     * 默认 300：多轮扫描累积调用图后 variable-length 路径查询变慢，
     * 120s 时实测出现规则事务超时（失败规则静默跳过＝漏检风险）。
     */
    private int neo4jQueryTimeoutSeconds = 300;

    public int resolvedRuleParallelism() {
        int configured = ruleParallelism > 0 ? ruleParallelism : 1;
        return Math.max(1, Math.min(configured, Math.max(4, Runtime.getRuntime().availableProcessors())));
    }
}
