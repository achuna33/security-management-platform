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

    /**
     * 单条规则调用链最大跳数（variable-length path 上界）。
     * TODO-148 提速批次默认 12→8：路径数随深度乘性增长而真实攻击链极少超过 6 跳
     * （入口链分析口径同 TODO-135 的 5→8 档）；需要深链时配置覆盖回 12。
     */
    private int callChainMaxDepth = 8;

    /** 单条规则返回的原始路径数上限 */
    private int callChainLimit = 100;

    /**
     * T1/TODO-148：每个 sink 保留的最深根链数上限（0=不启用）。公共 Sink 反向枚举时
     * 单 sink 可吞掉全部 limit 配额（sinkCount=1 也拉满 1000 条链）——按 sink 分桶
     * 保留最深 N 条，覆盖多样性优于「任意前 N 条」，同时把污点/落库体量压到
     * sink 数 × N 量级。
     */
    private int perSinkPathCap = 20;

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

    /**
     * TODO-249：同任务重复链路的无损折叠模式（docs/sast-sink-rule-group-dedup-dev-design.md）。
     * off=与现状逐行一致；shadow=照常落行，只判定并记日志（上线前对拍用）；on=执行折叠。
     * 取值见 {@link com.codeaudit.code_audit_backend.analysis.SastSinkDedupGate.Mode}。
     */
    private String sinkDedupMode = "shadow";

    public int resolvedRuleParallelism() {
        int configured = ruleParallelism > 0 ? ruleParallelism : 1;
        return Math.max(1, Math.min(configured, Math.max(4, Runtime.getRuntime().availableProcessors())));
    }
}
