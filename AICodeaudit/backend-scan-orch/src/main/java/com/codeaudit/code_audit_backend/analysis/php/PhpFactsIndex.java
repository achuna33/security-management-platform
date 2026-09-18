package com.codeaudit.code_audit_backend.analysis.php;

import lombok.Builder;
import lombok.Data;

import java.util.List;
import java.util.Map;

/**
 * php-analysis-worker facts 的内存索引（M1.5 导入产物）。
 *
 * <p>逻辑签名约定见 docs/php-commercial-grade-sast-execution-guide.md §1.3.3：
 * {@code php:相对路径#符号名}；调用边只保留已解析（calleeLogicalId 非空）的确定性边。
 */
@Data
@Builder
public class PhpFactsIndex {

    private String schemaVersion;
    private String framework;
    private int phpFileCount;

    /** method/function 符号行（含 logicalId）。 */
    private List<Map<String, Object>> callableSymbols;

    /** 已解析调用边（callerLogicalId + calleeLogicalId 非空）。 */
    private List<Map<String, Object>> resolvedCalls;

    /** 全部调用边（含未解析，供统计与后续启发式）。 */
    private List<Map<String, Object>> allCalls;

    private List<Map<String, Object>> routes;

    /** Worker 污点引擎产物（verdict/trace 已按五档契约）。 */
    private List<Map<String, Object>> findings;

    private List<Map<String, Object>> parseErrors;

    /** 原始 facts 文档（M-P3③：incremental 元数据等顶层键判断用）。 */
    private java.util.Map<String, Object> rawFacts;

    public int resolvedEdgeCount() {
        return resolvedCalls == null ? 0 : resolvedCalls.size();
    }

    public int parseErrorCount() {
        return parseErrors == null ? 0 : parseErrors.size();
    }
}
