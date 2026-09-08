package com.codeaudit.code_audit_backend.scan.incremental;

import java.util.List;
import java.util.Map;

/**
 * 增量调用图更新前的子集校验：避免「路径未匹配却删库 / 误触发全量重建」。
 */
public final class IncrementalCallGraphUpdateGuard {

    public enum SubsetDecision {
        /** 有变更条目，进入解析 + 写库 */
        PARSE,
        /** 无变更条目、仅有删除类 */
        DELETE_ONLY,
        /** 规划了变更文件但未匹配到制品字节，应中止 */
        REJECT
    }

    private IncrementalCallGraphUpdateGuard() {
    }

    public static SubsetDecision decide(List<String> changedFiles, Map<String, byte[]> subset) {
        if (subset != null && !subset.isEmpty()) {
            return SubsetDecision.PARSE;
        }
        if (changedFiles != null && !changedFiles.isEmpty()) {
            return SubsetDecision.REJECT;
        }
        return SubsetDecision.DELETE_ONLY;
    }
}
