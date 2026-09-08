package com.codeaudit.code_audit_backend.finding;

import lombok.Value;

/**
 * 当前任务漏洞快照的完整性。只有对应扫描类型完整时，才允许将未出现的历史漏洞自动关闭。
 */
@Value
public class FindingMergeCompleteness {

    boolean sastComplete;
    boolean scaComplete;

    public static FindingMergeCompleteness complete() {
        return new FindingMergeCompleteness(true, true);
    }
}
