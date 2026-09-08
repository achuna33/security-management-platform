package com.codeaudit.code_audit_backend.vulnintel;

import lombok.Value;

/**
 * 组件搜索命中的生态 + 包名。
 */
@Value
public class VulnIntelPackageRef {
    String ecosystem;
    String packageName;
}
