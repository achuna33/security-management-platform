package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;

import java.util.List;
import java.util.Set;

public interface SecurityIssueDetector {
    default List<VulnerabilityDTO> detect(String code, String language) {
        return detect(code, language, null);
    }

    List<VulnerabilityDTO> detect(String code, String language, String filePath);

    /**
     * 跨文件污点摘要入口（2026-11 链横评 L4 深化）：{@code externallyTaintedMethods} 为
     * 其它文件中"污点实参调用过的方法名"聚合——文件内同名方法的形参视为承载输入
     * （Controller 调用点与 Service 实现分文件的形态）。默认忽略（检测器按需 override）。
     */
    default List<VulnerabilityDTO> detect(String code, String language, String filePath,
                                          Set<String> externallyTaintedMethods) {
        return detect(code, language, filePath);
    }

    /**
     * 摘要收集：返回"本文件内被污点实参调用的方法名"（供跨文件聚合）。
     * 默认空集（不支持摘要的检测器零成本）。
     */
    default Set<String> collectTaintedMethodNames(String code, String language, String filePath) {
        return java.util.Collections.emptySet();
    }
}
