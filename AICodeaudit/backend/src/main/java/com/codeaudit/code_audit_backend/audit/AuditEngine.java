package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import java.util.List;
import java.util.Map;

public interface AuditEngine {
    /**
     * 执行代码审计
     * @param code 要审计的代码
     * @param language 代码语言
     * @return 检测到的漏洞列表
     */
    List<VulnerabilityDTO> auditCode(String code, String language);

    /**
     * 执行文件审计
     * @param filePath 文件路径
     * @param language 代码语言
     * @return 检测到的漏洞列表
     */
    List<VulnerabilityDTO> auditFile(String filePath, String language);

    /**
     * 获取支持的语言列表
     * @return 支持的语言列表
     */
    List<String> getSupportedLanguages();

    /**
     * 获取支持的漏洞类型
     * @return 支持的漏洞类型
     */
    Map<String, String> getSupportedVulnerabilityTypes();
}