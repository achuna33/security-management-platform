package com.codeaudit.code_audit_backend.audit.rule;

import com.codeaudit.code_audit_backend.audit.taint.TaintVulnerability;
import com.codeaudit.code_audit_backend.audit.taint.TaintVariable;

import java.util.List;

/**
 * 规则接口
 * 定义安全规则的基本结构和行为
 */
public interface Rule {
    /**
     * 获取规则ID
     * @return 规则ID
     */
    String getId();

    /**
     * 获取规则名称
     * @return 规则名称
     */
    String getName();

    /**
     * 获取规则描述
     * @return 规则描述
     */
    String getDescription();

    /**
     * 获取规则类型
     * @return 规则类型
     */
    String getType();

    /**
     * 获取规则严重程度
     * @return 严重程度
     */
    String getSeverity();

    /**
     * 获取规则状态
     * @return 状态
     */
    boolean isEnabled();

    /**
     * 设置规则状态
     * @param enabled 状态
     */
    void setEnabled(boolean enabled);

    /**
     * 执行规则检测
     * @param variable 变量
     * @return 检测到的漏洞列表
     */
    List<TaintVulnerability> execute(TaintVariable variable);

    /**
     * 检查变量是否匹配规则
     * @param variable 变量
     * @return 是否匹配
     */
    boolean matches(TaintVariable variable);

    /**
     * 获取修复建议
     * @return 修复建议
     */
    String getRecommendation();
}
