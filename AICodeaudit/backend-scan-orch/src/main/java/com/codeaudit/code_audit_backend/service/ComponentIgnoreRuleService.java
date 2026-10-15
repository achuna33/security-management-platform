package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.entity.ComponentIgnoreRule;
import com.codeaudit.code_audit_backend.utils.archive.ComponentIgnoreMatcher;

import java.util.List;

/**
 * 组件忽略名单：命中组件的代码跳过 SAST 规则扫描与 AI 审计（SCA 组件清单/CVE 不受影响）。
 * 接口在 scan-orch（扫描链路与 backend AI 编排均消费），实现在 backend 单体装配。
 */
public interface ComponentIgnoreRuleService {

    /** 全部名单（管理页） */
    List<ComponentIgnoreRule> findAll();

    /** 启用中的名单（扫描/AI 运行时读取） */
    List<ComponentIgnoreRule> findEnabled();

    /** 启用名单的匹配器视图（工具层不依赖持久化实体，由服务层转换） */
    List<ComponentIgnoreMatcher.RuleEntry> findEnabledEntries();

    ComponentIgnoreRule create(ComponentIgnoreRule rule);

    ComponentIgnoreRule update(Long id, ComponentIgnoreRule rule);

    void delete(Long id);

    /** 切换启用状态，返回更新后的实体 */
    ComponentIgnoreRule toggle(Long id);
}
