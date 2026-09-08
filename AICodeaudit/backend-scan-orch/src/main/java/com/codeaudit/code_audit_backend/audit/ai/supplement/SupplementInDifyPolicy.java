package com.codeaudit.code_audit_backend.audit.ai.supplement;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * 旁路补码开关策略：全局默认 false；可用项目白名单做灰度（F5）。
 * <p>
 * 生效规则：
 * <ul>
 *   <li>{@code ai.audit.supplement-in-dify=true} → 全项目开启（Phase D）</li>
 *   <li>全局 false 且白名单非空 → 仅白名单 projectId 开启</li>
 *   <li>全局 false 且白名单空 → 全部关闭（建设期默认）</li>
 * </ul>
 */
@Component
public class SupplementInDifyPolicy {

    @Value("${ai.audit.supplement-in-dify:false}")
    private boolean globalEnabled;

    /**
     * 逗号分隔的项目 ID 白名单，例如 {@code 12,34}。
     * 仅在全局关闭时用于灰度；全局开启时忽略（全开）。
     */
    @Value("${ai.audit.supplement-in-dify-project-ids:}")
    private String projectIdsRaw;

    public boolean isGloballyEnabled() {
        return globalEnabled;
    }

    public boolean hasProjectAllowlist() {
        return !parseAllowlist().isEmpty();
    }

    public boolean isEnabled(Long projectId) {
        if (globalEnabled) {
            return true;
        }
        if (projectId == null) {
            return false;
        }
        return parseAllowlist().contains(projectId);
    }

    Set<Long> parseAllowlist() {
        if (!StringUtils.hasText(projectIdsRaw)) {
            return Collections.emptySet();
        }
        Set<Long> ids = new LinkedHashSet<>();
        String[] parts = projectIdsRaw.split(",");
        for (String part : parts) {
            if (part == null) {
                continue;
            }
            String t = part.trim();
            if (t.isEmpty()) {
                continue;
            }
            try {
                ids.add(Long.parseLong(t));
            } catch (NumberFormatException ignored) {
                // skip invalid tokens
            }
        }
        return ids;
    }

    /** 单测注入 */
    public void setGlobalEnabledForTests(boolean globalEnabled) {
        this.globalEnabled = globalEnabled;
    }

    public void setProjectIdsRawForTests(String projectIdsRaw) {
        this.projectIdsRaw = projectIdsRaw;
    }
}
