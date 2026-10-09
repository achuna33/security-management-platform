package com.codeaudit.code_audit_backend.audit.ai.skill.chatctx;

import org.springframework.stereotype.Component;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 数据域注册中心：收集全部 {@link ProjectContextProvider} Bean（对标 AuditSkillRegistry 注册模式）。
 * 供导入校验（chatContext 未注册 key 拒绝）、聚合路由与管理端展示使用。
 */
@Component
public class ProjectContextProviderRegistry {

    private final Map<String, ProjectContextProvider> providers = new LinkedHashMap<>();

    public ProjectContextProviderRegistry(List<ProjectContextProvider> providerBeans) {
        if (providerBeans != null) {
            for (ProjectContextProvider provider : providerBeans) {
                if (provider == null || provider.key() == null || provider.key().trim().isEmpty()) {
                    continue;
                }
                String key = provider.key().trim();
                ProjectContextProvider existing = providers.put(key, provider);
                if (existing != null) {
                    throw new IllegalStateException("重复的项目数据域 key: " + key);
                }
            }
        }
    }

    public Set<String> keys() {
        return Collections.unmodifiableSet(providers.keySet());
    }

    public boolean hasKey(String key) {
        return key != null && providers.containsKey(key.trim());
    }

    public ProjectContextProvider byKey(String key) {
        return key == null ? null : providers.get(key.trim());
    }

    public String descriptionOf(String key) {
        ProjectContextProvider provider = byKey(key);
        return provider != null ? provider.description() : null;
    }
}
