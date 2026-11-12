package com.codeaudit.code_audit_backend.engine.routing;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 扫描任务动态路由配置（engine.routing.modes）。
 *
 * <p>格式 {@code CODE=mode,CODE=mode}，mode ∈ {static, registry}；默认空 = 全部
 * static（零行为变化）。registry 模式仅路由 provenance=INSTALL_COMMAND 且共享
 * 制品目录可达的在线实例（ADR-8 信任红线）。
 */
@Component
@ConfigurationProperties(prefix = "engine.routing")
public class EngineRoutingProperties {

    private String modes = "";

    public String getModes() {
        return modes == null ? "" : modes;
    }

    public void setModes(String modes) {
        this.modes = modes;
    }

    public Map<String, String> modeMap() {
        if (!StringUtils.hasText(getModes())) {
            return Collections.emptyMap();
        }
        Map<String, String> map = new LinkedHashMap<String, String>();
        for (String part : getModes().split(",")) {
            if (!StringUtils.hasText(part) || !part.contains("=")) {
                continue;
            }
            String[] kv = part.split("=", 2);
            String code = kv[0].trim().toUpperCase();
            String mode = kv[1].trim().toLowerCase();
            if (StringUtils.hasText(code) && StringUtils.hasText(mode)) {
                map.put(code, mode);
            }
        }
        return map;
    }

    public boolean isRegistryRouting(String engineCode) {
        if (engineCode == null) {
            return false;
        }
        return "registry".equals(modeMap().get(engineCode.trim().toUpperCase()));
    }
}
