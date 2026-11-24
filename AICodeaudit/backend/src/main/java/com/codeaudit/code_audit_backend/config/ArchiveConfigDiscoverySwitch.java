package com.codeaudit.code_audit_backend.config;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.annotation.PostConstruct;

/**
 * TODO-227 / W2：把配置可发现开关（{@code ai.audit.entry-patrol.config-discovery-enabled}）装进
 * 归档会话的进程级开关。会话由静态工厂在多处创建、不经 Spring，故以进程级布尔承接部署配置。
 */
@Component
@Slf4j
public class ArchiveConfigDiscoverySwitch {

    @Value("${ai.audit.entry-patrol.config-discovery-enabled:false}")
    private boolean configDiscoveryEnabled;

    @PostConstruct
    public void apply() {
        ProjectArchiveSession.setConfigDiscoveryEnabled(configDiscoveryEnabled);
        if (configDiscoveryEnabled) {
            log.info("归档检索已纳入配置类条目（yml / yaml / properties / xml）：ai.audit.entry-patrol.config-discovery-enabled=true");
        }
    }
}
