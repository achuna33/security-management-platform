package com.codeaudit.code_audit_backend.audit.detector;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.annotation.PostConstruct;

/**
 * TODO-212/PR-D（TODO-216）：一致性检测器灰度开关接线——检测器列表为静态注册
 * （SimpleAuditEngine.defaultDetectors），无法直接注入配置；经静态开关位翻转，
 * 默认 false=恒空结果（零漂移），开启后产 CANDIDATE 走 SAST 通道交主轨道复核。
 */
@Component
public class AuthzConsistencyDetectorSwitch {

    @Value("${ai.audit.authz-consistency-detector.enabled:false}")
    private boolean enabled;

    @PostConstruct
    void apply() {
        AuthzConsistencyDetector.setEnabled(enabled);
    }
}
