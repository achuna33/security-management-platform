package com.codeaudit.code_audit_backend.config;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * 接口/抽象类型调用补边到实现类方法的配置。
 */
@Data
@Component
@ConfigurationProperties(prefix = "scan.callgraph.implementation-bridge")
public class InterfaceImplementationBridgeProperties {

    /** 是否在写库前对全项目调用图做接口→实现类桥接补边 */
    private boolean projectAugmentEnabled = true;

    /**
     * 单个接口方法最多连接的实现类方法数。
     * 超过上限时保留排序靠前的候选，而不是全部放弃。
     */
    private int maxTargetsPerCallSite = 12;
}
