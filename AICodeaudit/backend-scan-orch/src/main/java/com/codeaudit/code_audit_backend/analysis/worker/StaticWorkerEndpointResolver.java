package com.codeaudit.code_audit_backend.analysis.worker;

import org.springframework.stereotype.Component;

/**
 * 默认实现：始终返回静态配置 endpoint（scan-orch 独立运行时唯一实现；
 * backend 应用上下文中被 @Primary 的注册表实现覆盖）。
 */
@Component
public class StaticWorkerEndpointResolver implements WorkerEndpointResolver {

    @Override
    public String resolve(String engineCode, String staticEndpoint) {
        return staticEndpoint;
    }
}
