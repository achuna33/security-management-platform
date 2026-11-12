package com.codeaudit.code_audit_backend.analysis.worker;

/**
 * Worker 派发 endpoint 解析 SPI（引擎注册表动态路由的接入点）。
 *
 * <p>实现方在 {@link #resolve(String, String)} 中决定本次派发使用的 base URL：
 * 默认实现原样返回静态配置（零行为变化）；backend 侧可提供 @Primary 的注册表
 * 实现（见 backend engine/routing/RegistryWorkerEndpointResolver），按
 * engine.routing.modes 将指定引擎路由到已安装且在线的引擎实例。
 *
 * <p>实现必须保证<b>引脚粘性</b>：同一引擎在实例健康期间多次调用应返回同一 URL
 * （提交+轮询+取消必须落在同一实例），仅在实例不可用时切换。
 */
public interface WorkerEndpointResolver {

    /**
     * @param engineCode     引擎码（如 PYTHON_SAST）
     * @param staticEndpoint 静态配置的 endpoint（已非空、未启用路由时应原样返回）
     * @return 本次派发使用的 base URL（不带尾斜杠）
     */
    String resolve(String engineCode, String staticEndpoint);
}
