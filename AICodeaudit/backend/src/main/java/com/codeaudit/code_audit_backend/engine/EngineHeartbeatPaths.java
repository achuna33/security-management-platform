package com.codeaudit.code_audit_backend.engine;

/**
 * Heartbeat ingest and monitor query paths. Keep SecurityConfig and the
 * dedicated token filter aligned on these constants.
 */
public final class EngineHeartbeatPaths {

    public static final String INGEST = "/internal/engine-heartbeat";
    public static final String QUERY = "/api/system-monitor/engines";
    public static final String EVENTS = "/api/system-monitor/engines/events";
    /** 引擎能力可用性（引擎注册状态 × 派发通道），能力选择入口据此禁用未注册/离线引擎。 */
    public static final String CAPABILITIES = "/api/system-monitor/engines/capabilities";
    public static final String TOKEN_HEADER = "X-Heartbeat-Token";
    /**
     * 安装命令接入的实例密钥（ADR-8）：绑定过 install_secret 的实例必须携带匹配头，
     * 防伪造心跳冒充已安装实例劫持任务路由。存量静态注册实例不受影响（无 secret 不校验）。
     */
    public static final String INSTANCE_SECRET_HEADER = "X-Heartbeat-Instance-Secret";

    private EngineHeartbeatPaths() {
    }

    /**
     * 2026-11-06 权限排查修复：归一化尾部斜杠后比较。Spring 5.3（Boot 2.7）尾斜杠
     * 匹配默认开启——{@code /internal/engine-heartbeat/} 同样命中控制器映射，但旧的
     * 全等比较使 token 过滤器 shouldNotFilter 判否：尾斜杠变体绕过 X-Heartbeat-Token
     * 边界，落到 anyRequest().authenticated() 后任一平台 JWT 持有者即可注册引擎。
     */
    public static boolean isIngest(String method, String path) {
        if (!"POST".equalsIgnoreCase(method) || path == null || path.isEmpty()) {
            return false;
        }
        String normalized = path;
        while (normalized.endsWith("/") && normalized.length() > 1) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        return INGEST.equals(normalized);
    }
}
