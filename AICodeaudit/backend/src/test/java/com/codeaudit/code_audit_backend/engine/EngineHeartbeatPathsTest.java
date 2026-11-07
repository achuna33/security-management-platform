package com.codeaudit.code_audit_backend.engine;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 2026-11-06 权限排查回归（A1）：心跳 token 过滤器的尾斜杠绕过。
 * Spring 5.3 尾斜杠匹配默认开启——/internal/engine-heartbeat/ 同样命中控制器，
 * 旧的全等比较使 token 过滤器对尾斜杠变体放行，任一平台 JWT 持有者即可注册引擎。
 */
class EngineHeartbeatPathsTest {

    @Test
    void 精确路径仍然命中() {
        assertTrue(EngineHeartbeatPaths.isIngest("POST", "/internal/engine-heartbeat"));
    }

    @Test
    void 尾斜杠变体必须同样命中token校验() {
        assertTrue(EngineHeartbeatPaths.isIngest("POST", "/internal/engine-heartbeat/"),
                "尾斜杠变体必须被 token 过滤器覆盖（旧全等比较此处判否→绕过）");
        assertTrue(EngineHeartbeatPaths.isIngest("POST", "/internal/engine-heartbeat///"));
    }

    @Test
    void 非POST或无关路径不命中() {
        assertFalse(EngineHeartbeatPaths.isIngest("GET", "/internal/engine-heartbeat"));
        assertFalse(EngineHeartbeatPaths.isIngest("POST", "/api/system-monitor/engines"));
        assertFalse(EngineHeartbeatPaths.isIngest("POST", "/internal/engine-heartbeat-extra"));
        assertFalse(EngineHeartbeatPaths.isIngest("POST", null));
    }
}
