package com.codeaudit.code_audit_backend.engine;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * 引擎能力可用性查询：项目配置、批量扫描等能力选择入口据此禁用未注册/离线的引擎。
 * 仅登录即可读（与「扫描引擎」Tab 查询同权限面）。
 */
@RestController
@RequestMapping(EngineHeartbeatPaths.QUERY)
public class EngineCapabilityController {

    private final EngineCapabilityService capabilityService;

    public EngineCapabilityController(EngineCapabilityService capabilityService) {
        this.capabilityService = capabilityService;
    }

    @GetMapping("/capabilities")
    public ResponseEntity<Map<String, Object>> capabilities() {
        return ResponseEntity.ok(capabilityService.snapshot());
    }
}
