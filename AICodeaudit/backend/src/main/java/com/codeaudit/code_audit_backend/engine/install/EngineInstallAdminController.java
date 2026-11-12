package com.codeaudit.code_audit_backend.engine.install;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * 扫描引擎安装命令管理端点（JWT 登录）：生成/查询/撤销一次性安装命令，
 * 页面「生成安装命令 → 容器内执行 → 安装记录」闭环的管理侧入口。
 */
@RestController
@RequestMapping("/api/system-monitor/engines/install-commands")
public class EngineInstallAdminController {

    private final EngineInstallService installService;
    private final EngineInstallProperties installProperties;

    public EngineInstallAdminController(EngineInstallService installService,
                                        EngineInstallProperties installProperties) {
        this.installService = installService;
        this.installProperties = installProperties;
    }

    /** 可安装引擎清单（含安装包就绪状态/运行时要求/worker token 配置状态）。 */
    @GetMapping("/installable-engines")
    public ResponseEntity<List<Map<String, Object>>> installableEngines() {
        return ResponseEntity.ok(installService.installableEngines());
    }

    @PostMapping
    public ResponseEntity<Map<String, Object>> create(@RequestBody CreateRequest body) {
        try {
            String operator = currentOperator();
            Map<String, Object> view = installService.create(
                    body.getEngineCode(),
                    body.getServerBaseUrl(),
                    body.getTtlMinutes(),
                    body.getPortOverride(),
                    operator);
            return ResponseEntity.ok(view);
        } catch (EngineInstallService.InstallException e) {
            return error(e);
        }
    }

    @GetMapping
    public ResponseEntity<List<Map<String, Object>>> list() {
        return ResponseEntity.ok(installService.list());
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Map<String, Object>> revoke(@PathVariable("id") Long id) {
        try {
            return ResponseEntity.ok(installService.revoke(id));
        } catch (EngineInstallService.InstallException e) {
            return error(e);
        }
    }

    static ResponseEntity<Map<String, Object>> error(EngineInstallService.InstallException e) {
        ErrorCode code;
        switch (e.getStatus()) {
            case 404:
                code = ErrorCode.NOT_FOUND;
                break;
            case 409:
                code = ErrorCode.CONFLICT;
                break;
            case 503:
                code = ErrorCode.SERVICE_UNAVAILABLE;
                break;
            case 413:
                code = ErrorCode.VALIDATION_FAILED;
                break;
            default:
                code = ErrorCode.VALIDATION_FAILED;
                break;
        }
        return ResponseEntity.status(e.getStatus())
                .body(ErrorResponses.toHttpBody(code, e.getMessage(), null));
    }

    /** 安装能力配置（前端预填 Server 地址用）。 */
    @GetMapping("/settings")
    public ResponseEntity<Map<String, Object>> settings() {
        Map<String, Object> body = new java.util.LinkedHashMap<String, Object>();
        body.put("enabled", installProperties.isEnabled());
        body.put("advertisedBaseUrl", installProperties.getAdvertisedBaseUrl());
        body.put("tokenTtlMinutes", installProperties.getTokenTtlMinutes());
        return ResponseEntity.ok(body);
    }

    private static String currentOperator() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return auth != null && auth.getName() != null ? auth.getName() : "unknown";
    }

    public static class CreateRequest {
        private String engineCode;
        private String serverBaseUrl;
        private Integer ttlMinutes;
        private Integer portOverride;

        public String getEngineCode() {
            return engineCode;
        }

        public void setEngineCode(String engineCode) {
            this.engineCode = engineCode;
        }

        public String getServerBaseUrl() {
            return serverBaseUrl;
        }

        public void setServerBaseUrl(String serverBaseUrl) {
            this.serverBaseUrl = serverBaseUrl;
        }

        public Integer getTtlMinutes() {
            return ttlMinutes;
        }

        public void setTtlMinutes(Integer ttlMinutes) {
            this.ttlMinutes = ttlMinutes;
        }

        public Integer getPortOverride() {
            return portOverride;
        }

        public void setPortOverride(Integer portOverride) {
            this.portOverride = portOverride;
        }
    }
}
