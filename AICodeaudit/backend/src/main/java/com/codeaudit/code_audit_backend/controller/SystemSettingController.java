package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;

import com.codeaudit.code_audit_backend.entity.SystemSetting;
import com.codeaudit.code_audit_backend.scan.ProjectGraphMutationGuard;
import com.codeaudit.code_audit_backend.service.SystemSettingService;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;
import java.util.HashMap;

@RestController
@RequestMapping("/api/system-settings")
public class SystemSettingController {

    private static final Logger log = LoggerFactory.getLogger(SystemSettingController.class);

    @Autowired
    private SystemSettingService systemSettingService;

    @Autowired
    private ProjectGraphMutationGuard projectGraphMutationGuard;

    @Autowired
    private com.codeaudit.code_audit_backend.scan.hygiene.Neo4jGraphHygieneService graphHygieneService;

    @Value("${spring.neo4j.uri}")
    private String neo4jUri;

    @Value("${spring.neo4j.authentication.username}")
    private String neo4jUsername;

    @Value("${spring.neo4j.authentication.password}")
    private String neo4jPassword;

    /**
     * 获取所有系统设置
     * @return 系统设置列表
     */
    @GetMapping
    public ResponseEntity<List<SystemSetting>> getAllSettings() {
        List<SystemSetting> settings = systemSettingService.getAllSettings();
        return ResponseEntity.ok(settings);
    }

    /**
     * 根据ID获取系统设置
     * @param id 设置ID
     * @return 系统设置对象
     */
    @GetMapping("/{id}")
    public ResponseEntity<SystemSetting> getSettingById(@PathVariable Long id) {
        SystemSetting setting = systemSettingService.getSettingById(id);
        if (setting != null) {
            return ResponseEntity.ok(setting);
        } else {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(null);
        }
    }

    /**
     * 根据键名获取系统设置
     * @param key 设置键名
     * @return 系统设置对象
     */
    @GetMapping("/key/{key}")
    public ResponseEntity<SystemSetting> getSettingByKey(@PathVariable("key") String key) {
        SystemSetting setting = systemSettingService.getSettingByKey(key);
        return ResponseEntity.ok(setting);
    }

    /**
     * 根据类型获取系统设置
     * @param type 设置类型
     * @return 系统设置列表
     */
    @GetMapping("/type/{type}")
    public ResponseEntity<List<SystemSetting>> getSettingsByType(@PathVariable("type") String type) {
        List<SystemSetting> settings = systemSettingService.getSettingsByType(type);
        return ResponseEntity.ok(settings);
    }

    /**
     * 创建系统设置
     * @param setting 系统设置对象
     * @return 创建的系统设置对象
     */
    @PostMapping
    public ResponseEntity<SystemSetting> createSetting(@RequestBody SystemSetting setting) {
        try {
            SystemSetting createdSetting = systemSettingService.createSetting(setting);
            return ResponseEntity.status(HttpStatus.CREATED).body(createdSetting);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(null);
        }
    }

    /**
     * 更新系统设置
     * @param id 设置ID
     * @param setting 系统设置对象
     * @return 更新后的系统设置对象
     */
    @PutMapping("/{id}")
    public ResponseEntity<SystemSetting> updateSetting(@PathVariable Long id, @RequestBody SystemSetting setting) {
        SystemSetting updatedSetting = systemSettingService.updateSetting(id, setting);
        if (updatedSetting != null) {
            return ResponseEntity.ok(updatedSetting);
        } else {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(null);
        }
    }

    /**
     * 删除系统设置
     * @param id 设置ID
     * @return 响应状态
     */
    @DeleteMapping("/{id}")
    public ResponseEntity<Void> deleteSetting(@PathVariable Long id) {
        systemSettingService.deleteSetting(id);
        return ResponseEntity.status(HttpStatus.NO_CONTENT).build();
    }

    /**
     * 批量更新系统设置
     * @param settingsMap 设置键值对映射
     * @return 更新结果
     */
    @PutMapping("/batch")
    public ResponseEntity<Map<String, Boolean>> batchUpdateSettings(@RequestBody Map<String, String> settingsMap) {
        Map<String, Boolean> result = systemSettingService.batchUpdateSettings(settingsMap);
        return ResponseEntity.ok(result);
    }

    /**
     * 重置系统设置到默认值
     * @param type 设置类型（可选，为空则重置所有）
     * @return 重置结果
     */
    @PutMapping("/reset")
    public ResponseEntity<Map<String, Boolean>> resetSettingsToDefault(@RequestParam(value = "type", required = false) String type) {
        boolean result = systemSettingService.resetSettingsToDefault(type);
        Map<String, Boolean> response = new HashMap<>();
        response.put("success", result);
        return ResponseEntity.ok(response);
    }

    /**
     * 获取系统设置的默认值
     * @param key 设置键名
     * @return 默认值
     */
    @GetMapping("/default/{key}")
    public ResponseEntity<Map<String, String>> getDefaultSettingValue(@PathVariable("key") String key) {
        String defaultValue = systemSettingService.getDefaultSettingValue(key);
        if (defaultValue != null) {
            Map<String, String> response = new HashMap<>();
            response.put("key", key);
            response.put("defaultValue", defaultValue);
            return ResponseEntity.ok(response);
        } else {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(null);
        }
    }

    /**
     * 初始化系统默认设置
     * @return 初始化结果
     */
    @PostMapping("/initialize")
    public ResponseEntity<Map<String, Object>> initializeDefaultSettings() {
        try {
            // 初始化所有默认设置
            for (String key : new String[]{
                "audit.maxFileSize", "audit.maxClassCount", "audit.timeoutMinutes", "audit.threadPoolSize",
                "storage.uploadDir", "storage.maxTotalSize", "storage.retentionDays",
                "notification.enabled", "notification.emailServer", "notification.emailPort", "notification.emailUsername", "notification.emailPassword",
                "system.maxProjects", "system.maxUsers", "system.sessionTimeout", "system.logLevel",
                "ui.defaultSkin", "ui.systemTitle", "ui.systemIcon",
                "security.passwordExpiryDays", "security.maxLoginAttempts", "security.lockoutDurationMinutes", "security.allowedOrigins"
            }) {
                systemSettingService.getSettingByKey(key); // 触发默认设置创建
            }
            Map<String, Object> response = new HashMap<String, Object>();
            response.put("success", true);
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, "操作失败", null));
        }
    }

    /**
     * Neo4j 图数据盘点（只读）：各项目图规模、构建状态、最后活跃时间与孤儿标记，
     * 用于评估冷图占比、决定是否开启驱逐（scan.graph-hygiene.cold-evict-days）。
     */
    @GetMapping("/graph-inventory")
    public ResponseEntity<Map<String, Object>> graphInventory() {
        try {
            return ResponseEntity.ok(graphHygieneService.graphInventory());
        } catch (Exception e) {
            log.warn("图数据盘点失败: {}", e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR,
                            "图数据盘点失败: " + e.getMessage(), null));
        }
    }

    /**
     * 清除数据库数据
     * @param type 清除类型：neo4j, mysql, all
     * @return 清除结果
     */
    @DeleteMapping("/clear-database")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:system:data:clear')")
    public ResponseEntity<Map<String, Object>> clearDatabase(@RequestParam(value = "type", required = true) String type) {
        Map<String, Object> response = new HashMap<>();
        try {
            switch (type.toLowerCase()) {
                case "neo4j":
                    try (ProjectGraphMutationGuard.Lease ignored =
                                 projectGraphMutationGuard.acquireAll()) {
                        clearNeo4jDatabase();
                    }
                    response.put("success", true);
                    response.put("message", "Neo4j数据库清除成功");
                    break;
                case "mysql":
                case "all":
                    return ResponseEntity.status(HttpStatus.NOT_IMPLEMENTED).body(
                            ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST,
                                    "该入口不再支持 MySQL/all 清除；请使用 /api/clear 下的精确清理接口", null));
                default:
                    return ResponseEntity.badRequest().body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST,
                            "无效的清除类型，支持：neo4j, mysql, all", null));
            }
            LogUtils.logAudit("SYSTEM_DATA_CLEAR", "type=" + type);
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, "数据库清除失败: " + e.getMessage(), null));
        }
    }

    /**
     * 清除Neo4j数据库
     */
    private void clearNeo4jDatabase() {
        org.neo4j.driver.AuthToken authToken = org.neo4j.driver.AuthTokens.basic(neo4jUsername, neo4jPassword);
        try (org.neo4j.driver.Driver driver = org.neo4j.driver.GraphDatabase.driver(neo4jUri, authToken)) {
            try (org.neo4j.driver.Session session = driver.session()) {
                // 清除所有节点和关系
                session.run("MATCH (n) DETACH DELETE n");
                log.info("Neo4j数据库已清除");
            }
        }
    }

}
