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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.HashMap;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 通用系统设置接口。2026-12-03 TODO-241（运维验收 OPS-01）：此前读写方法都没有授权声明，
 * 落到 anyRequest().authenticated()——普通用户可读、可写全量系统设置（含对象存储 SecretKey）。
 * 现按角色收口：
 * <ul>
 *   <li>读取（列表 / 按键 / 按类型 / 默认值 / 图盘点）：超级管理员、管理员；密钥类设置值不回显。</li>
 *   <li>{@code PUT /batch}（平台设置页在用）：超级管理员、管理员；密钥类设置回传占位符或留空 = 保持原值。</li>
 *   <li>无界面入口的写操作（新建 / 按 ID 更新 / 删除 / 重置 / 初始化）：仅超级管理员。</li>
 * </ul>
 * 脱敏口径与环境变量页一致：键名含 API_KEY / PASSWORD / SECRET / TOKEN 的值以占位符返回。
 */
@RestController
@RequestMapping("/api/system-settings")
@PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')")
public class SystemSettingController {

    private static final Logger log = LoggerFactory.getLogger(SystemSettingController.class);

    /** 密钥类设置值的读取占位符；前端原样回传即表示「保持原值」。 */
    static final String MASKED_VALUE = "【系统密钥，不予显示】";

    private static final Pattern SENSITIVE_KEY_PATTERN =
            Pattern.compile("(?i).*(API_KEY|PASSWORD|SECRET|TOKEN).*");

    /**
     * 键名带敏感词、但并不是密钥的配置（数值项），按键名精确放行、不脱敏——
     * 否则管理员经接口读到的只是占位符，和真正的密钥混在一起（2026-12-03 TODO-241 角色验证时发现）。
     * 只放行这几个确切的键，同前缀的其它键仍按密钥处理。
     */
    private static final Set<String> NON_SECRET_KEYS_WITH_SENSITIVE_WORDS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(
                    "security.passwordExpiryDays",
                    "security.auth.token-expiration-ms")));

    static boolean isSensitiveKey(String settingKey) {
        return settingKey != null
                && !NON_SECRET_KEYS_WITH_SENSITIVE_WORDS.contains(settingKey)
                && SENSITIVE_KEY_PATTERN.matcher(settingKey).matches();
    }

    /** 密钥不回显，编辑页拿不到明文：回传占位符或留空都表示「保持原值」，不能当成清空。 */
    static boolean keepsExistingValue(String value) {
        return value == null || value.trim().isEmpty() || MASKED_VALUE.equals(value.trim());
    }

    /** 返回脱敏副本，避免 OSIV 会话内改写受管实体导致脏写回库（同 EnvVariableController）。 */
    static SystemSetting masked(SystemSetting source) {
        if (source == null) {
            return null;
        }
        SystemSetting copy = new SystemSetting();
        copy.setId(source.getId());
        copy.setSettingKey(source.getSettingKey());
        copy.setSettingValue(isSensitiveKey(source.getSettingKey()) ? MASKED_VALUE : source.getSettingValue());
        copy.setDescription(source.getDescription());
        copy.setSettingType(source.getSettingType());
        copy.setEnabled(source.isEnabled());
        copy.setCreateTime(source.getCreateTime());
        copy.setUpdateTime(source.getUpdateTime());
        return copy;
    }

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
        List<SystemSetting> safe = new ArrayList<>();
        for (SystemSetting setting : settings) {
            safe.add(masked(setting));
        }
        return ResponseEntity.ok(safe);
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
            return ResponseEntity.ok(masked(setting));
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
        return ResponseEntity.ok(masked(systemSettingService.getSettingByKey(key)));
    }

    /**
     * 根据类型获取系统设置
     * @param type 设置类型
     * @return 系统设置列表
     */
    @GetMapping("/type/{type}")
    public ResponseEntity<List<SystemSetting>> getSettingsByType(@PathVariable("type") String type) {
        List<SystemSetting> settings = systemSettingService.getSettingsByType(type);
        List<SystemSetting> safe = new ArrayList<>();
        for (SystemSetting setting : settings) {
            safe.add(masked(setting));
        }
        return ResponseEntity.ok(safe);
    }

    /**
     * 创建系统设置
     * @param setting 系统设置对象
     * @return 创建的系统设置对象
     */
    @PostMapping
    @PreAuthorize("hasAuthority('ROLE_SUPER_ADMIN')")
    public ResponseEntity<SystemSetting> createSetting(@RequestBody SystemSetting setting) {
        try {
            SystemSetting createdSetting = systemSettingService.createSetting(setting);
            return ResponseEntity.status(HttpStatus.CREATED).body(masked(createdSetting));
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
    @PreAuthorize("hasAuthority('ROLE_SUPER_ADMIN')")
    public ResponseEntity<SystemSetting> updateSetting(@PathVariable Long id, @RequestBody SystemSetting setting) {
        SystemSetting existing = systemSettingService.getSettingById(id);
        if (existing != null && isSensitiveKey(existing.getSettingKey()) && keepsExistingValue(setting.getSettingValue())) {
            setting.setSettingValue(existing.getSettingValue());
        }
        SystemSetting updatedSetting = systemSettingService.updateSetting(id, setting);
        if (updatedSetting != null) {
            return ResponseEntity.ok(masked(updatedSetting));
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
    @PreAuthorize("hasAuthority('ROLE_SUPER_ADMIN')")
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
        Map<String, String> toWrite = new HashMap<>();
        Map<String, Boolean> result = new HashMap<>();
        for (Map.Entry<String, String> entry : settingsMap.entrySet()) {
            String key = entry.getKey();
            boolean keep = isSensitiveKey(key) && keepsExistingValue(entry.getValue());
            if (keep) {
                result.put(key, true);
            } else {
                toWrite.put(key, entry.getValue());
            }
        }
        result.putAll(systemSettingService.batchUpdateSettings(toWrite));
        return ResponseEntity.ok(result);
    }

    /**
     * 重置系统设置到默认值
     * @param type 设置类型（可选，为空则重置所有）
     * @return 重置结果
     */
    @PutMapping("/reset")
    @PreAuthorize("hasAuthority('ROLE_SUPER_ADMIN')")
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
    @PreAuthorize("hasAuthority('ROLE_SUPER_ADMIN')")
    public ResponseEntity<Map<String, Object>> initializeDefaultSettings() {
        try {
            // 初始化所有默认设置
            for (String key : new String[]{
                "upload.max-size-mb",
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
