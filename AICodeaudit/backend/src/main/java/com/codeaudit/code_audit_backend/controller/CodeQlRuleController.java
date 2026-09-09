package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;

import com.codeaudit.code_audit_backend.entity.CodeQlRule;
import com.codeaudit.code_audit_backend.service.CodeQlRuleService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/codeql-rules")
@RequiredArgsConstructor
@Slf4j
public class CodeQlRuleController {

    private final CodeQlRuleService codeQlRuleService;

    /**
     * 获取所有CodeQL规则
     * @return 规则列表
     */
    @GetMapping
    public ResponseEntity<List<CodeQlRule>> getAllRules() {
        try {
            List<CodeQlRule> rules = codeQlRuleService.getAllRules();
            return ResponseEntity.ok(rules);
        } catch (Exception e) {
            log.error("获取CodeQL规则失败", e);
            return ResponseEntity.status(500).build();
        }
    }

    /**
     * 根据ID获取规则
     * @param id 规则ID
     * @return 规则对象
     */
    @GetMapping("/{id}")
    public ResponseEntity<CodeQlRule> getRuleById(@PathVariable Long id) {
        try {
            CodeQlRule rule = codeQlRuleService.getRuleById(id);
            if (rule == null) {
                return ResponseEntity.notFound().build();
            }
            return ResponseEntity.ok(rule);
        } catch (Exception e) {
            log.error("获取CodeQL规则失败", e);
            return ResponseEntity.status(500).build();
        }
    }

    /**
     * 创建规则
     * @param rule 规则对象
     * @return 创建的规则
     */
    @PostMapping
    public ResponseEntity<CodeQlRule> createRule(@RequestBody CodeQlRule rule) {
        try {
            CodeQlRule createdRule = codeQlRuleService.createRule(rule);
            return ResponseEntity.ok(createdRule);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(null);
        } catch (Exception e) {
            log.error("创建CodeQL规则失败", e);
            return ResponseEntity.status(500).build();
        }
    }

    /**
     * 更新规则
     * @param id 规则ID
     * @param rule 规则对象
     * @return 更新后的规则
     */
    @PutMapping("/{id}")
    public ResponseEntity<CodeQlRule> updateRule(@PathVariable Long id, @RequestBody CodeQlRule rule) {
        try {
            CodeQlRule updatedRule = codeQlRuleService.updateRule(id, rule);
            return ResponseEntity.ok(updatedRule);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(null);
        } catch (Exception e) {
            log.error("更新CodeQL规则失败", e);
            return ResponseEntity.status(500).build();
        }
    }

    /**
     * 删除规则
     * @param id 规则ID
     * @return 删除结果
     */
    @DeleteMapping("/{id}")
    public ResponseEntity<?> deleteRule(@PathVariable Long id) {
        try {
            boolean success = codeQlRuleService.deleteRule(id);
            Map<String, Boolean> response = new HashMap<>();
            response.put("success", success);
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            log.error("删除CodeQL规则失败", e);
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, "操作失败", null));
        }
    }

    /**
     * 切换规则状态
     * @param id 规则ID
     * @param enabled 是否启用
     * @return 切换后的规则
     */
    @PutMapping("/{id}/status")
    public ResponseEntity<CodeQlRule> toggleRuleStatus(@PathVariable Long id, @RequestBody Map<String, Boolean> request) {
        try {
            // 获取启用状态
            Boolean enabled = request.get("enabled");
            if (enabled == null) {
                return ResponseEntity.badRequest().body(null);
            }
            CodeQlRule rule = codeQlRuleService.toggleRuleStatus(id, enabled);
            return ResponseEntity.ok(rule);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(null);
        } catch (Exception e) {
            log.error("切换CodeQL规则状态失败", e);
            return ResponseEntity.status(500).build();
        }
    }

    /**
     * 批量更新规则状态
     * @param ruleIds 规则ID列表
     * @param enabled 是否启用
     * @return 更新结果
     */
    @PatchMapping("/batch-status")
    public ResponseEntity<?> batchToggleRuleStatus(@RequestParam List<Long> ruleIds, @RequestParam boolean enabled) {
        try {
            boolean success = codeQlRuleService.batchToggleRuleStatus(ruleIds, enabled);
            Map<String, Boolean> response = new HashMap<>();
            response.put("success", success);
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            log.error("批量更新CodeQL规则状态失败", e);
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, "操作失败", null));
        }
    }

    /**
     * 初始化默认CodeQL规则
     * @return 初始化结果
     */
    @PostMapping("/initialize")
    public ResponseEntity<?> initializeDefaultRules() {
        try {
            boolean success = codeQlRuleService.initializeDefaultRules();
            Map<String, Boolean> response = new HashMap<>();
            response.put("success", success);
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            log.error("初始化默认CodeQL规则失败", e);
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, "操作失败", null));
        }
    }
}