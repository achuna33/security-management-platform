package com.audit.controller;

import com.audit.dto.SecurityAuditTaskDto;
import com.audit.dto.UserDto;
import com.audit.model.User;
import com.audit.service.SecurityAuditTaskService;
import com.audit.util.SecurityUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/security-audit-tasks")
public class SecurityAuditTaskController {
    private static final Logger logger = LoggerFactory.getLogger(SecurityAuditTaskController.class);

    @Autowired
    private SecurityAuditTaskService securityAuditTaskService;

    @GetMapping
    public ResponseEntity<List<SecurityAuditTaskDto>> list(
            @RequestParam(required = false) String status,
            @RequestParam(required = false) Long assigneeId) {
        logger.info("Listing security audit tasks, status={}, assigneeId={}", status, assigneeId);
        return ResponseEntity.ok(securityAuditTaskService.listTasks(status, assigneeId));
    }

    @GetMapping("/{id}")
    public ResponseEntity<?> getById(@PathVariable Long id) {
        return securityAuditTaskService.getById(id)
                .<ResponseEntity<?>>map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.status(HttpStatus.NOT_FOUND).body("安全审计任务不存在"));
    }

    @GetMapping("/by-requirement/{requirementId}")
    public ResponseEntity<?> getByRequirementId(@PathVariable Long requirementId) {
        return securityAuditTaskService.getByRequirementId(requirementId)
                .<ResponseEntity<?>>map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.status(HttpStatus.NOT_FOUND).body("该需求暂无安全审计任务"));
    }

    @PutMapping("/{id}/status")
    public ResponseEntity<?> updateStatus(
            @PathVariable Long id,
            @RequestBody Map<String, String> body) {
        try {
            String status = body.get("status");
            String resultNotes = body.get("resultNotes");
            SecurityAuditTaskDto updated = securityAuditTaskService.updateStatus(id, status, resultNotes);
            return ResponseEntity.ok(updated);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(e.getMessage());
        } catch (Exception e) {
            logger.error("Failed to update security audit task status: {}", e.getMessage(), e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body("更新失败");
        }
    }

    @PutMapping("/{id}/assign")
    public ResponseEntity<?> assign(
            @PathVariable Long id,
            @RequestBody Map<String, Object> body) {
        try {
            Long assigneeId = null;
            if (body.get("assigneeId") != null) {
                assigneeId = ((Number) body.get("assigneeId")).longValue();
            }
            SecurityAuditTaskDto updated = securityAuditTaskService.assign(id, assigneeId);
            return ResponseEntity.ok(updated);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(e.getMessage());
        } catch (Exception e) {
            logger.error("Failed to assign security audit task: {}", e.getMessage(), e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body("指派失败");
        }
    }

    @GetMapping("/assignees")
    public ResponseEntity<List<UserDto>> listAssignees() {
        List<UserDto> users = securityAuditTaskService.listAssignableSecurityUsers().stream()
                .map(this::toUserDto)
                .collect(Collectors.toList());
        return ResponseEntity.ok(users);
    }

    @PostMapping("/{id}/claim")
    public ResponseEntity<?> claim(@PathVariable Long id) {
        try {
            User current = SecurityUtils.getCurrentUser();
            SecurityAuditTaskDto updated = securityAuditTaskService.assign(id, current.getId());
            Map<String, Object> result = new HashMap<>();
            result.put("message", "已认领任务");
            result.put("task", updated);
            return ResponseEntity.ok(result);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(e.getMessage());
        } catch (Exception e) {
            logger.error("Failed to claim security audit task: {}", e.getMessage(), e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body("认领失败");
        }
    }

    private UserDto toUserDto(User user) {
        UserDto dto = new UserDto();
        dto.setId(user.getId());
        dto.setUsername(user.getUsername());
        dto.setEmail(user.getEmail());
        dto.setRole(user.getRole());
        return dto;
    }
}
