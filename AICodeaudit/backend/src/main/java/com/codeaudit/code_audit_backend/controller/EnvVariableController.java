package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.service.EnvVariableService;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 环境变量管理 Controller
 * 提供 CRUD 接口
 */
@RestController
@RequestMapping("/api/env-variables")
public class EnvVariableController {

    private final EnvVariableService envVariableService;

    @Autowired
    public EnvVariableController(EnvVariableService envVariableService) {
        this.envVariableService = envVariableService;
    }

    /**
     * 分页查询环境变量（支持关键字搜索）
     * GET /api/env-variables?keyword=xxx&page=0&size=10
     */
    @GetMapping
    public ResponseEntity<?> list(
            @RequestParam(required = false) String keyword,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "10") int size,
            @RequestParam(defaultValue = "createTime") String sortBy,
            @RequestParam(defaultValue = "desc") String sortDir) {
        try {
            Sort sort = sortDir.equalsIgnoreCase("asc")
                    ? Sort.by(sortBy).ascending()
                    : Sort.by(sortBy).descending();
            PageRequest pageable = PageRequest.of(page, size, sort);
            Page<EnvVariable> result = envVariableService.findAll(keyword, pageable);

            Map<String, Object> response = new HashMap<>();
            response.put("content", result.getContent());
            response.put("totalElements", result.getTotalElements());
            response.put("totalPages", result.getTotalPages());
            response.put("currentPage", result.getNumber());
            response.put("size", result.getSize());
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            return error("查询环境变量失败", e);
        }
    }

    /**
     * 查询所有启用的环境变量（不分页，用于下拉选择等场景）
     * GET /api/env-variables/enabled
     */
    @GetMapping("/enabled")
    public ResponseEntity<?> listEnabled() {
        try {
            List<EnvVariable> list = envVariableService.findAllEnabled();
            return ResponseEntity.ok(list);
        } catch (Exception e) {
            return error("查询启用变量失败", e);
        }
    }

    /**
     * 根据ID查询
     * GET /api/env-variables/{id}
     */
    @GetMapping("/{id}")
    public ResponseEntity<?> getById(@PathVariable Long id) {
        try {
            return envVariableService.findById(id)
                    .<ResponseEntity<?>>map(ResponseEntity::ok)
                    .orElse(ResponseEntity.status(ErrorCode.NOT_FOUND.getHttpStatus())
                            .body(ErrorResponses.toHttpBody(ErrorCode.NOT_FOUND, "环境变量不存在，ID: " + id, null)));
        } catch (Exception e) {
            return error("查询环境变量失败", e);
        }
    }

    /**
     * 新增环境变量
     * POST /api/env-variables
     */
    @PostMapping
    public ResponseEntity<?> create(@RequestBody EnvVariable envVariable) {
        try {
            EnvVariable created = envVariableService.create(envVariable);
            return ResponseEntity.status(HttpStatus.CREATED).body(created);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.CONFLICT.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.CONFLICT, e.getMessage(), null));
        } catch (Exception e) {
            return error("创建环境变量失败", e);
        }
    }

    /**
     * 更新环境变量
     * PUT /api/env-variables/{id}
     */
    @PutMapping("/{id}")
    public ResponseEntity<?> update(@PathVariable Long id, @RequestBody EnvVariable envVariable) {
        try {
            EnvVariable updated = envVariableService.update(id, envVariable);
            return ResponseEntity.ok(updated);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.CONFLICT.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.CONFLICT, e.getMessage(), null));
        } catch (RuntimeException e) {
            return ResponseEntity.status(ErrorCode.NOT_FOUND.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.NOT_FOUND, e.getMessage(), null));
        } catch (Exception e) {
            return error("更新环境变量失败", e);
        }
    }

    /**
     * 删除环境变量
     * DELETE /api/env-variables/{id}
     */
    @DeleteMapping("/{id}")
    public ResponseEntity<?> delete(@PathVariable Long id) {
        try {
            envVariableService.delete(id);
            Map<String, Object> response = new HashMap<>();
            response.put("message", "删除成功");
            return ResponseEntity.ok(response);
        } catch (RuntimeException e) {
            return ResponseEntity.status(ErrorCode.NOT_FOUND.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.NOT_FOUND, e.getMessage(), null));
        } catch (Exception e) {
            return error("删除环境变量失败", e);
        }
    }

    /**
     * 切换启用/禁用状态
     * PATCH /api/env-variables/{id}/toggle
     */
    @PatchMapping("/{id}/toggle")
    public ResponseEntity<?> toggle(@PathVariable Long id) {
        try {
            EnvVariable updated = envVariableService.toggleEnabled(id);
            return ResponseEntity.ok(updated);
        } catch (RuntimeException e) {
            return ResponseEntity.status(ErrorCode.NOT_FOUND.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.NOT_FOUND, e.getMessage(), null));
        } catch (Exception e) {
            return error("切换状态失败", e);
        }
    }

    private ResponseEntity<Map<String, Object>> error(String msg, Exception e) {
        String message = msg + (e.getMessage() != null ? ": " + e.getMessage() : "");
        return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, message, null));
    }
}
