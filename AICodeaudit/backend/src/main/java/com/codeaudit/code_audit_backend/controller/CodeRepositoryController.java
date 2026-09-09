package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.entity.CodeRepository;
import com.codeaudit.code_audit_backend.service.CodeRepositoryService;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 代码仓库控制器
 */
@Slf4j
@RestController
@RequestMapping("/api/repositories")
@RequiredArgsConstructor
@CrossOrigin(origins = "*")
public class CodeRepositoryController {

    private final CodeRepositoryService repositoryService;

    /**
     * 获取所有系统名称列表
     */
    @GetMapping("/systems")
    public ResponseEntity<List<String>> getAllSystemNames() {
        List<String> systemNames = repositoryService.getAllSystemNames();
        return ResponseEntity.ok(systemNames);
    }

    /**
     * 根据系统名称获取仓库列表
     */
    @GetMapping("/system/{systemName}")
    public ResponseEntity<List<CodeRepository>> getRepositoriesBySystemName(
            @PathVariable String systemName) {
        List<CodeRepository> repositories = repositoryService.getRepositoriesBySystemName(systemName);
        return ResponseEntity.ok(repositories);
    }

    /**
     * 搜索仓库
     */
    @GetMapping
    public ResponseEntity<Map<String, Object>> searchRepositories(
            @RequestParam(required = false) String search,
            @RequestParam(required = false) String systemName,
            @RequestParam(required = false) String status,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "10") int size) {

        Pageable pageable = PageRequest.of(page, size, Sort.by("createTime").descending());
        Page<CodeRepository> repositoryPage = repositoryService.searchRepositories(search, systemName, status, pageable);

        Map<String, Object> response = new HashMap<>();
        response.put("items", repositoryPage.getContent());
        response.put("total", repositoryPage.getTotalElements());
        response.put("page", repositoryPage.getNumber());
        response.put("size", repositoryPage.getSize());
        response.put("totalPages", repositoryPage.getTotalPages());

        return ResponseEntity.ok(response);
    }

    /**
     * 根据ID获取仓库
     */
    @GetMapping("/{id}")
    public ResponseEntity<CodeRepository> getRepositoryById(@PathVariable Long id) {
        return repositoryService.getRepositoryById(id)
                .map(ResponseEntity::ok)
                .orElse(ResponseEntity.notFound().build());
    }

    /**
     * 创建仓库
     */
    @PostMapping
    public ResponseEntity<?> createRepository(@RequestBody CodeRepository repository) {
        try {
            CodeRepository created = repositoryService.createRepository(repository);
            return ResponseEntity.ok(created);
        } catch (IllegalArgumentException e) {
            log.warn("创建仓库失败: {}", e.getMessage());
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, e.getMessage(), null));
        } catch (Exception e) {
            log.error("创建仓库失败", e);
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, "创建仓库失败: " + e.getMessage(), null));
        }
    }

    /**
     * 更新仓库
     */
    @PutMapping("/{id}")
    public ResponseEntity<?> updateRepository(
            @PathVariable Long id,
            @RequestBody CodeRepository repository) {
        try {
            CodeRepository updated = repositoryService.updateRepository(id, repository);
            return ResponseEntity.ok(updated);
        } catch (IllegalArgumentException e) {
            log.warn("更新仓库失败: {}", e.getMessage());
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, e.getMessage(), null));
        } catch (Exception e) {
            log.error("更新仓库失败", e);
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, "更新仓库失败: " + e.getMessage(), null));
        }
    }

    /**
     * 删除仓库
     */
    @DeleteMapping("/{id}")
    public ResponseEntity<?> deleteRepository(@PathVariable Long id) {
        try {
            repositoryService.deleteRepository(id);
            Map<String, String> response = new HashMap<>();
            response.put("message", "仓库删除成功");
            return ResponseEntity.ok(response);
        } catch (IllegalArgumentException e) {
            log.warn("删除仓库失败: {}", e.getMessage());
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, e.getMessage(), null));
        } catch (Exception e) {
            log.error("删除仓库失败", e);
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, "删除仓库失败: " + e.getMessage(), null));
        }
    }

    /**
     * 更新仓库状态
     */
    @PutMapping("/{id}/status")
    public ResponseEntity<?> updateRepositoryStatus(
            @PathVariable Long id,
            @RequestBody Map<String, String> request) {
        try {
            String status = request.get("status");
            if (status == null || status.isEmpty()) {
                return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                        .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, "状态不能为空", null));
            }

            CodeRepository updated = repositoryService.updateRepositoryStatus(id, status);
            return ResponseEntity.ok(updated);
        } catch (IllegalArgumentException e) {
            log.warn("更新仓库状态失败: {}", e.getMessage());
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, e.getMessage(), null));
        } catch (Exception e) {
            log.error("更新仓库状态失败", e);
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, "更新仓库状态失败: " + e.getMessage(), null));
        }
    }

    /**
     * 同步仓库
     */
    @PostMapping("/{id}/sync")
    public ResponseEntity<?> syncRepository(@PathVariable Long id) {
        try {
            CodeRepository synced = repositoryService.syncRepository(id);
            return ResponseEntity.ok(synced);
        } catch (IllegalArgumentException e) {
            log.warn("同步仓库失败: {}", e.getMessage());
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, e.getMessage(), null));
        } catch (Exception e) {
            log.error("同步仓库失败", e);
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, "同步仓库失败: " + e.getMessage(), null));
        }
    }

    /**
     * 测试仓库连接
     */
    @PostMapping("/{id}/test")
    public ResponseEntity<?> testConnection(@PathVariable Long id) {
        try {
            boolean success = repositoryService.testConnection(id);
            Map<String, Object> response = new HashMap<>();
            response.put("success", success);
            response.put("message", success ? "连接测试成功" : "连接测试失败");
            return ResponseEntity.ok(response);
        } catch (IllegalArgumentException e) {
            log.warn("测试仓库连接失败: {}", e.getMessage());
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, e.getMessage(), null));
        } catch (Exception e) {
            log.error("测试仓库连接失败", e);
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, "测试仓库连接失败: " + e.getMessage(), null));
        }
    }

    /**
     * 获取所有仓库（按系统分组）
     */
    @GetMapping("/grouped")
    public ResponseEntity<Map<String, Object>> getAllRepositoriesGrouped() {
        List<String> systemNames = repositoryService.getAllSystemNames();

        Map<String, Object> response = new HashMap<>();
        response.put("systems", systemNames);

        // 为每个系统获取仓库列表
        Map<String, List<CodeRepository>> groupedRepositories = new HashMap<>();
        for (String systemName : systemNames) {
            List<CodeRepository> repositories = repositoryService.getRepositoriesBySystemName(systemName);
            groupedRepositories.put(systemName, repositories);
        }
        response.put("repositories", groupedRepositories);

        return ResponseEntity.ok(response);
    }
}
