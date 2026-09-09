package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.git.GitCommitDTO;
import com.codeaudit.code_audit_backend.dto.git.GitDiffSummaryDTO;
import com.codeaudit.code_audit_backend.dto.git.GitFileContentDTO;
import com.codeaudit.code_audit_backend.dto.git.GitTreeItemDTO;
import com.codeaudit.code_audit_backend.service.GitRepositoryExplorerService;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.util.Collections;
import java.util.List;

/**
 * 仓库 Git 探查 API。
 *
 * <p>所有接口均以 {@code /api/repositories/{id}/git} 为前缀，提供：
 * <ul>
 *   <li>GET /branches  — 分支列表</li>
 *   <li>GET /tree      — 目录树（懒加载单层）</li>
 *   <li>GET /file/content  — 文件内容</li>
 *   <li>GET /file/history  — 文件提交历史</li>
 *   <li>POST /diff     — 分支 Diff</li>
 * </ul>
 * </p>
 */
@RestController
@RequestMapping("/api/repositories/{id}/git")
@RequiredArgsConstructor
@Slf4j
public class GitRepositoryExplorerController {

    private final GitRepositoryExplorerService explorerService;

    // ------------------------------------------------------------------
    // 1. 分支列表
    // ------------------------------------------------------------------

    /**
     * GET /api/repositories/{id}/git/branches
     * 返回仓库全部远端分支名称列表。
     */
    @GetMapping("/branches")
    public ResponseEntity<Object> listBranches(@PathVariable Long id) {
        try {
            List<String> branches = explorerService.listBranches(id);
            return ResponseEntity.ok(branches);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.NOT_FOUND.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.NOT_FOUND, e.getMessage(), null));
        } catch (Exception e) {
            log.error("[GitExplorer] listBranches repoId={} error={}", id, e.getMessage(), e);
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR,
                            "获取分支列表失败: " + sanitize(e.getMessage()), null));
        }
    }

    // ------------------------------------------------------------------
    // 2. 目录树（单层懒加载）
    // ------------------------------------------------------------------

    /**
     * GET /api/repositories/{id}/git/tree?branch=main&path=src/main
     * 返回指定分支、路径下的直接子项（文件/目录）列表。
     */
    @GetMapping("/tree")
    public ResponseEntity<Object> listTree(
            @PathVariable Long id,
            @RequestParam(defaultValue = "HEAD") String branch,
            @RequestParam(required = false, defaultValue = "") String path) {
        try {
            List<GitTreeItemDTO> items = explorerService.listTree(id, branch, path);
            return ResponseEntity.ok(items);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.NOT_FOUND.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.NOT_FOUND, e.getMessage(), null));
        } catch (Exception e) {
            log.error("[GitExplorer] listTree repoId={} branch={} path={} error={}", id, branch, path, e.getMessage(), e);
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR,
                            "获取目录树失败: " + sanitize(e.getMessage()), null));
        }
    }

    // ------------------------------------------------------------------
    // 3. 文件内容
    // ------------------------------------------------------------------

    /**
     * GET /api/repositories/{id}/git/file/content?branch=main&path=src/Main.java
     */
    @GetMapping("/file/content")
    public ResponseEntity<Object> getFileContent(
            @PathVariable Long id,
            @RequestParam(defaultValue = "HEAD") String branch,
            @RequestParam String path) {
        if (!StringUtils.hasText(path)) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, "path 参数不能为空", null));
        }
        try {
            GitFileContentDTO content = explorerService.getFileContent(id, branch, path);
            return ResponseEntity.ok(content);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.NOT_FOUND.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.NOT_FOUND, e.getMessage(), null));
        } catch (Exception e) {
            log.error("[GitExplorer] getFileContent repoId={} error={}", id, e.getMessage(), e);
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR,
                            "获取文件内容失败: " + sanitize(e.getMessage()), null));
        }
    }

    // ------------------------------------------------------------------
    // 4. 文件提交历史
    // ------------------------------------------------------------------

    /**
     * GET /api/repositories/{id}/git/file/history?branch=main&path=src/Main.java&page=0&size=50
     */
    @GetMapping("/file/history")
    public ResponseEntity<Object> getFileHistory(
            @PathVariable Long id,
            @RequestParam(defaultValue = "HEAD") String branch,
            @RequestParam(required = false, defaultValue = "") String path,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size) {
        size = Math.min(size, 100); // 上限 100
        try {
            List<GitCommitDTO> commits = explorerService.getFileHistory(id, branch, path, page, size);
            return ResponseEntity.ok(commits);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.NOT_FOUND.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.NOT_FOUND, e.getMessage(), null));
        } catch (Exception e) {
            log.error("[GitExplorer] getFileHistory repoId={} error={}", id, e.getMessage(), e);
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR,
                            "获取文件历史失败: " + sanitize(e.getMessage()), null));
        }
    }

    // ------------------------------------------------------------------
    // 5. 分支 Diff
    // ------------------------------------------------------------------

    /**
     * POST /api/repositories/{id}/git/diff
     * 请求体：{ "baseBranch": "main", "targetBranch": "feature/xxx", "pathFilters": [] }
     */
    @PostMapping("/diff")
    public ResponseEntity<Object> getDiff(
            @PathVariable Long id,
            @RequestBody DiffRequest request) {
        if (request == null || !StringUtils.hasText(request.getBaseBranch())
                || !StringUtils.hasText(request.getTargetBranch())) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, "baseBranch 和 targetBranch 不能为空", null));
        }
        try {
            GitDiffSummaryDTO diff = explorerService.getDiff(
                    id, request.getBaseBranch(), request.getTargetBranch(), request.getPathFilters());
            return ResponseEntity.ok(diff);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.NOT_FOUND.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.NOT_FOUND, e.getMessage(), null));
        } catch (IOException e) {
            log.error("[GitExplorer] getDiff repoId={} base={} target={} error={}",
                    id, request.getBaseBranch(), request.getTargetBranch(), e.getMessage(), e);
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR,
                            "生成 Diff 失败: " + sanitize(e.getMessage()), null));
        }
    }

    // ------------------------------------------------------------------
    // Inner request DTO
    // ------------------------------------------------------------------

    public static class DiffRequest {
        private String baseBranch;
        private String targetBranch;
        private List<String> pathFilters;

        public String getBaseBranch() { return baseBranch; }
        public void setBaseBranch(String baseBranch) { this.baseBranch = baseBranch; }
        public String getTargetBranch() { return targetBranch; }
        public void setTargetBranch(String targetBranch) { this.targetBranch = targetBranch; }
        public List<String> getPathFilters() { return pathFilters != null ? pathFilters : Collections.<String>emptyList(); }
        public void setPathFilters(List<String> pathFilters) { this.pathFilters = pathFilters; }
    }

    // ------------------------------------------------------------------
    // Utilities
    // ------------------------------------------------------------------

    private String sanitize(String msg) {
        if (!StringUtils.hasText(msg)) return "未知错误";
        String s = msg.trim().replaceAll("://[^\\s/@]+:[^\\s/@]+@", "://***:***@");
        return s.length() > 300 ? s.substring(0, 300) : s;
    }
}
