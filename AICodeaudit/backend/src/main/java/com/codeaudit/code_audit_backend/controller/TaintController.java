package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.taint.DefaultTaintTracker;
import com.codeaudit.code_audit_backend.audit.taint.TaintPath;
import com.codeaudit.code_audit_backend.audit.taint.TaintSource;
import com.codeaudit.code_audit_backend.audit.taint.TaintVulnerability;
import com.codeaudit.code_audit_backend.neo4j.service.TaintGraphService;
import com.codeaudit.code_audit_backend.scan.ProjectGraphMutationGuard;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;
import java.util.HashMap;

@RestController
@RequestMapping("/api/taint")
@RequiredArgsConstructor
public class TaintController {

    private final DefaultTaintTracker taintTracker;
    private final TaintGraphService taintGraphService;
    private final ProjectGraphMutationGuard projectGraphMutationGuard;

    /**
     * 执行污点追踪分析
     * @param projectId 项目ID
     * @param entryPoint 入口点（可选）
     * @return 污点追踪结果
     */
    @PostMapping("/analyze")
    public ResponseEntity<Map<String, Object>> analyzeTaint(@RequestParam Long projectId, 
                                                           @RequestParam(required = false) String entryPoint) {
        try {
            // 执行污点追踪分析
            List<TaintVulnerability> vulnerabilities = taintTracker.analyzeProject(projectId, entryPoint);
            
            // 构建响应
            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("message", "污点追踪分析完成");
            response.put("vulnerabilities", vulnerabilities);
            response.put("count", vulnerabilities.size());
            
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            // 构建错误响应
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("success", false);
            errorResponse.put("message", "污点追踪分析失败: " + e.getMessage());
            
            return ResponseEntity.status(500).body(errorResponse);
        }
    }

    /**
     * 获取项目的污点来源
     * @param projectId 项目ID
     * @return 污点来源列表
     */
    @GetMapping("/sources")
    public ResponseEntity<Map<String, Object>> getTaintSources(@RequestParam Long projectId) {
        try {
            // 获取项目的污点来源
            List<TaintSource> sources = taintTracker.getTaintSources(projectId);
            
            // 构建响应
            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("message", "获取污点来源成功");
            response.put("sources", sources);
            response.put("count", sources.size());
            
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            // 构建错误响应
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("success", false);
            errorResponse.put("message", "获取污点来源失败: " + e.getMessage());
            
            return ResponseEntity.status(500).body(errorResponse);
        }
    }

    /**
     * 获取指定漏洞的详细路径
     * @param vulnerabilityId 漏洞ID
     * @return 污点传播路径
     */
    @GetMapping("/path/{vulnerabilityId}")
    public ResponseEntity<Map<String, Object>> getTaintPath(@PathVariable String vulnerabilityId) {
        try {
            // 获取漏洞的传播路径
            TaintPath path = taintTracker.getTaintPath(vulnerabilityId);
            
            // 构建响应
            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("message", "获取污点路径成功");
            response.put("path", path);
            
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            // 构建错误响应
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("success", false);
            errorResponse.put("message", "获取污点路径失败: " + e.getMessage());
            
            return ResponseEntity.status(500).body(errorResponse);
        }
    }

    /**
     * 获取项目的污点传播图数据
     * @param projectId 项目ID
     * @return 图数据
     */
    @GetMapping("/graph")
    public ResponseEntity<Map<String, Object>> getTaintGraph(@RequestParam Long projectId) {
        try {
            // 获取污点传播图数据
            Map<String, Object> graphData = taintGraphService.getTaintGraphData(projectId);
            
            // 构建响应
            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("message", "获取污点传播图成功");
            response.put("graph", graphData);
            
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            // 构建错误响应
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("success", false);
            errorResponse.put("message", "获取污点传播图失败: " + e.getMessage());
            
            return ResponseEntity.status(500).body(errorResponse);
        }
    }

    /**
     * 清除项目的污点分析结果
     * @param projectId 项目ID
     * @return 清除结果
     */
    @DeleteMapping("/clear")
    public ResponseEntity<Map<String, Object>> clearTaintAnalysis(@RequestParam Long projectId) {
        try {
            projectGraphMutationGuard.assertProjectIdle(projectId);
            try (ProjectGraphMutationGuard.Lease ignored =
                         projectGraphMutationGuard.acquireProject(projectId)) {
            // 清除污点分析结果
            taintTracker.clearAnalysisResults(projectId);
            taintGraphService.clearTaintGraphData(projectId);
            }
            
            // 构建响应
            Map<String, Object> response = new HashMap<>();
            response.put("success", true);
            response.put("message", "清除污点分析结果成功");
            
            return ResponseEntity.ok(response);
        } catch (IllegalStateException e) {
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("success", false);
            errorResponse.put("message", e.getMessage());
            return ResponseEntity.status(HttpStatus.CONFLICT).body(errorResponse);
        } catch (Exception e) {
            // 构建错误响应
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("success", false);
            errorResponse.put("message", "清除污点分析结果失败: " + e.getMessage());
            
            return ResponseEntity.status(500).body(errorResponse);
        }
    }
}
