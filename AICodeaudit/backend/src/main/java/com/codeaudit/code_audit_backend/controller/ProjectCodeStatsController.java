package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.export.report.ProjectCodeStatsQueryService;
import com.codeaudit.code_audit_backend.export.report.ProjectCodeStatsQueryService.ProjectCodeStatsNotFoundException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 项目代码规模查询：漏洞审计页展示真实代码规模用（GET /api/projects/{projectId}/code-stats?taskId=）。
 *
 * <p>增量接口，不改动既有接口与安全配置：统计口径与漏洞报告导出同源
 * （见 {@link ProjectCodeStatsQueryService}）；鉴权沿用 SecurityConfig 的 anyRequest().authenticated()
 * ——/api/projects/** 的 ADMIN+ 限制只作用于 PUT / DELETE，GET 登录即可。</p>
 */
@Slf4j
@RestController
@RequestMapping("/api/projects/{projectId}/code-stats")
@RequiredArgsConstructor
public class ProjectCodeStatsController {

    private final ProjectCodeStatsQueryService queryService;

    /** taskId 可选：传了按该任务的代码包统计（须为本项目任务），不传取最近一次成功扫描任务。 */
    @GetMapping
    public ResponseEntity<?> getCodeStats(
            @PathVariable Long projectId,
            @RequestParam(required = false) Long taskId) {
        try {
            return ResponseEntity.ok(queryService.measure(projectId, taskId));
        } catch (ProjectCodeStatsNotFoundException ex) {
            return error(HttpStatus.NOT_FOUND, ex.getMessage());
        } catch (Exception ex) {
            // 详情只进日志：异常消息可能带存储路径 / SQL，不回传给前端
            log.error("代码规模查询失败 projectId={} taskId={}", projectId, taskId, ex);
            return error(HttpStatus.INTERNAL_SERVER_ERROR, "代码规模查询失败");
        }
    }

    private static ResponseEntity<?> error(HttpStatus status, String message) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("success", Boolean.FALSE);
        body.put("message", message);
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body(body);
    }
}
