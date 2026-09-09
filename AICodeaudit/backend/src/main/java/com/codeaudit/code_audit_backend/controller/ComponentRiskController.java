package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.ComponentRiskSearchResultDTO;
import com.codeaudit.code_audit_backend.component.ComponentSystemUsageService;
import com.codeaudit.code_audit_backend.dto.ComponentSystemUsageSearchResultDTO;
import com.codeaudit.code_audit_backend.service.ComponentRiskService;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClientException;

import java.nio.charset.StandardCharsets;
import java.util.List;

@RestController
@RequestMapping("/api/component-risk")
@RequiredArgsConstructor
@Slf4j
public class ComponentRiskController {

    private static final String INTERNAL_ERROR_MESSAGE = "组件风险查询失败，请稍后重试";
    private static final String UPSTREAM_ERROR_MESSAGE = "组件风险查询依赖的外部服务暂不可用，请稍后重试";

    private final ComponentRiskService componentRiskService;
    private final ComponentSystemUsageService componentSystemUsageService;

    @GetMapping("/search")
    public ResponseEntity<?> search(
            @RequestParam("keyword") String keyword,
            @RequestParam(value = "ecosystem", defaultValue = "all") String ecosystem,
            @RequestParam(value = "searchType", defaultValue = "component") String searchType,
            @RequestParam(value = "version", required = false) String version) {
        try {
            ComponentRiskSearchResultDTO result = componentRiskService.search(keyword, ecosystem, searchType, version);
            return ResponseEntity.ok(result);
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, ex.getMessage(), null));
        } catch (RestClientException ex) {
            log.warn("Component risk search upstream failure: keyword={}, ecosystem={}, reason={}",
                    keyword, ecosystem, ex.getMessage());
            return ResponseEntity.status(ErrorCode.SERVICE_UNAVAILABLE.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.SERVICE_UNAVAILABLE, UPSTREAM_ERROR_MESSAGE, null));
        } catch (Exception ex) {
            log.error("Component risk search failed: keyword={}, ecosystem={}, searchType={}",
                    keyword, ecosystem, searchType, ex);
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, INTERNAL_ERROR_MESSAGE, null));
        }
    }

    @GetMapping("/system-components")
    public ResponseEntity<?> searchSystemComponents(
            @RequestParam("keyword") String keyword,
            @RequestParam(value = "ecosystem", defaultValue = "all") String ecosystem,
            @RequestParam(value = "systemId", required = false) Long systemId,
            @RequestParam(value = "packageName", required = false) List<String> packageNames) {
        try {
            ComponentSystemUsageSearchResultDTO result =
                    componentSystemUsageService.search(keyword, ecosystem, systemId, packageNames);
            return ResponseEntity.ok(result);
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, ex.getMessage(), null));
        } catch (Exception ex) {
            log.error("Component system usage search failed: keyword={}, ecosystem={}, systemId={}",
                    keyword, ecosystem, systemId, ex);
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR, "系统组件版本查询失败，请稍后重试", null));
        }
    }

    @GetMapping("/system-components/export")
    public ResponseEntity<byte[]> exportSystemComponents(
            @RequestParam("keyword") String keyword,
            @RequestParam(value = "ecosystem", defaultValue = "all") String ecosystem,
            @RequestParam(value = "systemId", required = false) Long systemId,
            @RequestParam(value = "format", defaultValue = "csv") String format,
            @RequestParam(value = "packageName", required = false) List<String> packageNames) {
        try {
            ComponentSystemUsageService.ExportPayload payload =
                    componentSystemUsageService.export(keyword, ecosystem, systemId, format, packageNames);
            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(payload.getMediaType());
            headers.setContentDisposition(ContentDisposition.builder("attachment")
                    .filename(payload.getFileName(), StandardCharsets.UTF_8)
                    .build());
            headers.add("X-Result-Truncated", String.valueOf(payload.isTruncated()));
            if (payload.getResultLimit() != null) {
                headers.add("X-Result-Limit", String.valueOf(payload.getResultLimit()));
            }
            return new ResponseEntity<byte[]>(payload.getBody(), headers, HttpStatus.OK);
        } catch (IllegalArgumentException ex) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(ex.getMessage().getBytes(StandardCharsets.UTF_8));
        } catch (Exception ex) {
            log.error("Component system usage export failed: keyword={}, ecosystem={}, systemId={}",
                    keyword, ecosystem, systemId, ex);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body("系统组件版本导出失败，请稍后重试".getBytes(StandardCharsets.UTF_8));
        }
    }
}
