package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.ComponentRiskSearchResultDTO;
import com.codeaudit.code_audit_backend.service.ComponentRiskService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClientException;

import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/component-risk")
@RequiredArgsConstructor
@Slf4j
public class ComponentRiskController {

    private static final String INTERNAL_ERROR_MESSAGE = "组件风险查询失败，请稍后重试";
    private static final String UPSTREAM_ERROR_MESSAGE = "组件风险查询依赖的外部服务暂不可用，请稍后重试";

    private final ComponentRiskService componentRiskService;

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
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(errorBody(ex.getMessage()));
        } catch (RestClientException ex) {
            log.warn("Component risk search upstream failure: keyword={}, ecosystem={}, reason={}",
                    keyword, ecosystem, ex.getMessage());
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(errorBody(UPSTREAM_ERROR_MESSAGE));
        } catch (Exception ex) {
            log.error("Component risk search failed: keyword={}, ecosystem={}, searchType={}",
                    keyword, ecosystem, searchType, ex);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(errorBody(INTERNAL_ERROR_MESSAGE));
        }
    }

    private Map<String, Object> errorBody(String error) {
        Map<String, Object> body = new HashMap<String, Object>();
        body.put("error", error);
        return body;
    }
}
