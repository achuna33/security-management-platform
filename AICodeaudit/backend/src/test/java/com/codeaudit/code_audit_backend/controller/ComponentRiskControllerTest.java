package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.ComponentRiskSearchResultDTO;
import com.codeaudit.code_audit_backend.service.ComponentRiskService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.client.RestClientException;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ComponentRiskControllerTest {

    @Mock
    private ComponentRiskService componentRiskService;

    @InjectMocks
    private ComponentRiskController componentRiskController;

    @Test
    void search_shouldReturnOkWithResult() {
        ComponentRiskSearchResultDTO result = new ComponentRiskSearchResultDTO();
        result.setKeyword("log4j");
        when(componentRiskService.search("log4j", "all", "component", null)).thenReturn(result);

        ResponseEntity<?> response = componentRiskController.search("log4j", "all", "component", null);

        assertEquals(HttpStatus.OK, response.getStatusCode());
        assertEquals(result, response.getBody());
    }

    @Test
    void search_shouldReturnBadRequestForValidationError() {
        when(componentRiskService.search("", "all", "component", null))
                .thenThrow(new IllegalArgumentException("组件名称不能为空"));

        ResponseEntity<?> response = componentRiskController.search("", "all", "component", null);

        assertEquals(HttpStatus.BAD_REQUEST, response.getStatusCode());
        Map<?, ?> body = (Map<?, ?>) response.getBody();
        assertNotNull(body);
        assertEquals("组件名称不能为空", body.get("message"));
        assertFalse(body.containsKey("matchedPackages"));
        assertFalse(body.containsKey("findings"));
    }

    @Test
    void search_shouldReturnServiceUnavailableForUpstreamFailure() {
        when(componentRiskService.search("log4j", "all", "component", null))
                .thenThrow(new RestClientException("Connection timed out"));

        ResponseEntity<?> response = componentRiskController.search("log4j", "all", "component", null);

        assertEquals(HttpStatus.SERVICE_UNAVAILABLE, response.getStatusCode());
        Map<?, ?> body = (Map<?, ?>) response.getBody();
        assertNotNull(body);
        assertEquals("组件风险查询依赖的外部服务暂不可用，请稍后重试", body.get("message"));
        assertFalse(body.containsKey("matchedPackages"));
    }

    @Test
    void search_shouldReturnInternalServerErrorWithoutPartialPayload() {
        when(componentRiskService.search("log4j", "all", "component", null))
                .thenThrow(new RuntimeException("unexpected"));

        ResponseEntity<?> response = componentRiskController.search("log4j", "all", "component", null);

        assertEquals(HttpStatus.INTERNAL_SERVER_ERROR, response.getStatusCode());
        Map<?, ?> body = (Map<?, ?>) response.getBody();
        assertNotNull(body);
        assertEquals("组件风险查询失败，请稍后重试", body.get("message"));
        assertFalse(body.containsKey("matchedPackages"));
        assertFalse(body.containsKey("findings"));
        assertNull(body.get("warnings"));
    }
}
