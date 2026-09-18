package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.SupplementMethodsApiRequest;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;

import java.util.Collections;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SupplementMethodControllerTest {

    @Test
    void alwaysReturns410Gone() {
        SupplementMethodController controller = new SupplementMethodController();
        SupplementMethodsApiRequest body = new SupplementMethodsApiRequest();
        body.setAuditToken("tok-1");
        body.setRequestedMethods(Collections.singletonList("com.example.Foo.bar()V"));

        ResponseEntity<Map<String, Object>> response = controller.supplementMethods(body);

        assertEquals(410, response.getStatusCodeValue());
        Map<String, Object> resp = response.getBody();
        assertNotNull(resp);
        assertFalse((Boolean) resp.get("ok"));
        assertTrue(String.valueOf(resp.get("message")).contains("补码"));
    }

    @Test
    void nullBodyStill410() {
        SupplementMethodController controller = new SupplementMethodController();
        ResponseEntity<Map<String, Object>> response = controller.supplementMethods(null);
        assertEquals(410, response.getStatusCodeValue());
        assertFalse((Boolean) response.getBody().get("ok"));
    }
}
