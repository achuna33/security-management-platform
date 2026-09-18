package com.codeaudit.code_audit_backend.audit.ai.supplement;

import com.codeaudit.code_audit_backend.controller.SupplementMethodController;
import com.codeaudit.code_audit_backend.dto.SupplementMethodsApiRequest;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * HTTP 补码口已关闭：任何 token/开关组合均 410。
 */
class SupplementMethodApiFlowTest {

    @Test
    void httpSupplementAlways410() {
        SupplementMethodController controller = new SupplementMethodController();
        SupplementMethodsApiRequest body = new SupplementMethodsApiRequest();
        body.setAuditToken("any-token");
        body.setRequestedMethods(new ArrayList<>(Collections.singletonList("com.example.Foo.bar()V")));
        body.setReason("unit-flow");

        ResponseEntity<Map<String, Object>> response = controller.supplementMethods(body);

        assertEquals(410, response.getStatusCodeValue());
        assertFalse((Boolean) response.getBody().get("ok"));
        assertTrue(String.valueOf(response.getBody().get("message")).contains("补码"));
    }

    @Test
    void emptyBodyStill410() {
        SupplementMethodController controller = new SupplementMethodController();
        ResponseEntity<Map<String, Object>> response = controller.supplementMethods(null);
        assertEquals(410, response.getStatusCodeValue());
    }
}
