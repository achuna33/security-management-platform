package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GoAuthMiddlewareBypassDetectorTest {

    private final GoAuthMiddlewareBypassDetector detector = new GoAuthMiddlewareBypassDetector();

    @Test
    void detectsNetHttpMiddlewareContinuingAfterHttpError() {
        String code = "package demo\n"
                + "func Auth(next http.Handler) http.Handler {\n"
                + "  return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                + "    if r.Header.Get(\"Authorization\") == \"\" {\n"
                + "      http.Error(w, \"unauthorized\", http.StatusUnauthorized)\n"
                + "    }\n"
                + "    next.ServeHTTP(w, r)\n"
                + "  })\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "middleware.go");

        assertFalse(findings.isEmpty());
        assertEquals("AUTH_BYPASS", findings.get(0).getType());
        assertEquals("5", findings.get(0).getLine());
        assertEquals("Auth", findings.get(0).getMethodName());
        assertEquals(Boolean.TRUE, findings.get(0).getHit());
    }

    @Test
    void detectsGinMiddlewareContinuingAfterJsonUnauthorized() {
        String code = "package demo\n"
                + "func Auth(c *gin.Context) {\n"
                + "  if c.GetHeader(\"Authorization\") == \"\" {\n"
                + "    c.JSON(401, gin.H{\"error\": \"unauthorized\"})\n"
                + "  }\n"
                + "  c.Next()\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "middleware.go");

        assertFalse(findings.isEmpty());
        assertEquals("AUTH_BYPASS", findings.get(0).getType());
        assertEquals("4", findings.get(0).getLine());
    }

    @Test
    void ignoresReturnAfterFailureResponse() {
        String code = "package demo\n"
                + "func Auth(next http.Handler) http.Handler {\n"
                + "  return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                + "    if r.Header.Get(\"Authorization\") == \"\" {\n"
                + "      http.Error(w, \"unauthorized\", http.StatusUnauthorized)\n"
                + "      return\n"
                + "    }\n"
                + "    next.ServeHTTP(w, r)\n"
                + "  })\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "middleware.go");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresGinAbortAfterFailureResponse() {
        String code = "package demo\n"
                + "func Auth(c *gin.Context) {\n"
                + "  if c.GetHeader(\"Authorization\") == \"\" {\n"
                + "    c.JSON(http.StatusUnauthorized, gin.H{\"error\": \"unauthorized\"})\n"
                + "    c.Abort()\n"
                + "  }\n"
                + "  c.Next()\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "middleware.go");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresElseGuardedNextHandler() {
        String code = "package demo\n"
                + "func Auth(next http.Handler) http.Handler {\n"
                + "  return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
                + "    if r.Header.Get(\"Authorization\") == \"\" {\n"
                + "      http.Error(w, \"unauthorized\", 401)\n"
                + "    } else {\n"
                + "      next.ServeHTTP(w, r)\n"
                + "    }\n"
                + "  })\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "middleware.go");

        assertTrue(findings.isEmpty());
    }

    @Test
    void skipsNonGoLanguageWithoutGoFilePath() {
        String code = "http.Error(w, \"unauthorized\", http.StatusUnauthorized)\nnext.ServeHTTP(w, r)\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "Middleware.java");

        assertTrue(findings.isEmpty());
    }
}
