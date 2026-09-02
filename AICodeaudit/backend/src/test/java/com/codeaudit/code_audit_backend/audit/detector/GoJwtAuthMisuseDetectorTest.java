package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GoJwtAuthMisuseDetectorTest {

    private final GoJwtAuthMisuseDetector detector = new GoJwtAuthMisuseDetector();

    @Test
    void detectsJwtParseWithoutAlgorithmValidation() {
        String code = "package demo\n"
                + "import \"github.com/golang-jwt/jwt/v4\"\n"
                + "func verify(tokenString string, secret []byte) (*jwt.Token, error) {\n"
                + "  return jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {\n"
                + "    return secret, nil\n"
                + "  })\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "auth.go");

        assertFalse(findings.isEmpty());
        assertEquals("JWT_AUTH_BYPASS", findings.get(0).getType());
        assertEquals("4", findings.get(0).getLine());
        assertEquals("verify", findings.get(0).getMethodName());
        assertEquals(Boolean.TRUE, findings.get(0).getHit());
    }

    @Test
    void detectsSigningMethodNone() {
        String code = "package demo\n"
                + "import jwt \"github.com/golang-jwt/jwt/v5\"\n"
                + "func insecure() {\n"
                + "  token := jwt.New(jwt.SigningMethodNone)\n"
                + "  _ = token\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "auth.go");

        assertFalse(findings.isEmpty());
        assertEquals("JWT_AUTH_BYPASS", findings.get(0).getType());
        assertEquals("4", findings.get(0).getLine());
    }

    @Test
    void ignoresJwtParseWithTokenMethodValidation() {
        String code = "package demo\n"
                + "import \"github.com/golang-jwt/jwt/v4\"\n"
                + "func verify(tokenString string, secret []byte) (*jwt.Token, error) {\n"
                + "  return jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {\n"
                + "    if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {\n"
                + "      return nil, fmt.Errorf(\"unexpected signing method\")\n"
                + "    }\n"
                + "    return secret, nil\n"
                + "  })\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "auth.go");

        assertTrue(findings.isEmpty());
    }

    @Test
    void ignoresJwtParseWithValidMethodsOption() {
        String code = "package demo\n"
                + "import jwt \"github.com/golang-jwt/jwt/v5\"\n"
                + "func verify(claims jwt.Claims, tokenString string) (*jwt.Token, error) {\n"
                + "  return jwt.ParseWithClaims(tokenString, claims, keyfunc, jwt.WithValidMethods([]string{\"HS256\"}))\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "auth.go");

        assertTrue(findings.isEmpty());
    }

    @Test
    void skipsNonJwtImports() {
        String code = "package demo\n"
                + "func verify(jwt Parser) {\n"
                + "  jwt.Parse(\"token\")\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "auth.go");

        assertTrue(findings.isEmpty());
    }

    @Test
    void skipsNonGoLanguageWithoutGoFilePath() {
        String code = "jwt.Parse(tokenString, keyfunc)\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "Auth.java");

        assertTrue(findings.isEmpty());
    }
}
