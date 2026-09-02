package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GoWeakCryptoRandomDetectorTest {

    private final GoWeakCryptoRandomDetector detector = new GoWeakCryptoRandomDetector();

    @Test
    void detectsMd5HashUsage() {
        String code = "package demo\n"
                + "import \"crypto/md5\"\n"
                + "func checksum(input []byte) []byte {\n"
                + "  sum := md5.Sum(input)\n"
                + "  return sum[:]\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "crypto.go");

        assertFalse(findings.isEmpty());
        assertEquals("INSECURE_ENCRYPTION", findings.get(0).getType());
        assertEquals("4", findings.get(0).getLine());
        assertEquals("checksum", findings.get(0).getMethodName());
        assertEquals(Boolean.TRUE, findings.get(0).getHit());
    }

    @Test
    void detectsDesCipherUsage() {
        String code = "package demo\n"
                + "import \"crypto/des\"\n"
                + "func encrypt(key []byte) {\n"
                + "  des.NewCipher(key)\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "crypto.go");

        assertFalse(findings.isEmpty());
        assertEquals("INSECURE_ENCRYPTION", findings.get(0).getType());
        assertEquals("4", findings.get(0).getLine());
    }

    @Test
    void detectsMathRandForToken() {
        String code = "package demo\n"
                + "import \"math/rand\"\n"
                + "func token() string {\n"
                + "  sessionToken := rand.Int63()\n"
                + "  return fmt.Sprint(sessionToken)\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "token.go");

        assertFalse(findings.isEmpty());
        assertEquals("WEAK_RANDOMNESS", findings.get(0).getType());
        assertEquals("4", findings.get(0).getLine());
        assertEquals("token", findings.get(0).getMethodName());
    }

    @Test
    void detectsAliasedMathRandReadIntoSensitiveBuffer() {
        String code = "package demo\n"
                + "import mrand \"math/rand\"\n"
                + "func token() []byte {\n"
                + "  tokenBytes := make([]byte, 32)\n"
                + "  mrand.Read(tokenBytes)\n"
                + "  return tokenBytes\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "token.go");

        assertFalse(findings.isEmpty());
        assertEquals("WEAK_RANDOMNESS", findings.get(0).getType());
        assertEquals("5", findings.get(0).getLine());
    }

    @Test
    void ignoresCryptoRandAndNonSensitiveMathRand() {
        String code = "package demo\n"
                + "import crand \"crypto/rand\"\n"
                + "import \"math/rand\"\n"
                + "func values() {\n"
                + "  id := rand.Intn(10)\n"
                + "  token := make([]byte, 32)\n"
                + "  crand.Read(token)\n"
                + "  _ = id\n"
                + "}\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "go", "random.go");

        assertTrue(findings.isEmpty());
    }

    @Test
    void skipsNonGoLanguageWithoutGoFilePath() {
        String code = "sum := md5.Sum(input)\n";

        List<VulnerabilityDTO> findings = detector.detect(code, "java", "Crypto.java");

        assertTrue(findings.isEmpty());
    }
}
