package com.codeaudit.code_audit_backend.analysis.node;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NodeCompatRegexDetectorTest {

    @TempDir
    Path tempDir;

    @Test
    void frozenRegexNeverHighOrProven() throws Exception {
        Files.write(tempDir.resolve("app.js"),
                "exec(user); eval(code);".getBytes(StandardCharsets.UTF_8));
        List<UnifiedFinding> findings = NodeCompatRegexDetector.scan(tempDir);
        assertFalse(findings.isEmpty());
        for (UnifiedFinding finding : findings) {
            // TODO-174 严重度权威大写口径
            assertEquals("MEDIUM", finding.getSeverity());
            assertEquals(FindingVerdict.INCONCLUSIVE, finding.getProofStatus());
            assertFalse(finding.getProofStatus().isProven());
            assertEquals("NODE_SAST_COMPAT_FALLBACK", finding.getDegradationReason());
        }
    }
}
