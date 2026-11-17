package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.CallChainFrame;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuditRagQueryPlannerTest {

    private static CallChainFrame frame(String cls, String method, String file) {
        return CallChainFrame.builder()
                .className(cls)
                .methodName(method)
                .file(file)
                .build();
    }

    @Test
    void buildQueryUsesStructuralAnchors() {
        CallChainAuditContext chain = CallChainAuditContext.builder()
                .type("AUTH_BYPASS — 鉴权绕过风险")
                .slink("com.demo.OrderService.getOrderById")
                .chainFrames(Arrays.asList(
                        frame("com.demo.web.OrderController", "getOrder", "src/main/java/com/demo/web/OrderController.java"),
                        frame("com.demo.OrderService", "getOrderById", "src/main/java/com/demo/OrderService.java")))
                .build();
        String query = AuditRagQueryPlanner.buildQuery(chain);
        assertNotNull(query);
        assertTrue(query.contains("AUTH_BYPASS"));
        assertTrue(query.contains("com.demo.OrderService.getOrderById"));
        assertTrue(query.contains("OrderController"));
        assertTrue(query.contains("getOrderById"));
        assertTrue(query.contains("OrderService.java"));
    }

    @Test
    void buildQueryReturnsNullWhenNoAnchors() {
        CallChainAuditContext chain = CallChainAuditContext.builder().build();
        assertNull(AuditRagQueryPlanner.buildQuery(chain));
        assertNull(AuditRagQueryPlanner.buildQuery(null));
    }

    @Test
    void buildQueryCapsLength() {
        CallChainFrame[] frames = new CallChainFrame[40];
        for (int i = 0; i < frames.length; i++) {
            frames[i] = frame("com.demo.pkg" + i + ".VeryLongClassNameNumber" + i,
                    "extremelyLongMethodNameForAnchor" + i, "dir" + i + "/File" + i + ".java");
        }
        CallChainAuditContext chain = CallChainAuditContext.builder()
                .type("IDOR")
                .chainFrames(Arrays.asList(frames))
                .build();
        String query = AuditRagQueryPlanner.buildQuery(chain);
        assertNotNull(query);
        assertTrue(query.length() < 800);
    }

    @Test
    void excludePathsCollectsNormalizedFrameFiles() {
        CallChainAuditContext chain = CallChainAuditContext.builder()
                .chainFrames(Arrays.asList(
                        frame("A", "a", "src/main/java/com/demo/Web.java"),
                        frame("B", "b", ".\\src\\main\\java\\com\\demo\\Win.java")))
                .relatedFrames(Collections.singletonList(frame("C", "c", "./dup.java")))
                .frames(Arrays.asList(frame("A", "a", "src/main/java/com/demo/Web.java")))
                .build();
        Set<String> paths = AuditRagQueryPlanner.excludePaths(chain);
        assertEquals(3, paths.size());
        assertTrue(paths.contains("src/main/java/com/demo/web.java"));
        assertTrue(paths.contains("src/main/java/com/demo/win.java"));
        assertTrue(paths.contains("dup.java"));
    }

    @Test
    void isExcludedMatchesExactAndSuffixToleratingPrefixConvention() {
        Set<String> excludes = Collections.singleton("src/main/java/com/demo/web.java");
        assertTrue(AuditRagQueryPlanner.isExcluded("src/main/java/com/demo/Web.java", excludes));
        assertTrue(AuditRagQueryPlanner.isExcluded("backend/src/main/java/com/demo/web.java", excludes));
        assertTrue(AuditRagQueryPlanner.isExcluded("src/main/java/com/demo/web.java", excludes));
        assertFalse(AuditRagQueryPlanner.isExcluded("src/main/java/com/demo/order.java", excludes));
        assertFalse(AuditRagQueryPlanner.isExcluded(null, excludes));
        assertFalse(AuditRagQueryPlanner.isExcluded("any.java", Collections.<String>emptySet()));
    }
}
