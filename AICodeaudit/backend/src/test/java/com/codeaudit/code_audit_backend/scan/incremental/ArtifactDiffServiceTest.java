package com.codeaudit.code_audit_backend.scan.incremental;

import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ArtifactDiffServiceTest {

    private final ArtifactDiffService diffService = new ArtifactDiffService();

    @Test
    void diff_detectsAddedModifiedDeleted() {
        Map<String, String> base = new HashMap<String, String>();
        base.put("src/main/java/com/foo/Old.java", "aaa");
        base.put("src/main/java/com/foo/Keep.java", "same");

        Map<String, String> target = new HashMap<String, String>();
        target.put("src/main/java/com/foo/Keep.java", "same");
        target.put("src/main/java/com/foo/New.java", "bbb");
        target.put("src/main/java/com/foo/Changed.java", "ccc");

        ArtifactDiffService.ArtifactDiff diff = diffService.diff(base, target);
        assertEquals(2, diff.getAdded().size());
        assertEquals(1, diff.getDeleted().size());
        assertTrue(diff.getChanged().size() >= 2);
    }
}
