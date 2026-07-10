package com.codeaudit.code_audit_backend.scan;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CallGraphArtifactSplitTest {

    @Test
    void sourceOnlyWhenOnlyJavaPresent() {
        Map<String, byte[]> raw = new HashMap<String, byte[]>();
        raw.put("src/main/java/com/demo/Foo.java", "class Foo {}".getBytes(StandardCharsets.UTF_8));

        CallGraphArtifactSplit split = CallGraphArtifactSplit.split(raw, "java源码");

        assertEquals(CallGraphArtifactSplit.Mode.SOURCE_ONLY, split.getMode());
        assertEquals(1, split.getJavaFiles().size());
        assertTrue(split.getClassFiles().isEmpty());
    }

    @Test
    void bytecodeOnlyWhenOnlyClassPresent() {
        Map<String, byte[]> raw = new HashMap<String, byte[]>();
        raw.put("BOOT-INF/classes/com/demo/Foo.class", new byte[] {1});

        CallGraphArtifactSplit split = CallGraphArtifactSplit.split(raw, "java源码");

        assertEquals(CallGraphArtifactSplit.Mode.BYTECODE_ONLY, split.getMode());
        assertTrue(split.getJavaFiles().isEmpty());
        assertEquals(1, split.getClassFiles().size());
    }

    @Test
    void mixedWhenJavaAndClassPresent() {
        Map<String, byte[]> raw = new HashMap<String, byte[]>();
        raw.put("src/main/java/com/demo/Foo.java", "class Foo {}".getBytes(StandardCharsets.UTF_8));
        raw.put("BOOT-INF/classes/com/demo/Bar.class", new byte[] {1});

        CallGraphArtifactSplit split = CallGraphArtifactSplit.split(raw, "java源码");

        assertEquals(CallGraphArtifactSplit.Mode.MIXED, split.getMode());
        assertEquals(1, split.getJavaFiles().size());
        assertEquals(1, split.getClassFiles().size());
        assertEquals(0, split.getSkippedDuplicateClassFiles());
    }

    @Test
    void keepsDuplicateClassWhenSourceExistsForBytecodeEdgeCompletion() {
        Map<String, byte[]> raw = new HashMap<String, byte[]>();
        raw.put("com/demo/Foo.java", "class Foo {}".getBytes(StandardCharsets.UTF_8));
        raw.put("com/demo/Foo.class", new byte[] {1});
        raw.put("com/demo/Bar.class", new byte[] {2});

        CallGraphArtifactSplit split = CallGraphArtifactSplit.split(raw, "");

        assertEquals(CallGraphArtifactSplit.Mode.MIXED, split.getMode());
        assertEquals(1, split.getJavaFiles().size());
        assertEquals(2, split.getClassFiles().size());
        assertTrue(split.getClassFiles().containsKey("com/demo/Bar.class"));
        assertTrue(split.getClassFiles().containsKey("com/demo/Foo.class"));
        assertEquals(1, split.getSkippedDuplicateClassFiles());
        assertEquals(1, split.getOverlappingClassFiles());
    }

    @Test
    void entryToClassNameStripsBootInfPrefix() {
        assertEquals("com.demo.Foo",
                CallGraphArtifactSplit.entryToClassName("BOOT-INF/classes/com/demo/Foo.class"));
        assertEquals("com.demo.Foo",
                CallGraphArtifactSplit.entryToClassName("com/demo/Foo.java"));
    }

    @Test
    void normalizePrefersSrcMainJavaOnConflict() {
        Map<String, byte[]> raw = new LinkedHashMap<String, byte[]>();
        raw.put("module-a/com/demo/Foo.java", new byte[] {1});
        raw.put("module-b/src/main/java/com/demo/Foo.java", new byte[] {2, 3});

        Map<String, byte[]> normalized = CallGraphArtifactSplit.normalizeJavaSourceKeys(raw);

        assertEquals(2, normalized.size());
        assertEquals(2, normalized.get("com/demo/Foo.java").length);
        assertTrue(normalized.containsKey("module-a/com/demo/Foo.java"));
    }
}
