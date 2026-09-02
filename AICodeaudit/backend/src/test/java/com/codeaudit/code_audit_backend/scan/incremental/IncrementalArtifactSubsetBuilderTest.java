package com.codeaudit.code_audit_backend.scan.incremental;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IncrementalArtifactSubsetBuilderTest {

    @Test
    void collapseRemovesClassWhenJavaAlsoChanged() {
        List<String> changed = Arrays.asList(
                "src/main/java/com/demo/Foo.java",
                "BOOT-INF/classes/com/demo/Foo.class",
                "BOOT-INF/classes/com/demo/Foo$Inner.class",
                "BOOT-INF/classes/com/demo/Foo$1.class",
                "com/demo/Bar.class");

        List<String> collapsed = IncrementalArtifactSubsetBuilder.collapseBytecodeWhenSourceChanged(changed);

        assertEquals(2, collapsed.size());
        assertTrue(collapsed.contains("src/main/java/com/demo/Foo.java"));
        assertTrue(collapsed.contains("com/demo/Bar.class"));
        assertFalse(collapsed.contains("BOOT-INF/classes/com/demo/Foo.class"));
        assertFalse(collapsed.contains("BOOT-INF/classes/com/demo/Foo$Inner.class"));
        assertFalse(collapsed.contains("BOOT-INF/classes/com/demo/Foo$1.class"));
    }

    @Test
    void buildSubsetPrefersJavaWhenOnlyClassChanged() {
        Map<String, byte[]> full = new HashMap<String, byte[]>();
        full.put("src/main/java/com/demo/Foo.java", "class Foo {}".getBytes(StandardCharsets.UTF_8));
        full.put("BOOT-INF/classes/com/demo/Foo.class", new byte[] {1});
        full.put("BOOT-INF/classes/com/demo/Bar.class", new byte[] {2});

        Map<String, byte[]> subset = IncrementalArtifactSubsetBuilder.buildParseSubset(
                full, Arrays.asList("BOOT-INF/classes/com/demo/Foo.class"));

        assertEquals(1, subset.size());
        assertTrue(subset.containsKey("src/main/java/com/demo/Foo.java"));
        assertFalse(subset.containsKey("BOOT-INF/classes/com/demo/Foo.class"));
    }

    @Test
    void buildSubsetUsesClassWhenNoJavaPresent() {
        Map<String, byte[]> full = new HashMap<String, byte[]>();
        full.put("BOOT-INF/classes/com/demo/Bar.class", new byte[] {2});

        Map<String, byte[]> subset = IncrementalArtifactSubsetBuilder.buildParseSubset(
                full, Arrays.asList("com/demo/Bar.class"));

        assertEquals(1, subset.size());
        assertTrue(subset.containsKey("BOOT-INF/classes/com/demo/Bar.class"));
    }
}
