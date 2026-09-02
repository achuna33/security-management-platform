package com.codeaudit.code_audit_backend.utils.callgraph;

import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReflectionTargetResolverTest {

    @Test
    void resolveUsesExactGlobalIndexKey() {
        Map<String, String> index = new HashMap<String, String>();
        String fullKey = "com.foo.Bar.run(Ljava/lang/String;)Ljava/lang/Void;";
        index.put("com.foo.Bar.run#1", fullKey);

        Set<String> keys = ReflectionTargetResolver.resolve(
                "com.foo.Bar", "run", "(Ljava/lang/String;)", index, false, 12);
        assertTrue(keys.contains(fullKey));
        assertTrue(keys.size() >= 1);
    }

    @Test
    void resolveOverloadConflictReturnsAllMatches() {
        Map<String, String> index = new HashMap<String, String>();
        index.put("com.foo.Bar.run#1", null);
        index.put("k1", "com.foo.Bar.run(Ljava/lang/String;)V");
        index.put("k2", "com.foo.Bar.run(Ljava/lang/Integer;)V");

        Set<String> keys = ReflectionTargetResolver.resolve(
                "com.foo.Bar", "run", "(Ljava/lang/String;)", index, false, 12);
        assertTrue(keys.contains("com.foo.Bar.run(Ljava/lang/String;)V"));
        assertTrue(keys.contains("com.foo.Bar.run(Ljava/lang/Integer;)V"));
        assertEquals(3, keys.size());
    }

    @Test
    void resolveByMethodNameAcrossProject_findsCandidates() {
        Map<String, String> index = new HashMap<String, String>();
        index.put("com.foo.Bar.run#1", "com.foo.Bar.run(Ljava/lang/String;)V");
        index.put("com.other.X.run#1", "com.other.X.run(Ljava/lang/String;)V");

        Set<String> keys = ReflectionTargetResolver.resolveByMethodNameAcrossProject("run", index, 12);
        assertEquals(2, keys.size());
    }

    @Test
    void isProjectClass_detectsIndexedClass() {
        Map<String, String> index = new HashMap<String, String>();
        index.put("com.foo.Bar.run#1", "com.foo.Bar.run()V");
        assertTrue(ReflectionTargetResolver.isProjectClass("com.foo.Bar", index));
        assertFalse(ReflectionTargetResolver.isProjectClass("com.other.X", index));
    }
}
