package com.codeaudit.code_audit_backend.scan;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CallGraphClassNameResolverTest {

    @Test
    void entryToClassNameStripsBootInfAndSrcMainJava() {
        assertEquals("com.demo.Foo",
                CallGraphClassNameResolver.entryToClassName("BOOT-INF/classes/com/demo/Foo.class"));
        assertEquals("com.demo.Foo",
                CallGraphClassNameResolver.entryToClassName("src/main/java/com/demo/Foo.java"));
        assertEquals("com.demo.Foo",
                CallGraphClassNameResolver.entryToClassName("lib.jar!BOOT-INF/classes/com/demo/Foo.class"));
    }

    @Test
    void shouldPreferSrcMainJavaOnConflict() {
        assertTrue(CallGraphClassNameResolver.shouldPreferJavaEntry(
                "module-a/com/demo/Foo.java",
                "module-b/src/main/java/com/demo/Foo.java"));
        assertFalse(CallGraphClassNameResolver.shouldPreferJavaEntry(
                "module-b/src/main/java/com/demo/Foo.java",
                "module-a/com/demo/Foo.java"));
    }
}
