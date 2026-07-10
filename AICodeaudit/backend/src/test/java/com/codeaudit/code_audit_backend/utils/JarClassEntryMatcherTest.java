package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JarClassEntryMatcherTest {

    @Test
    void entryMatchesSimpleName_rejectsSubstringCollision() {
        assertTrue(JarClassEntryMatcher.entryMatchesSimpleName(
                "com/cms/web/FileAdminController.class", "FileAdminController", ".class"));
        assertFalse(JarClassEntryMatcher.entryMatchesSimpleName(
                "com/cms/web/CmsWebFileAdminController.class", "FileAdminController", ".class"));
    }

    @Test
    void entryMatchesSimpleName_javaExtension() {
        assertTrue(JarClassEntryMatcher.entryMatchesSimpleName(
                "src/main/java/com/cms/FileAdminController.java", "FileAdminController", ".java"));
        assertFalse(JarClassEntryMatcher.entryMatchesSimpleName(
                "src/main/java/com/cms/CmsWebFileAdminController.java", "FileAdminController", ".java"));
    }

    @Test
    void matchesJavaClassFqn_fullNameExactOnly() {
        assertTrue(JarClassEntryMatcher.matchesJavaClassFqn(
                "com.cms.admin.FileAdminController", "com.cms.admin.FileAdminController"));
        assertFalse(JarClassEntryMatcher.matchesJavaClassFqn(
                "com.cms.web.CmsWebFileAdminController", "com.cms.admin.FileAdminController"));
    }

    @Test
    void matchesJavaClassFqn_bareSimpleName() {
        assertTrue(JarClassEntryMatcher.matchesJavaClassFqn(
                "com.cms.admin.FileAdminController", "FileAdminController"));
        assertFalse(JarClassEntryMatcher.matchesJavaClassFqn(
                "com.cms.web.CmsWebFileAdminController", "FileAdminController"));
    }

    @Test
    void matchesClassEntry_fqnAndSimpleName() {
        String classEntry = "com/cms/admin/FileAdminController.class";
        assertTrue(JarClassEntryMatcher.matchesClassEntry(
                classEntry, ".class", "com.cms.admin.FileAdminController", classEntry));
        assertTrue(JarClassEntryMatcher.matchesClassEntry(
                "WEB-INF/classes/" + classEntry, ".class", "FileAdminController", classEntry));
        assertFalse(JarClassEntryMatcher.matchesClassEntry(
                "com/cms/web/CmsWebFileAdminController.class", ".class", "FileAdminController", classEntry));
    }

    @Test
    void pickShortestEntry_prefersShorterPath() {
        assertEquals("a/Foo.class",
                JarClassEntryMatcher.pickShortestEntry("com/example/a/Foo.class", "a/Foo.class"));
    }
}
