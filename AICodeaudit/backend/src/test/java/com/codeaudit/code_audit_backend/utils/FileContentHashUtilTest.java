package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FileContentHashUtilTest {

    @Test
    void sha256Hex_matchesKnownVector(@TempDir Path tempDir) throws Exception {
        Path file = tempDir.resolve("sample.txt");
        Files.write(file, "hello".getBytes(StandardCharsets.UTF_8));

        String hash = FileContentHashUtil.sha256Hex(file);

        assertEquals("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", hash);
        assertTrue(FileContentHashUtil.matches(hash, hash.toUpperCase()));
    }
}
