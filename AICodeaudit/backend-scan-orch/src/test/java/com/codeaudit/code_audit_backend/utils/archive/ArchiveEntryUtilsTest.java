package com.codeaudit.code_audit_backend.utils.archive;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class ArchiveEntryUtilsTest {

    @Test
    void boundedReadRejectsUnknownSizeStreamsThatExceedTheLimit() {
        byte[] content = "0123456789".getBytes(StandardCharsets.UTF_8);
        assertThrows(IOException.class, () -> ArchiveEntryUtils.readBounded(
                new ByteArrayInputStream(content), 5L, -1L));
    }

    @Test
    void boundedReadDetectsShortDeclaredEntries() {
        byte[] content = "1234".getBytes(StandardCharsets.UTF_8);
        IOException error = assertThrows(IOException.class, () -> ArchiveEntryUtils.readBounded(
                new ByteArrayInputStream(content), 10L, 5L));
        assertTrue(error.getMessage().contains("short read"));
    }

    @Test
    void boundedReadReturnsNormalEntry() throws Exception {
        byte[] content = "1234".getBytes(StandardCharsets.UTF_8);
        assertArrayEquals(content, ArchiveEntryUtils.readBounded(
                new ByteArrayInputStream(content), 10L, 4L));
    }
}
