package com.codeaudit.common.artifact;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class LocalArtifactStoreTest {

    @TempDir
    Path tempDir;

    private LocalArtifactStore store;

    @BeforeEach
    void setUp() {
        store = new LocalArtifactStore(tempDir);
    }

    @Test
    void writeReadRoundTrip() throws IOException {
        byte[] content = "hello artifact".getBytes(StandardCharsets.UTF_8);
        try (OutputStream out = store.openOutputStream("a1b2c3.jar")) {
            out.write(content);
        }

        assertTrue(store.exists("a1b2c3.jar"));
        assertEquals(new String(content, StandardCharsets.UTF_8), readAll(store.openInputStream("a1b2c3.jar")));
        assertEquals(tempDir.resolve("a1b2c3.jar"), store.toLocalPath("a1b2c3.jar"));
    }

    @Test
    void openOutputStreamShouldCreateParentDirs() throws IOException {
        try (OutputStream out = store.openOutputStream("reports/r1/report.docx")) {
            out.write(1);
        }
        assertTrue(store.exists("reports/r1/report.docx"));
    }

    @Test
    void deleteShouldRemoveFile() throws IOException {
        try (OutputStream out = store.openOutputStream("gone.txt")) {
            out.write(0);
        }
        store.delete("gone.txt");
        assertFalse(store.exists("gone.txt"));
    }

    @Test
    void uriRoundTripShouldKeepKey() {
        String uri = store.toUri("x/y/z.zip");
        assertTrue(uri.startsWith("local:"));
        assertEquals("x/y/z.zip", store.toKey(uri));
    }

    @Test
    void toKeyShouldRejectForeignScheme() {
        assertThrows(IllegalArgumentException.class, () -> store.toKey("s3://bucket/key"));
    }

    @Test
    void shouldRejectPathTraversalAndIllegalKeys() {
        assertThrows(IllegalArgumentException.class, () -> store.toLocalPath("../escape.jar"));
        assertThrows(IllegalArgumentException.class, () -> store.toLocalPath("a/../../escape.jar"));
        assertThrows(IllegalArgumentException.class, () -> store.toLocalPath("/etc/passwd"));
        assertThrows(IllegalArgumentException.class, () -> store.toLocalPath(""));
        assertThrows(IllegalArgumentException.class, () -> store.toLocalPath(null));
        assertFalse(store.exists("../escape.jar"));
        assertFalse(store.exists("/etc/passwd"));
    }

    @Test
    void shouldRejectNulByteKey() {
        assertThrows(IllegalArgumentException.class, () -> store.openOutputStream("bad\0name"));
    }

    @Test
    void rewriteSameKeyShouldTruncateNotAppend() throws IOException {
        try (OutputStream out = store.openOutputStream("same.bin")) {
            out.write(new byte[10]);
        }
        try (OutputStream out = store.openOutputStream("same.bin")) {
            out.write(new byte[3]);
        }
        try (InputStream in = store.openInputStream("same.bin")) {
            assertEquals(3, countRemaining(in));
        }
    }

    private static int countRemaining(InputStream in) throws IOException {
        int count = 0;
        while (in.read() != -1) {
            count++;
        }
        return count;
    }

    private static String readAll(InputStream in) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[1024];
        int n;
        while ((n = in.read(chunk)) != -1) {
            buffer.write(chunk, 0, n);
        }
        return new String(buffer.toByteArray(), StandardCharsets.UTF_8);
    }
}
