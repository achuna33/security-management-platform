package com.codeaudit.code_audit_backend.utils;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * 上传制品内容哈希（SHA-256），用于写入时记录与读取前完整性校验。
 */
public final class FileContentHashUtil {

    private static final int BUFFER_SIZE = 8192;

    private FileContentHashUtil() {
    }

    public static String sha256Hex(Path path) throws IOException {
        MessageDigest digest = newDigest();
        try (InputStream in = Files.newInputStream(path)) {
            updateDigest(digest, in);
        }
        return toHex(digest.digest());
    }

    public static String sha256Hex(InputStream inputStream) throws IOException {
        MessageDigest digest = newDigest();
        updateDigest(digest, inputStream);
        return toHex(digest.digest());
    }

    public static void updateDigest(MessageDigest digest, byte[] buffer, int offset, int length) {
        digest.update(buffer, offset, length);
    }

    public static MessageDigest newDigest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

    public static String toHex(byte[] digest) {
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    public static boolean matches(String expected, String actual) {
        if (expected == null || actual == null) {
            return false;
        }
        return expected.trim().equalsIgnoreCase(actual.trim());
    }

    private static void updateDigest(MessageDigest digest, InputStream in) throws IOException {
        byte[] buffer = new byte[BUFFER_SIZE];
        int read;
        while ((read = in.read(buffer)) != -1) {
            digest.update(buffer, 0, read);
        }
    }
}
