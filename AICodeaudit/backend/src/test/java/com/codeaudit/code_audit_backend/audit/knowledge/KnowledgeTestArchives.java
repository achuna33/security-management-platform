package com.codeaudit.code_audit_backend.audit.knowledge;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * 知识蒸馏单测用的制品夹具：zip（含内嵌 jar）、非法 class 字节、条目指纹的独立算法。
 */
final class KnowledgeTestArchives {

    private KnowledgeTestArchives() {
    }

    static Map<String, byte[]> entries() {
        return new LinkedHashMap<String, byte[]>();
    }

    static Map<String, byte[]> put(Map<String, byte[]> entries, String name, String text) {
        entries.put(name, utf8(text));
        return entries;
    }

    static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    /** 不是合法类文件的字节：证据定位必须不依赖反编译也能给出位置与指纹。 */
    static byte[] bogusClass(String marker) {
        return utf8("not-a-class-file:" + marker + ":" + "0123456789abcdef");
    }

    static byte[] zip(Map<String, byte[]> entries) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(bytes)) {
            for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
                zip.putNextEntry(new ZipEntry(entry.getKey()));
                zip.write(entry.getValue());
                zip.closeEntry();
            }
        }
        return bytes.toByteArray();
    }

    /** 在 dir 下写 {@code <fileUuid>.zip}：fileUuid 入参不带扩展名，覆盖前缀匹配路径。 */
    static Path writeArchive(Path dir, String fileUuid, Map<String, byte[]> entries) throws IOException {
        Path file = dir.resolve(fileUuid + ".zip");
        Files.createDirectories(file.getParent());
        Files.write(file, zip(entries));
        return file;
    }

    /** 独立实现的条目指纹：原始字节前 512KB 的 SHA-256。 */
    static String sha256Prefix(byte[] bytes) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(bytes, 0, Math.min(bytes.length, 512 * 1024));
            StringBuilder hex = new StringBuilder();
            for (byte value : digest.digest()) {
                hex.append(String.format("%02x", value & 0xff));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
