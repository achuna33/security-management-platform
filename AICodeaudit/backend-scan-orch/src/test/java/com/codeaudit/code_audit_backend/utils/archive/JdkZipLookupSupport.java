package com.codeaudit.code_audit_backend.utils.archive;

import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipFile;

/**
 * 当前 JDK 的 {@link ZipFile} 按名字取条目时怎么比对：JDK 13 起按解码后的名字，更早的版本用字符集的编码器
 * 把名字转回字节。测试按实际行为区分预期，不按版本号猜。
 */
final class JdkZipLookupSupport {

    private static final Charset GBK = Charset.forName("GBK");
    private static final boolean BY_DECODED_NAME = probe();

    private JdkZipLookupSupport() {
    }

    /** 用宽容字符集打开的 {@code ZipFile} 能否按 GBK 名字取到条目。 */
    static boolean byDecodedName() {
        return BY_DECODED_NAME;
    }

    private static boolean probe() {
        Path file = null;
        try {
            file = Files.createTempFile("zip-lookup-probe", ".zip");
            Files.write(file, new RawZipBuilder()
                    .legacy("审核.txt".getBytes(GBK), new byte[] {1})
                    .build());
            try (ZipFile zip = new ZipFile(file.toFile(), ZipEntryCharsets.ZIP_ENTRY_NAMES)) {
                return zip.getEntry("审核.txt") != null;
            }
        } catch (IOException e) {
            throw new IllegalStateException("cannot probe ZipFile name lookup", e);
        } finally {
            if (file != null) {
                try {
                    Files.deleteIfExists(file);
                } catch (IOException ignored) {
                    // 探针文件删不掉不影响测试
                }
            }
        }
    }
}
