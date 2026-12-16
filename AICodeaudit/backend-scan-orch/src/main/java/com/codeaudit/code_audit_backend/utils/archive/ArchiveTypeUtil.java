package com.codeaudit.code_audit_backend.utils.archive;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

public final class ArchiveTypeUtil {

    /**
     * 上传白名单后缀（含复合后缀），按长度降序排列保证 ".tar.gz" 优先于 ".gz"/".tar" 命中。
     * 顺序即匹配优先级；新增格式须同步前端 accept 与上传文案。
     */
    private static final List<String> WHITELISTED_SUFFIXES = Arrays.asList(
            ".tar.gz", ".tar.bz2", ".tar.xz",
            ".zip", ".rar", ".jar", ".war", ".ear", ".apk", ".aar",
            ".tgz", ".tbz2", ".txz", ".tar", ".7z");

    private ArchiveTypeUtil() {
    }

    public static ArchiveFormat detectByFilename(String filename) {
        if (filename == null || filename.trim().isEmpty()) {
            return ArchiveFormat.UNKNOWN;
        }
        String suffix = extractArchiveSuffix(filename);
        if (suffix == null) {
            return ArchiveFormat.UNKNOWN;
        }
        switch (suffix) {
            case ".jar":
                return ArchiveFormat.JAR;
            case ".zip":
                return ArchiveFormat.ZIP;
            case ".rar":
                return ArchiveFormat.RAR;
            case ".war":
                return ArchiveFormat.WAR;
            case ".ear":
                return ArchiveFormat.EAR;
            case ".apk":
                return ArchiveFormat.APK;
            case ".aar":
                return ArchiveFormat.AAR;
            case ".tar":
                return ArchiveFormat.TAR;
            case ".tar.gz":
            case ".tgz":
                return ArchiveFormat.TAR_GZ;
            case ".tar.bz2":
            case ".tbz2":
                return ArchiveFormat.TAR_BZ2;
            case ".tar.xz":
            case ".txz":
                return ArchiveFormat.TAR_XZ;
            case ".7z":
                return ArchiveFormat.SEVEN_Z;
            default:
                return ArchiveFormat.UNKNOWN;
        }
    }

    public static ArchiveFormat detectByPath(Path path) {
        if (path == null || path.getFileName() == null) {
            return ArchiveFormat.UNKNOWN;
        }
        return detectByFilename(path.getFileName().toString());
    }

    public static boolean isZipContainer(ArchiveFormat format) {
        return format == ArchiveFormat.JAR
                || format == ArchiveFormat.ZIP
                || format == ArchiveFormat.WAR
                || format == ArchiveFormat.EAR
                || format == ArchiveFormat.APK
                || format == ArchiveFormat.AAR;
    }

    public static boolean isTarFamily(ArchiveFormat format) {
        return format == ArchiveFormat.TAR
                || format == ArchiveFormat.TAR_GZ
                || format == ArchiveFormat.TAR_BZ2
                || format == ArchiveFormat.TAR_XZ;
    }

    /**
     * {@link ArchiveResolver#resolveForRead} 能产出可读 zip 的全部格式：
     * zip 容器直读，rar/tar 系/7z 经解压重打包。消费方判定"整包可解析"应使用本方法
     * 而非 isZipContainer()||RAR 的旧写法。
     */
    public static boolean isResolvableArchive(ArchiveFormat format) {
        return isZipContainer(format)
                || format == ArchiveFormat.RAR
                || isTarFamily(format)
                || format == ArchiveFormat.SEVEN_Z;
    }

    /**
     * 从文件名提取白名单内的归档后缀（规范化小写返回，如 ".tar.gz"）。
     * 复合后缀优先：{@code foo.tar.gz} 返回 {@code .tar.gz} 而非 {@code .gz}。
     *
     * @return 命中白名单返回规范化后缀；文件名含扩展名但不在白名单返回 {@code null}；
     *         文件名完全无扩展名返回 {@code null}（调用方按自身策略处理）。
     */
    public static String extractArchiveSuffix(String filename) {
        if (filename == null) {
            return null;
        }
        String lower = filename.toLowerCase(Locale.ROOT);
        // 只有白名单后缀本身可能命中（.tar.gz 含 .gz/.tar 前缀但 ".gz" 不在白名单，无歧义）
        for (String suffix : WHITELISTED_SUFFIXES) {
            if (lower.endsWith(suffix) && lower.length() > suffix.length()) {
                return suffix;
            }
        }
        return null;
    }

    /** 上传白名单后缀清单（逗号分隔，供错误提示与前端提示复用口径）。 */
    public static String whitelistedSuffixesForMessage() {
        StringBuilder sb = new StringBuilder();
        for (String suffix : WHITELISTED_SUFFIXES) {
            if (sb.length() > 0) {
                sb.append("/");
            }
            sb.append(suffix);
        }
        return sb.toString();
    }

    /**
     * 魔数嗅探（只识别确定性签名）：zip 容器、rar4/rar5、7z、gzip、bzip2、xz 在文件头；
     * tar 的 ustar 签名在 257 偏移且老式 v7 tar 无签名——签名缺失不代表不是 tar，
     * 仅在嗅探出"确定性格式与扩展名族不一致"时用于拒绝（防伪装扩展名）。
     *
     * @return 嗅探出的格式；无法判定返回 {@link ArchiveFormat#UNKNOWN}
     */
    public static ArchiveFormat detectByMagic(Path path) throws IOException {
        byte[] head = new byte[512];
        int headLen;
        try (InputStream in = java.nio.file.Files.newInputStream(path)) {
            headLen = readAtMost(in, head);
        }
        if (headLen >= 4 && (head[0] == 'P') && (head[1] == 'K')) {
            // PK\x03\x04 / PK\x05\x06 / PK\x07\x08 均为 zip 族
            return ArchiveFormat.ZIP;
        }
        if (headLen >= 7 && head[0] == 'R' && head[1] == 'a' && head[2] == 'r' && head[3] == '!'
                && head[4] == 0x1A && head[5] == 0x07) {
            return ArchiveFormat.RAR;
        }
        if (headLen >= 6 && (head[0] & 0xFF) == 0x37 && (head[1] & 0xFF) == 0x7A
                && (head[2] & 0xFF) == 0xBC && (head[3] & 0xFF) == 0xAF
                && (head[4] & 0xFF) == 0x27 && (head[5] & 0xFF) == 0x1C) {
            return ArchiveFormat.SEVEN_Z;
        }
        if (headLen >= 2 && (head[0] & 0xFF) == 0x1F && (head[1] & 0xFF) == 0x8B) {
            return ArchiveFormat.TAR_GZ;
        }
        if (headLen >= 3 && head[0] == 'B' && head[1] == 'Z' && head[2] == 'h') {
            return ArchiveFormat.TAR_BZ2;
        }
        if (headLen >= 6 && (head[0] & 0xFF) == 0xFD && (head[1] & 0xFF) == 0x37
                && (head[2] & 0xFF) == 0x7A && (head[3] & 0xFF) == 0x58
                && (head[4] & 0xFF) == 0x5A && (head[5] & 0xFF) == 0x00) {
            return ArchiveFormat.TAR_XZ;
        }
        // tar: "ustar" 签名在 257..261（GNU/POSIX；v7 tar 无签名 → UNKNOWN）
        if (headLen >= 262 && head[257] == 'u' && head[258] == 's' && head[259] == 't'
                && head[260] == 'a' && head[261] == 'r') {
            return ArchiveFormat.TAR;
        }
        return ArchiveFormat.UNKNOWN;
    }

    /**
     * 魔数与扩展名族是否矛盾（防伪装后缀）：仅当魔数嗅探出确定性格式且与扩展名格式
     * 不属同族时返回 true。嗅探不出（UNKNOWN，如 v7 tar）视为不矛盾。
     */
    public static boolean magicConflictsWithExtension(ArchiveFormat magic, ArchiveFormat byExtension) {
        if (magic == ArchiveFormat.UNKNOWN || byExtension == ArchiveFormat.UNKNOWN) {
            return false;
        }
        if (isZipContainer(magic) && isZipContainer(byExtension)) {
            return false;
        }
        // gzip/bzip2/xz 魔数只对压缩 tar 有意义；.tgz 等别名与 .tar.gz 同族
        return magic != byExtension && !(isTarFamily(magic) && isTarFamily(byExtension));
    }

    private static int readAtMost(InputStream in, byte[] buffer) throws IOException {
        int total = 0;
        while (total < buffer.length) {
            int read = in.read(buffer, total, buffer.length - total);
            if (read < 0) {
                break;
            }
            total += read;
        }
        return total;
    }
}
