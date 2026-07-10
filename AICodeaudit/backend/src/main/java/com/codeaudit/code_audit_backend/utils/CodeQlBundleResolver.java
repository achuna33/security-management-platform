package com.codeaudit.code_audit_backend.utils;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * 按当前 JVM 所在操作系统/架构，解析 third-party 目录下应使用的 CodeQL CLI 官方 zip 文件名。
 * 与 GitHub CodeQL CLI Releases 中常见命名一致（如 codeql-linux64.zip、codeql-osx64.zip）。
 */
public final class CodeQlBundleResolver {

    public enum PlatformKind {
        LINUX_X64,
        LINUX_ARM64,
        MACOS,
        WINDOWS,
        UNKNOWN
    }

    private CodeQlBundleResolver() {
    }

    public static PlatformKind detectPlatform() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);

        if (os.contains("win")) {
            return PlatformKind.WINDOWS;
        }
        if (os.contains("mac") || os.contains("darwin")) {
            return PlatformKind.MACOS;
        }
        if (os.contains("linux") || os.contains("nix")) {
            if (arch.contains("aarch64") || arch.contains("arm64")) {
                return PlatformKind.LINUX_ARM64;
            }
            return PlatformKind.LINUX_X64;
        }
        return PlatformKind.UNKNOWN;
    }

    /**
     * 候选 zip 文件名顺序：优先匹配平台包，最后兜底 codeql-cli.zip。
     */
    public static List<String> candidateZipNames(PlatformKind kind) {
        List<String> names = new ArrayList<>();
        switch (kind) {
            case LINUX_ARM64:
                names.add("codeql-linux-arm64.zip");
                names.add("codeql-linux64.zip");
                break;
            case LINUX_X64:
                names.add("codeql-linux64.zip");
                break;
            case MACOS:
                names.add("codeql-osx64.zip");
                break;
            case WINDOWS:
                names.add("codeql-win64.zip");
                break;
            default:
                break;
        }
        names.add("codeql-cli.zip");
        return Collections.unmodifiableList(names);
    }

    public static String platformDescription(PlatformKind kind) {
        switch (kind) {
            case LINUX_ARM64:
                return "Linux ARM64";
            case LINUX_X64:
                return "Linux x64";
            case MACOS:
                return "macOS";
            case WINDOWS:
                return "Windows x64";
            default:
                return "Unknown";
        }
    }

    /**
     * 在 thirdPartyDir 下按候选顺序查找第一个存在的 zip；不存在则返回 null。
     */
    public static Path findExistingBundle(Path thirdPartyDir, PlatformKind kind) throws IOException {
        if (thirdPartyDir == null || !Files.isDirectory(thirdPartyDir)) {
            return null;
        }
        for (String name : candidateZipNames(kind)) {
            Path z = thirdPartyDir.resolve(name).normalize();
            if (Files.isRegularFile(z)) {
                return z;
            }
        }
        return null;
    }
}
