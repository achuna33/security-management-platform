package com.codeaudit.code_audit_backend.audit.report;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * RAG 归档遍历时的目录黑名单（ZIP/JAR 内路径）。
 */
public final class RagArchivePathFilter {

    private static final Set<String> BLACKLISTED_DIR_NAMES = Collections.unmodifiableSet(new HashSet<String>(Arrays.asList(
            "__MACOSX"
    )));

    private RagArchivePathFilter() {
    }

    /**
     * @param entryPath ZIP/JAR 条目名，如 {@code foo/__MACOSX/._bar} 或 {@code __MACOSX/.DS_Store}
     */
    public static boolean isBlacklisted(String entryPath) {
        if (entryPath == null || entryPath.trim().isEmpty()) {
            return false;
        }
        String normalized = entryPath.replace('\\', '/').trim();
        while (normalized.startsWith("/")) {
            normalized = normalized.substring(1);
        }
        String[] segments = normalized.split("/");
        for (int i = 0; i < segments.length; i++) {
            String seg = segments[i];
            if (seg.isEmpty()) {
                continue;
            }
            for (String blocked : BLACKLISTED_DIR_NAMES) {
                if (blocked.equalsIgnoreCase(seg)) {
                    return true;
                }
            }
        }
        return false;
    }

    /** 供测试或后续扩展：当前内置黑名单目录名（只读） */
    public static Set<String> blacklistedDirNames() {
        Set<String> copy = new HashSet<String>();
        for (String name : BLACKLISTED_DIR_NAMES) {
            copy.add(name.toLowerCase(Locale.ROOT));
        }
        return Collections.unmodifiableSet(copy);
    }
}
