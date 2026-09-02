package com.codeaudit.code_audit_backend.scan;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 调用图解析阶段汇总（Phase2a 并发解析 + Phase2b 写库）。
 */
public final class CallGraphParseStats {

    private static final String EMPTY_ENTRY_MARKER = "[空图:";
    private static final String[] EXPECTED_EMPTY_CLASS_SUFFIXES = new String[] {
            "Dto",
            "DTO",
            "Vo",
            "VO",
            "Req",
            "Request",
            "Res",
            "Response",
            "Query",
            "Param",
            "Params",
            "Form",
            "Payload",
            "Enum"
    };

    private final String strategy;
    private final String algorithm;
    private final int totalFiles;
    private final int successFiles;
    private final int emptyFiles;
    private final int failedFiles;
    private final int totalNodes;
    private final int totalEdges;
    private final List<String> failedEntries;
    private final List<String> emptyEntries;

    public CallGraphParseStats(String strategy,
                               String algorithm,
                               int totalFiles,
                               int successFiles,
                               int emptyFiles,
                               int failedFiles,
                               int totalNodes,
                               int totalEdges,
                               List<String> failedEntries,
                               List<String> emptyEntries) {
        this.strategy = strategy != null ? strategy : "";
        this.algorithm = algorithm != null ? algorithm : "";
        this.totalFiles = Math.max(0, totalFiles);
        this.successFiles = Math.max(0, successFiles);
        this.emptyFiles = Math.max(0, emptyFiles);
        this.failedFiles = Math.max(0, failedFiles);
        this.totalNodes = Math.max(0, totalNodes);
        this.totalEdges = Math.max(0, totalEdges);
        this.failedEntries = failedEntries != null
                ? Collections.unmodifiableList(new ArrayList<String>(failedEntries))
                : Collections.<String>emptyList();
        this.emptyEntries = emptyEntries != null
                ? Collections.unmodifiableList(new ArrayList<String>(emptyEntries))
                : Collections.<String>emptyList();
    }

    public String getStrategy() {
        return strategy;
    }

    public String getAlgorithm() {
        return algorithm;
    }

    public int getTotalFiles() {
        return totalFiles;
    }

    public int getSuccessFiles() {
        return successFiles;
    }

    public int getEmptyFiles() {
        return emptyFiles;
    }

    public int getFailedFiles() {
        return failedFiles;
    }

    public int getTotalNodes() {
        return totalNodes;
    }

    public int getTotalEdges() {
        return totalEdges;
    }

    public List<String> getFailedEntries() {
        return failedEntries;
    }

    public List<String> getEmptyEntries() {
        return emptyEntries;
    }

    /**
     * 空图/失败占比过高，或成功解析但最终无边。
     */
    public boolean hasQualityWarning() {
        if (totalFiles <= 0) {
            return true;
        }
        double badRatio = (actionableEmptyFiles() + failedFiles) / (double) totalFiles;
        if (badRatio >= 0.30) {
            return true;
        }
        return successFiles > 0 && totalEdges <= 0;
    }

    public boolean isComplete() {
        return totalFiles > 0 && failedFiles == 0;
    }

    /**
     * 空图条目是否值得按告警级别展开。
     * 正常的“无可调用成员/无调用边”类不应默认刷 WARN。
     */
    public boolean hasEmptyEntryWarning() {
        return actionableEmptyFiles() > 0 && hasQualityWarning();
    }

    private int actionableEmptyFiles() {
        if (emptyFiles <= 0) {
            return 0;
        }
        if (emptyEntries.isEmpty()) {
            return emptyFiles;
        }
        int actionable = 0;
        int inspected = Math.min(emptyFiles, emptyEntries.size());
        for (int i = 0; i < inspected; i++) {
            if (!isExpectedEmptyEntry(emptyEntries.get(i))) {
                actionable++;
            }
        }
        return actionable + Math.max(0, emptyFiles - inspected);
    }

    static boolean isExpectedEmptyEntry(String entry) {
        String className = extractEmptyClassName(entry);
        if (className.isEmpty()) {
            return false;
        }
        int dot = className.lastIndexOf('.');
        int nested = className.lastIndexOf('$');
        int start = Math.max(dot, nested) + 1;
        String simpleName = start > 0 && start < className.length()
                ? className.substring(start)
                : className;
        for (String suffix : EXPECTED_EMPTY_CLASS_SUFFIXES) {
            if (simpleName.endsWith(suffix)) {
                return true;
            }
        }
        return false;
    }

    private static String extractEmptyClassName(String entry) {
        if (entry == null) {
            return "";
        }
        int marker = entry.indexOf(EMPTY_ENTRY_MARKER);
        if (marker >= 0) {
            int start = marker + EMPTY_ENTRY_MARKER.length();
            int end = entry.indexOf(']', start);
            String className = end >= 0 ? entry.substring(start, end) : entry.substring(start);
            return className.trim();
        }

        String className = entry;
        int detail = className.indexOf("  [");
        if (detail >= 0) {
            className = className.substring(0, detail);
        }
        if (className.endsWith(".java")) {
            className = className.substring(0, className.length() - ".java".length());
        } else if (className.endsWith(".class")) {
            className = className.substring(0, className.length() - ".class".length());
        }
        return className.replace('/', '.').replace('\\', '.').trim();
    }

    public String toLogLine() {
        return "strategy=" + strategy
                + " algorithm=" + algorithm
                + " total=" + totalFiles
                + " success=" + successFiles
                + " empty=" + emptyFiles
                + " failed=" + failedFiles
                + " nodes=" + totalNodes
                + " edges=" + totalEdges;
    }

    public static CallGraphParseStats merge(CallGraphParseStats first,
                                            CallGraphParseStats second,
                                            String strategy,
                                            String algorithm,
                                            int totalNodes,
                                            int totalEdges) {
        List<String> failed = new ArrayList<String>();
        List<String> empty = new ArrayList<String>();
        if (first != null) {
            failed.addAll(first.getFailedEntries());
            empty.addAll(first.getEmptyEntries());
        }
        if (second != null) {
            failed.addAll(second.getFailedEntries());
            empty.addAll(second.getEmptyEntries());
        }
        int total = (first != null ? first.getTotalFiles() : 0) + (second != null ? second.getTotalFiles() : 0);
        int success = (first != null ? first.getSuccessFiles() : 0) + (second != null ? second.getSuccessFiles() : 0);
        int emptyCount = (first != null ? first.getEmptyFiles() : 0) + (second != null ? second.getEmptyFiles() : 0);
        int failedCount = (first != null ? first.getFailedFiles() : 0) + (second != null ? second.getFailedFiles() : 0);
        return new CallGraphParseStats(strategy, algorithm, total, success, emptyCount, failedCount,
                totalNodes, totalEdges, failed, empty);
    }
}
