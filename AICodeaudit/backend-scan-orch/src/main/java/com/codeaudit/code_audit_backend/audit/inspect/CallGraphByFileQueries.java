package com.codeaudit.code_audit_backend.audit.inspect;

/**
 * O-02：Inspect 与 {@code Neo4jController.callGraphByFile} 共用的 by-file / by-class Cypher 与路径口径。
 */
public final class CallGraphByFileQueries {

    /**
     * 按文件一跳邻域（go / php）：调用方与被调方双向；三重 pending 过滤。
     */
    public static final String FILE_CALL_GRAPH_BY_FILE =
            "MATCH (m:Method)-[r:CALLS]-(other:Method) "
            + "WHERE m.projectId = $projectId AND other.projectId = $projectId "
            + "AND m.language = $language AND m.file = $file "
            + "AND coalesce(m.pendingGraphBuildNew, false) = false "
            + "AND coalesce(other.pendingGraphBuildNew, false) = false "
            + "AND coalesce(r.pendingGraphBuildNew, false) = false "
            + "RETURN m, r, other LIMIT 500";

    /**
     * Java 一跳邻域：className 精确匹配；旧图无 language 时 coalesce 为 java。
     */
    public static final String JAVA_CALL_GRAPH_BY_CLASS =
            "MATCH (m:Method)-[r:CALLS]-(other:Method) "
            + "WHERE m.projectId = $projectId AND other.projectId = $projectId "
            + "AND coalesce(m.language, 'java') = 'java' "
            + "AND m.className = $className "
            + "AND coalesce(m.pendingGraphBuildNew, false) = false "
            + "AND coalesce(other.pendingGraphBuildNew, false) = false "
            + "AND coalesce(r.pendingGraphBuildNew, false) = false "
            + "RETURN m, r, other LIMIT 500";

    public static final String FILE_UNIQUE_FILE_BY_BASENAME =
            "MATCH (m:Method) "
            + "WHERE m.projectId = $projectId AND m.language = $language "
            + "AND coalesce(m.pendingGraphBuildNew, false) = false "
            + "AND m.file ENDS WITH '/' + $basename "
            + "RETURN DISTINCT m.file AS file LIMIT 2";

    public static final String GRAPH_METHOD_COUNT =
            "MATCH (m:Method) "
            + "WHERE m.projectId = $projectId AND m.language = $language "
            + "AND coalesce(m.pendingGraphBuildNew, false) = false "
            + "RETURN count(m) AS count";

    private CallGraphByFileQueries() {
    }

    public static String normalizeEntryPath(String raw) {
        if (raw == null) {
            return null;
        }
        String normalized = raw.trim().replace('\\', '/');
        while (normalized.startsWith("./")) {
            normalized = normalized.substring(2);
        }
        while (normalized.startsWith("/")) {
            normalized = normalized.substring(1);
        }
        return normalized;
    }

    public static String basenameOf(String path) {
        if (path == null) {
            return null;
        }
        int index = path.lastIndexOf('/');
        return index >= 0 ? path.substring(index + 1) : path;
    }

    public static String resolveCallGraphLanguage(String explicit, String entryName) {
        if (explicit != null && !explicit.trim().isEmpty()) {
            return explicit.trim().toLowerCase();
        }
        String lower = entryName.toLowerCase();
        if (lower.endsWith(".go")) {
            return "go";
        }
        if (lower.endsWith(".java") || lower.endsWith(".class")) {
            return "java";
        }
        if (lower.endsWith(".php")) {
            return "php";
        }
        if (lower.endsWith(".py")) {
            return "python";
        }
        return "unknown";
    }

    public static String entryNameToJvmClassName(String entryName) {
        String className = entryName;
        if (className.startsWith("BOOT-INF/classes/")) {
            className = className.substring("BOOT-INF/classes/".length());
        }
        String lower = className.toLowerCase();
        if (lower.endsWith(".class")) {
            className = className.substring(0, className.length() - ".class".length());
        } else if (lower.endsWith(".java")) {
            className = className.substring(0, className.length() - ".java".length());
        }
        return className.replace('/', '.');
    }
}
