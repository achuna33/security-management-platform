package com.codeaudit.code_audit_backend.neo4j;

/**
 * Neo4j {@code :Method} 节点主键编码：{@code projectId + SEP + logicalId}。
 * <p>
 * {@code logicalId} 为调用图生成器使用的 JVM 风格方法键（如 {@code com.foo.Bar.baz()V}）。
 * 图内 {@code id} 属性存合成值，避免跨项目 MERGE 碰撞；{@code logicalId} 单独存属性供 Cypher 规则匹配。
 */
public final class MethodNeo4jIds {

    /** Unit separator —— 几乎不会出现在类名或 JVM 描述符中 */
    public static final char SEP = '\u001f';

    private MethodNeo4jIds() {
    }

    public static String storageId(long projectId, String logicalId) {
        if (logicalId == null || logicalId.isEmpty()) {
            throw new IllegalArgumentException("logicalId must be non-empty");
        }
        return projectId + String.valueOf(SEP) + logicalId;
    }

    /**
     * 从存储主键解析逻辑方法键；若无分隔符则视为旧数据（整串即 logicalId）。
     */
    public static String logicalIdFromStorageId(String storageId) {
        if (storageId == null) {
            return "";
        }
        int i = storageId.indexOf(SEP);
        if (i < 0) {
            return storageId;
        }
        return storageId.substring(i + 1);
    }

    /**
     * 从存储主键解析 projectId；旧数据（无分隔符）返回 null。
     */
    public static Long projectIdFromStorageId(String storageId) {
        if (storageId == null) {
            return null;
        }
        int i = storageId.indexOf(SEP);
        if (i <= 0) {
            return null;
        }
        try {
            return Long.parseLong(storageId.substring(0, i));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    public static boolean isStorageForm(String id) {
        return id != null && id.indexOf(SEP) >= 0;
    }
}
