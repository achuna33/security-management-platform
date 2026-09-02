package com.codeaudit.code_audit_backend.neo4j.service;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * 单文件解析产物（内存态），供方案 A「并发解析 + 串行写库」合并。
 */
public final class CallGraphFilePayload {

    private final String entryName;
    private final String className;
    private final List<Map<String, Object>> methodNodes;
    private final List<Map<String, Object>> relationships;

    public CallGraphFilePayload(String entryName,
                                String className,
                                List<Map<String, Object>> methodNodes,
                                List<Map<String, Object>> relationships) {
        this.entryName = entryName;
        this.className = className;
        this.methodNodes = methodNodes != null
                ? Collections.unmodifiableList(new ArrayList<>(methodNodes))
                : Collections.emptyList();
        this.relationships = relationships != null
                ? Collections.unmodifiableList(new ArrayList<>(relationships))
                : Collections.emptyList();
    }

    public String getEntryName() {
        return entryName;
    }

    public String getClassName() {
        return className;
    }

    public List<Map<String, Object>> getMethodNodes() {
        return methodNodes;
    }

    public List<Map<String, Object>> getRelationships() {
        return relationships;
    }

    public boolean isEmpty() {
        return methodNodes.isEmpty() && relationships.isEmpty();
    }
}
