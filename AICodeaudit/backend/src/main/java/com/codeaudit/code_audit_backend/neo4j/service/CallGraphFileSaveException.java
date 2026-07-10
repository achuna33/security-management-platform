package com.codeaudit.code_audit_backend.neo4j.service;

/**
 * 单文件调用关系写入 Neo4j 失败；由线程池捕获并计入失败列表，不影响其他文件。
 */
public class CallGraphFileSaveException extends RuntimeException {

    private final String className;
    private final Long projectId;

    public CallGraphFileSaveException(String className, Long projectId, String message) {
        super(message);
        this.className = className;
        this.projectId = projectId;
    }

    public CallGraphFileSaveException(String className, Long projectId, String message, Throwable cause) {
        super(message, cause);
        this.className = className;
        this.projectId = projectId;
    }

    public String getClassName() {
        return className;
    }

    public Long getProjectId() {
        return projectId;
    }
}
