package com.codeaudit.code_audit_backend.audit.report;

import lombok.Data;

import java.nio.file.Path;
import java.util.LinkedHashSet;
import java.util.Set;

@Data
public class BuildSessionContext {
    private Long projectId;
    private String projectName;
    private String projectVersion;
    private Path archivePath;
    private String phase;
    private int round;
    private int maxRounds;
    private Set<String> allowedPaths = new LinkedHashSet<>();
    /** RAG 构建会话：project-{projectId} + rag_build 的 Dify conversation_id */
    private String conversationId;
}
