package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class ScanTaskCreateRequest {

    private Long projectId;
    private String revision;
    /** INTERNAL 或 CODEQL；空则读 project_config */
    private String engine;
    private String name;
    private Integer timeoutSeconds;
    /** 是否覆盖项目旧漏洞与 Neo4j 图，默认 true */
    private Boolean overwrite;
    /** CodeQL 可跳过关系图解析，默认对 CodeQL 为 true */
    private Boolean skipCallGraph;
    private String triggerSource;
    /** 幂等命中 failed 任务时是否强制新建，默认 false */
    private Boolean force;

    /**
     * 扫描模式：auto（CI 自动增量）| full | incremental
     */
    private String scanMode;

    /** 增量扫描基线任务 ID */
    private Long baseTaskId;

    /** 增量扫描基线 revision */
    private String baseRevision;

    /** CI 传入的变更文件列表（可选，未传则自动 diff 制品） */
    private java.util.List<String> changedFiles;
}
