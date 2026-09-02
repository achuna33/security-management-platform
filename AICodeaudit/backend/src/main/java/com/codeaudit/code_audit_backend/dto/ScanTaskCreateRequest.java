package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class ScanTaskCreateRequest {

    private Long projectId;
    private String revision;
    /** 当前 revision 所属分支，用于同分支基线选择 */
    private String branchName;
    /** 当前 revision 的父提交号，用于优先选择直接父版本 */
    private String parentRevision;
    /** 已知父扫描任务 ID，优先级高于 parentRevision */
    private Long parentTaskId;
    /** INTERNAL、CODEQL 或 JAVA_DEEP；空则读 project_config */
    private String engine;
    private String name;
    private Integer timeoutSeconds;
    /** 是否强制新建覆盖扫描任务，并删除同项目旧漏洞快照后重建 Neo4j 图。 */
    private Boolean overwrite;
    /** CodeQL 可跳过关系图解析，默认对 CodeQL 为 true */
    private Boolean skipCallGraph;
    private String triggerSource;
    /** 幂等命中 failed 任务时是否强制新建，默认 false */
    private Boolean force;

    /** 当前制品内容 SHA-256，用于任务制品快照和幂等键 */
    private String contentSha256;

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
