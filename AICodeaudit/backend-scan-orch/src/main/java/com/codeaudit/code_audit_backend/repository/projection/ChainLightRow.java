package com.codeaudit.code_audit_backend.repository.projection;

/**
 * TODO-150 P0 项目黑板总览轻量链行：只投影聚合所需窄列（不加载 coverage/back_edges 等
 * JSON 大列，不物化 AuditChain 模型树）——供 {@code BlackboardViewController.projectGraph}
 * 分批组装项目叠加 DAG。
 */
public class ChainLightRow {

    private final Long id;
    private final String chainId;
    private final Long vulnerabilityId;
    private final String sinkFile;
    private final String sinkMethod;

    public ChainLightRow(Long id, String chainId, Long vulnerabilityId, String sinkFile, String sinkMethod) {
        this.id = id;
        this.chainId = chainId;
        this.vulnerabilityId = vulnerabilityId;
        this.sinkFile = sinkFile;
        this.sinkMethod = sinkMethod;
    }

    public Long getId() {
        return id;
    }

    public String getChainId() {
        return chainId;
    }

    public Long getVulnerabilityId() {
        return vulnerabilityId;
    }

    public String getSinkFile() {
        return sinkFile;
    }

    public String getSinkMethod() {
        return sinkMethod;
    }
}
