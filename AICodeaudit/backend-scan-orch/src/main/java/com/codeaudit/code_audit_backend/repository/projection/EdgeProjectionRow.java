package com.codeaudit.code_audit_backend.repository.projection;

/**
 * TODO-150 P0 项目黑板总览边投影行：链 id 区间窄列扫描的行形态。fromJson/toJson 供
 * canonical key 归一化（参数信息只在 JSON 里），fromRef/toRef 为 JSON 缺失/解析失败时的
 * 降级身份（与 {@code AuditChainStoreService.toModelEdges} 的 fallback 语义一致）。
 */
public class EdgeProjectionRow {

    private final Long chainEntityId;
    private final Integer seq;
    private final String fromJson;
    private final String toJson;
    private final String fromRef;
    private final String toRef;

    public EdgeProjectionRow(Long chainEntityId, Integer seq, String fromJson, String toJson,
                             String fromRef, String toRef) {
        this.chainEntityId = chainEntityId;
        this.seq = seq;
        this.fromJson = fromJson;
        this.toJson = toJson;
        this.fromRef = fromRef;
        this.toRef = toRef;
    }

    public Long getChainEntityId() {
        return chainEntityId;
    }

    public Integer getSeq() {
        return seq;
    }

    public String getFromJson() {
        return fromJson;
    }

    public String getToJson() {
        return toJson;
    }

    public String getFromRef() {
        return fromRef;
    }

    public String getToRef() {
        return toRef;
    }
}
