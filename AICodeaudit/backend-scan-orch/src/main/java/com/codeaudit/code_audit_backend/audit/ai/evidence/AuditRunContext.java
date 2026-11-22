package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.Data;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.TreeMap;

@Data
public class AuditRunContext {
    private int contractVersion = 2;
    private Long projectId;
    private String ownerKind;
    private Long ownerId;
    private Long planId;
    private String artifactRef;
    private String artifactSha256;
    private Long snapshotId;
    private String inventoryVersion;
    private String extractorVersion;
    private String factsDigest;
    private String policyDigest;
    private String configDigest;
    private String modelFingerprint;
    private String modelRevision;
    private String promptDigest;
    private String skillDigest;
    private String toolsetDigest;
    private String evaluationMode;
    private String corpusDigest;
    private String publicationMode = "SHADOW_V2";
    private String schedulingDigest;
    /**
     * 服务端验证后的授权政策包快照摘要（authorization-policy-pack/1）。
     * 旧上下文为空时不进入指纹序列化，保证旧指纹不变；政策变化必须创建新运行身份（§5.5）。
     */
    private String authorizationContextDigest;

    public String fingerprint() {
        if (contractVersion != 2 || projectId == null || projectId <= 0 || ownerId == null || ownerId <= 0
                || snapshotId == null || snapshotId <= 0) {
            throw new IllegalArgumentException("INVALID_RUN_CONTEXT");
        }
        Map<String, Object> values = new TreeMap<String, Object>();
        values.put("contractVersion", contractVersion);
        values.put("projectId", projectId);
        values.put("snapshotId", snapshotId);
        values.put("artifactSha256", required(artifactSha256));
        values.put("inventoryVersion", required(inventoryVersion));
        values.put("extractorVersion", required(extractorVersion));
        values.put("factsDigest", required(factsDigest));
        values.put("policyDigest", required(policyDigest));
        values.put("configDigest", required(configDigest));
        values.put("modelFingerprint", required(modelFingerprint));
        values.put("modelRevision", modelRevision);
        values.put("promptDigest", required(promptDigest));
        values.put("skillDigest", required(skillDigest));
        values.put("toolsetDigest", required(toolsetDigest));
        values.put("evaluationMode", required(evaluationMode));
        values.put("corpusDigest", corpusDigest);
        if (!java.util.Arrays.asList("SHADOW_V2", "ENFORCE_V2").contains(publicationMode)) {
            throw new IllegalArgumentException("INVALID_PUBLICATION_MODE");
        }
        values.put("publicationMode", publicationMode);
        values.put("schedulingDigest", schedulingDigest);
        if (authorizationContextDigest != null) values.put("authorizationContextDigest", authorizationContextDigest);
        required(ownerKind);
        required(artifactRef);
        return digest(values);
    }

    public boolean permitsCrossTaskReuse() {
        return modelRevision != null && !modelRevision.trim().isEmpty()
                && !"unknown".equalsIgnoreCase(modelRevision);
    }

    public static String digest(Object canonicalValue) {
        try {
            return SourceEvidenceBundle.sha256(new ObjectMapper()
                    .enable(com.fasterxml.jackson.databind.SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS)
                    .writeValueAsString(canonicalValue)
                    .getBytes(StandardCharsets.UTF_8));
        } catch (JsonProcessingException exception) {
            throw new IllegalArgumentException("UNSERIALIZABLE_CONTEXT", exception);
        }
    }

    private static String required(String value) {
        if (value == null || value.trim().isEmpty()) {
            throw new IllegalArgumentException("INCOMPLETE_RUN_CONTEXT");
        }
        return value;
    }
}
