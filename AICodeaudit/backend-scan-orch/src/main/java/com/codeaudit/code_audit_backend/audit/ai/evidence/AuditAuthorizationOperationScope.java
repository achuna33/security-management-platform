package com.codeaudit.code_audit_backend.audit.ai.evidence;

import lombok.Data;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * AUTHORIZATION_OPERATION 单元的授权载荷（authorization-operation-scope/1）。
 *
 * 一个单元绑定：一个入口变体 + 一条调用上下文 + 一个实际操作 + 适用政策上下文摘要。
 * operationRef 按需计算、不落字段，且不依赖 scopeKey，避免与 unitKey 形成循环（方案 §5.5）。
 * 关系成立不等于操作安全；本载荷只固定调查对象，不预置授权结论。
 */
@Data
public class AuditAuthorizationOperationScope {
    public static final String VERSION = "authorization-operation-scope/1";
    public static final int MAX_KEYS = 16;
    public static final int MAX_FACT_REFS = 64;
    public static final int MAX_EFFECTS = 8;
    public static final List<String> ACTIONS = Collections.unmodifiableList(Arrays.asList(
            "READ", "CREATE", "UPDATE", "DELETE", "TRANSITION", "UNKNOWN"));

    private String version = VERSION;
    /** 实际操作在支持域内的源码身份（冻结 facts 定位）。 */
    private OperationLocation operation = new OperationLocation();
    /** 实际动作（READ/CREATE/UPDATE/DELETE/TRANSITION/UNKNOWN）。 */
    private String action = "UNKNOWN";
    /** 语言 Adapter 支持域版本。 */
    private String adapterVersion;
    /** 来源事实契约版本（pythonOperation / BusinessRelationFacts 等）。 */
    private String sourceContract;
    private String resourceType;
    /** 连接域声明；UNRESOLVED 时不得跨操作合并对象（§5.3：同表不同数据源不能合并）。 */
    private String connectionDomain = "UNRESOLVED";
    private List<KeyExpression> objectKeys = new ArrayList<KeyExpression>();
    private List<KeyExpression> parentKeys = new ArrayList<KeyExpression>();
    /** 效果候选：RETURN / SERIALIZE / WRITE / EXTERNAL_EFFECT 等，只是候选不是已证明效果。 */
    private List<String> effectCandidates = new ArrayList<String>();
    /** 服务端验证后的政策包快照摘要；无政策输入时为 null，政策类 claim 只能 UNRESOLVED（§5.4）。 */
    private String policyContextDigest;
    /** 所属操作清单条目摘要（authorization-operation-inventory/1）。 */
    private String inventoryDigest;
    /** 支撑事实引用：observationRef 或 valueId/bindingId/predicateId/controlBindingId。 */
    private List<String> supportingFactRefs = new ArrayList<String>();

    @Data
    public static class OperationLocation {
        private String file;
        private String methodName;
        private int line;
        private String language;
        /** 调用点（区别于操作定义处）；与定义处相同时可重复填写。 */
        private String callSiteFile;
        private int callSiteLine;
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        private String operationId;
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        private String sourceDigest;
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
        private String callContextDigest;
    }

    @Data
    public static class KeyExpression {
        /** tenant / owner / objectId / parentId 等键角色。 */
        private String keyName;
        /** 冻结 facts 中的源码表达式原样；不做名称归并。 */
        private String expression;
        /** 关联 BusinessRelationFacts.Value 的 valueId；无关联时为 null。 */
        private String valueId;
        /** DECLARED / UNRESOLVED；UNRESOLVED 不参与对象合并。 */
        private String resolution = "UNRESOLVED";
    }

    /** §5.5：H(源码身份、入口变体、调用位置、实际操作位置)；不含 scopeKey。 */
    public String operationRef(Long snapshotId, String entryKey) {
        List<Object> identity = new ArrayList<Object>(Arrays.asList(VERSION, snapshotId, entryKey,
                operation.getFile(), operation.getMethodName(), operation.getLine(),
                operation.getCallSiteFile(), operation.getCallSiteLine(), action, adapterVersion));
        if (operation.getOperationId() != null || operation.getSourceDigest() != null) {
            identity.add(operation.getOperationId());
            identity.add(operation.getSourceDigest());
        }
        if (operation.getCallContextDigest() != null) identity.add(operation.getCallContextDigest());
        return "authz-operation:" + AuditRunContext.digest(identity);
    }

    public static AuditAuthorizationOperationScope fromObservation(Map<String, Object> observation) {
        if (observation == null) throw new IllegalArgumentException("INVALID_AUTHORIZATION_OPERATION_SOURCE");
        Map<?, ?> raw = map(observation.get("pythonOperation"));
        boolean python = raw != null;
        if (!python) raw = map(observation.get("operation"));
        if (raw == null || !python && !Arrays.asList("READ", "WRITE", "DELETE").contains(raw.get("kind"))) {
            throw new IllegalArgumentException("INVALID_AUTHORIZATION_OPERATION_SOURCE");
        }
        AuditAuthorizationOperationScope payload = new AuditAuthorizationOperationScope();
        OperationLocation location = payload.getOperation();
        Map<?, ?> source = map(raw.get(python ? "querySource" : "source"));
        if (python && source == null) source = map(raw.get("handlerSource"));
        location.setLanguage(python ? "python" : "java");
        location.setFile(source == null ? null : text(source.get("file")));
        location.setLine(number(source == null ? null : source.get("line"), number(raw.get(python ? "handlerLine" : "methodLine"), 1)));
        location.setMethodName(text(raw.get(python ? "handlerName" : "methodName")));
        if (python && location.getMethodName() == null) location.setMethodName(text(raw.get("handlerRef")));
        location.setCallSiteFile(text(observation.get("file")) == null ? location.getFile() : text(observation.get("file")));
        location.setCallSiteLine(number(observation.get("line"), location.getLine()));
        location.setOperationId(text(raw.get("operationId")));
        location.setSourceDigest(AuditRunContext.digest(raw));
        if (observation.get("callPath") != null || observation.get("callBindingRefs") != null) {
            location.setCallContextDigest(AuditRunContext.digest(Arrays.asList(observation.get("callPath"), observation.get("callBindingRefs"))));
        }
        String kind = text(raw.get(python ? "api" : "kind"));
        payload.setAction(python ? pythonAction(kind) : "READ".equals(kind) ? "READ" : "DELETE".equals(kind) ? "DELETE" : "UNKNOWN");
        String contract = python ? text(observation.get("sourceContract")) : BusinessRelationFacts.VERSION;
        payload.setSourceContract(contract == null ? "UNRESOLVED" : contract);
        payload.setAdapterVersion((python ? "python:fastapi/sqlalchemy:" : "java:spring-boot-2.7/mvc/jpa:") + contract);
        payload.setResourceType(text(raw.get("resourceId")) == null ? "UNRESOLVED" : text(raw.get("resourceId")));
        if (python) {
            Map<?, ?> whereSource = map(raw.get("whereSource"));
            KeyExpression key = new KeyExpression();
            boolean declared = whereSource != null && text(whereSource.get("file")) != null;
            key.setKeyName(declared ? "where-clause" : "query-key");
            key.setExpression(declared ? "where@" + text(whereSource.get("file")) + ":" + number(whereSource.get("line"), 1) : "UNRESOLVED");
            key.setResolution(declared ? "DECLARED" : "UNRESOLVED");
            payload.getObjectKeys().add(key);
        } else {
            List<?> arguments = raw.get("arguments") instanceof List ? (List<?>) raw.get("arguments") : Collections.emptyList();
            List<?> refs = raw.get("argumentValueRefs") instanceof List ? (List<?>) raw.get("argumentValueRefs") : Collections.emptyList();
            for (int index = 0; index < arguments.size() && index < MAX_KEYS; index++) {
                KeyExpression key = new KeyExpression();
                key.setKeyName("argument:" + index);
                key.setExpression(String.valueOf(arguments.get(index)));
                key.setValueId(index < refs.size() ? text(refs.get(index)) : null);
                key.setResolution(key.getValueId() == null ? "UNRESOLVED" : "DECLARED");
                payload.getObjectKeys().add(key);
            }
        }
        if ("READ".equals(payload.getAction())) payload.getEffectCandidates().add("RETURN");
        if (Arrays.asList("CREATE", "UPDATE", "DELETE").contains(payload.getAction()) || !python && "UNKNOWN".equals(payload.getAction())) {
            payload.getEffectCandidates().add("WRITE");
        }
        payload.getSupportingFactRefs().add("/observations/0");
        return payload;
    }

    public void validateSource(List<Map<String, Object>> observations, String entryKey) {
        if (observations == null || observations.size() != 1 || observations.get(0) == null
                || !Objects.equals(entryKey, observations.get(0).get("entryKey"))) {
            throw new IllegalArgumentException("INVALID_AUTHORIZATION_OPERATION_SOURCE");
        }
        AuditAuthorizationOperationScope expected = fromObservation(observations.get(0));
        if (!Objects.equals(operation, expected.operation) || !Objects.equals(action, expected.action)
                || !Objects.equals(adapterVersion, expected.adapterVersion) || !Objects.equals(sourceContract, expected.sourceContract)
                || !Objects.equals(resourceType, expected.resourceType) || !Objects.equals(connectionDomain, expected.connectionDomain)
                || !Objects.equals(objectKeys, expected.objectKeys) || !Objects.equals(parentKeys, expected.parentKeys)
                || !Objects.equals(effectCandidates, expected.effectCandidates) || !Objects.equals(supportingFactRefs, expected.supportingFactRefs)) {
            throw new IllegalArgumentException("AUTHORIZATION_OPERATION_SOURCE_MISMATCH");
        }
    }

    private static String pythonAction(String api) {
        if ("SELECT".equals(api)) return "READ";
        if ("INSERT".equals(api)) return "CREATE";
        if ("UPDATE".equals(api)) return "UPDATE";
        if ("DELETE".equals(api)) return "DELETE";
        return "UNKNOWN";
    }

    private static Map<?, ?> map(Object value) {
        if (value instanceof BusinessRelationFacts.Operation) {
            return new com.fasterxml.jackson.databind.ObjectMapper().convertValue(value, Map.class);
        }
        return value instanceof Map ? (Map<?, ?>) value : null;
    }

    private static String text(Object value) {
        return value instanceof String && !((String) value).trim().isEmpty() ? (String) value : null;
    }

    private static int number(Object value, int fallback) {
        return Math.max(1, value instanceof Number ? ((Number) value).intValue() : fallback);
    }

    public void validate(Long expectedSnapshotId, String expectedEntryKey) {
        if (!VERSION.equals(version) || !ACTIONS.contains(action)
                || adapterVersion == null || adapterVersion.trim().isEmpty()
                || sourceContract == null || sourceContract.trim().isEmpty()
                || resourceType == null || resourceType.trim().isEmpty()
                || connectionDomain == null || connectionDomain.trim().isEmpty()
                || operation == null || operation.getFile() == null || operation.getFile().trim().isEmpty()
                || operation.getMethodName() == null || operation.getMethodName().trim().isEmpty()
                || operation.getLine() < 1 || operation.getLanguage() == null || operation.getLanguage().trim().isEmpty()
                || operation.getCallSiteFile() == null || operation.getCallSiteLine() < 1
                || objectKeys == null || objectKeys.size() > MAX_KEYS
                || parentKeys == null || parentKeys.size() > MAX_KEYS
                || effectCandidates == null || effectCandidates.size() > MAX_EFFECTS
                || supportingFactRefs == null || supportingFactRefs.size() > MAX_FACT_REFS
                || expectedSnapshotId == null || expectedEntryKey == null) {
            throw new IllegalArgumentException("INVALID_AUTHORIZATION_OPERATION_SCOPE");
        }
        Set<String> keyNames = new HashSet<String>();
        for (KeyExpression key : concat(objectKeys, parentKeys)) {
            if (key == null || key.getKeyName() == null || key.getKeyName().trim().isEmpty()
                    || key.getExpression() == null || key.getExpression().trim().isEmpty()
                    || !Arrays.asList("DECLARED", "UNRESOLVED").contains(key.getResolution())
                    || !keyNames.add(key.getKeyName())) {
                throw new IllegalArgumentException("INVALID_AUTHORIZATION_OPERATION_KEY");
            }
        }
        for (String ref : supportingFactRefs) {
            if (ref == null || ref.trim().isEmpty()) throw new IllegalArgumentException("INVALID_AUTHORIZATION_OPERATION_FACT_REF");
        }
    }

    private static List<KeyExpression> concat(List<KeyExpression> first, List<KeyExpression> second) {
        List<KeyExpression> result = new ArrayList<KeyExpression>(first);
        result.addAll(second);
        return result;
    }
}
