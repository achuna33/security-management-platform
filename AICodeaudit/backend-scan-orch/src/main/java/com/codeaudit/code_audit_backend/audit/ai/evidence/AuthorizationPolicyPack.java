package com.codeaudit.code_audit_backend.audit.ai.evidence;

import lombok.Data;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.Map;

/**
 * 授权政策包（authorization-policy-pack/1，方案 §5.4）。
 *
 * 占位设计：首批通过项目配置页上传或仓库约定路径摄入；缺批准方或环境时整包降为
 * POLICY_SOURCE_UNRESOLVED，只作 CODE_OBSERVATION 级线索。源码文件自行声明"已批准"
 * 不能自动取得政策权威。environment=TEST 的包仅在评测模式运行中生效。
 */
@Data
public class AuthorizationPolicyPack {
    public static final String VERSION = "authorization-policy-pack/1";
    public static final int MAX_STATEMENTS = 256;

    private String version = VERSION;
    private String policyId;
    private String policyVersion;
    /** PROD / STAGING / TEST。 */
    private String environment;
    private String approver;
    private String approvedAt;
    private String sourceDigest;
    private List<PolicyStatement> statements = new ArrayList<PolicyStatement>();

    @Data
    public static class PolicyStatement {
        private String id;
        /** 主体条件描述（本人 / 团队成员 / 管理员等），是政策文本不是代码观察。 */
        private String subjectCondition;
        private String tenantCondition;
        /** 对象键适用条件；null 或 * 表示不限资源类型。 */
        private String objectKeyCondition;
        /** 适用动作：READ/CREATE/UPDATE/DELETE/TRANSITION/UNKNOWN 或 *。 */
        private List<String> actions = new ArrayList<String>();
        private List<String> fields = new ArrayList<String>();
        private List<String> statePreconditions = new ArrayList<String>();
        /** allow / deny。 */
        private String effect;
        private List<String> exceptions = new ArrayList<String>();
        private List<String> applicableEntries = new ArrayList<String>();
        @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_EMPTY)
        private List<Map<String, Object>> semanticRules = new ArrayList<Map<String, Object>>();
    }

    /** 服务端验证后的快照摘要，进入 AuditRunContext.authorizationContextDigest。 */
    public String digest() {
        return AuditRunContext.digest(this);
    }

    public void validate() {
        if (!VERSION.equals(version)
                || blank(policyId) || blank(policyVersion)
                || !Arrays.asList("PROD", "STAGING", "TEST").contains(environment)
                || blank(approver) || blank(approvedAt)
                || statements == null || statements.size() > MAX_STATEMENTS) {
            throw new IllegalArgumentException("INVALID_AUTHORIZATION_POLICY_PACK");
        }
        Set<String> ids = new HashSet<String>();
        for (PolicyStatement statement : statements) {
            if (statement == null || blank(statement.getId()) || !ids.add(statement.getId())
                    || !Arrays.asList("allow", "deny").contains(statement.getEffect())
                    || statement.getActions() == null || statement.getActions().isEmpty()
                    || statement.getActions().stream().anyMatch(AuthorizationPolicyPack::blank)) {
                throw new IllegalArgumentException("INVALID_AUTHORIZATION_POLICY_STATEMENT");
            }
            if (statement.getSemanticRules() == null || statement.getSemanticRules().size() > 8) {
                throw new IllegalArgumentException("INVALID_AUTHORIZATION_SEMANTIC_RULES");
            }
            for (Map<String, Object> rule : statement.getSemanticRules()) validateSemanticRule(rule);
        }
    }

    private static void validateSemanticRule(Map<String, Object> rule) {
        if (rule == null || !"authorization-semantic-rule/1".equals(rule.get("version"))
                || !Arrays.asList("python", "java").contains(rule.get("language"))
                || !"OWNER_TENANT_ALLOW_CONJUNCTION".equals(rule.get("policyContract"))
                || !boundedText(rule.get("file")) || !boundedText(rule.get("function"))
                || !boundedText(rule.get("entryKey")) || !sha256(rule.get("artifactSha256"))
                || !(rule.get("subject") instanceof Map) || !(rule.get("object") instanceof Map)
                || !(rule.get("operation") instanceof Map)) {
            throw new IllegalArgumentException("INVALID_AUTHORIZATION_SEMANTIC_RULE");
        }
        Map<?, ?> subject = (Map<?, ?>) rule.get("subject");
        Map<?, ?> object = (Map<?, ?>) rule.get("object");
        Map<?, ?> operation = (Map<?, ?>) rule.get("operation");
        boolean python = "python".equals(rule.get("language"));
        boolean core = python && "SQLALCHEMY_CORE_QUERY".equals(operation.get("kind"));
        if (python && !core && !"BUILTIN_SCALAR_FIELDS".equals(rule.get("valueContract"))) {
            throw new IllegalArgumentException("PYTHON_BUILTIN_SCALAR_FIELD_CONTRACT_REQUIRED");
        }
        if (!boundedText(subject.get("parameter"))
                || !"APPROVED_EXTERNAL_IDENTITY_CONTRACT".equals(subject.get("trustOrigin"))
                || !"EXTERNALLY_ATTESTED".equals(subject.get("credentialValidation"))
                || !boundedText(subject.get("providerFile")) || !sha256(subject.get("providerSha256"))
                || !(python ? "FASTAPI_AUTHENTICATED_DEPENDENCY" : "SPRING_AUTHENTICATED_PRINCIPAL").equals(subject.get("contract"))
                || python && !boundedText(subject.get("dependency"))
                || !(python ? "IMMUTABLE_RECORD_FIELDS" : "IMMUTABLE_PRIMITIVE_RECORD_FIELDS").equals(object.get("fieldContract"))
                || !boundedText(object.get("ownerField")) && !boundedText(object.get("tenantField"))
                || boundedText(object.get("ownerField")) && !boundedText(subject.get("idField"))
                || boundedText(object.get("tenantField")) && !boundedText(subject.get("tenantField"))
                || !(core ? "SQLALCHEMY_CORE_QUERY" : "SINGLE_OBJECT_OPERATION").equals(operation.get("contract"))
                || !Arrays.asList("CALL", "RETURN", "SQLALCHEMY_CORE_QUERY").contains(operation.get("kind"))
                || !python && "SQLALCHEMY_CORE_QUERY".equals(operation.get("kind"))
                || !Arrays.asList("READ", "CREATE", "UPDATE", "DELETE", "TRANSITION").contains(operation.get("action"))
                || "CALL".equals(operation.get("kind")) && (!boundedText(operation.get("callee"))
                    || !(operation.get("targetArgument") instanceof Integer) || ((Integer) operation.get("targetArgument")) < 0)) {
            throw new IllegalArgumentException("INVALID_AUTHORIZATION_SEMANTIC_RULE_CONTRACT");
        }
        if (core) {
            Map<?, ?> session = rule.get("session") instanceof Map ? (Map<?, ?>) rule.get("session") : java.util.Collections.emptyMap();
            Map<?, ?> route = rule.get("route") instanceof Map ? (Map<?, ?>) rule.get("route") : java.util.Collections.emptyMap();
            if (!boundedText(object.get("table")) || !boundedText(object.get("idField")) || !boundedText(object.get("idParameter"))
                    || !"SQLALCHEMY_SESSION_DEPENDENCY".equals(session.get("contract"))
                    || !boundedText(session.get("parameter")) || !boundedText(session.get("dependency"))
                    || !boundedText(session.get("providerFile")) || !sha256(session.get("providerSha256"))
                    || !boundedText(route.get("app")) || !boundedText(route.get("path")) || !boundedText(route.get("method"))
                    || !Arrays.asList("READ", "UPDATE", "DELETE").contains(operation.get("action"))) {
                throw new IllegalArgumentException("INVALID_SQLALCHEMY_CORE_SEMANTIC_RULE");
            }
        }
        if (rule.containsKey("checks") && (!(rule.get("checks") instanceof List) || ((List<?>) rule.get("checks")).size() > 16)) {
            throw new IllegalArgumentException("INVALID_AUTHORIZATION_SEMANTIC_CHECK_RULES");
        }
        try {
            if (new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsBytes(rule).length > 16384) {
                throw new IllegalArgumentException("AUTHORIZATION_SEMANTIC_RULE_BYTE_LIMIT");
            }
        } catch (java.io.IOException invalid) {
            throw new IllegalArgumentException("INVALID_AUTHORIZATION_SEMANTIC_RULE", invalid);
        }
    }

    private static boolean boundedText(Object value) {
        return value instanceof String && !((String) value).trim().isEmpty() && ((String) value).length() <= 512;
    }

    private static boolean sha256(Object value) {
        return value instanceof String && ((String) value).matches("[0-9a-f]{64}");
    }

    /** 政策条目对（资源类型、动作）的适用性匹配；只判适用，不判合规。 */
    public List<PolicyStatement> applicable(String resourceType, String action) {
        List<PolicyStatement> result = new ArrayList<PolicyStatement>();
        for (PolicyStatement statement : statements) {
            if (statement == null) continue;
            boolean actionMatch = statement.getActions().contains("*")
                    || statement.getActions().stream().anyMatch(candidate -> candidate.equalsIgnoreCase(action));
            boolean resourceMatch = statement.getObjectKeyCondition() == null
                    || "*".equals(statement.getObjectKeyCondition().trim())
                    || resourceType != null && statement.getObjectKeyCondition().trim().equals(resourceType);
            if (actionMatch && resourceMatch) result.add(statement);
        }
        return result;
    }

    private static boolean blank(String value) {
        return value == null || value.trim().isEmpty();
    }
}
