package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;

public final class AuditAuthorizationSemanticVerifier {
    public static final String VERSION = AuditAuthorizationVerifiedFacts.VERSION;
    public static final String RULE_VERSION = "authorization-semantic-rule/1";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final int MAX_SOURCE_BYTES = 128 * 1024;

    public Map<String, Object> verify(AuditScopeDefinition scope, ProjectArchiveSession session,
            AuthorizationPolicyPack policy) {
        return verify(scope, session, policy, Collections.emptyMap());
    }

    private Map<String, Object> verify(AuditScopeDefinition scope, ProjectArchiveSession session,
            AuthorizationPolicyPack policy, Map<String, Object> observation) {
        requireScope(scope);
        AuditAuthorizationOperationScope.OperationLocation location = scope.getAuthorizationOperation().getOperation();
        if (!Arrays.asList("python", "py", "java").contains(location.getLanguage())) {
            return failure(scope, policy, "AUTHORIZATION_LANGUAGE_NOT_IN_SUPPORT_DOMAIN:" + location.getLanguage());
        }
        if (session == null) return failure(scope, policy, "FROZEN_ARCHIVE_UNAVAILABLE");
        long size = session.sourceEntrySize(location.getFile());
        if (size < 1 || size > MAX_SOURCE_BYTES) return failure(scope, policy, "SOURCE_UNAVAILABLE_OR_BYTE_LIMIT");
        String source = session.readEntryText(location.getFile(), MAX_SOURCE_BYTES);
        if (source == null) return failure(scope, policy, "FROZEN_SOURCE_UNAVAILABLE");
        try {
            String archiveSha = session.verifySourceIdentity().getArtifactSha256();
            return verifySource(scope, source, policy, path -> {
                long providerSize = session.sourceEntrySize(path);
                return providerSize < 1 || providerSize > MAX_SOURCE_BYTES ? null : session.readEntryText(path, MAX_SOURCE_BYTES);
            }, archiveSha, observation);
        } catch (java.io.IOException unavailable) {
            return failure(scope, policy, "ARCHIVE_IDENTITY_UNAVAILABLE_OR_CHANGED");
        }
    }

    AuditAuthorizationAnalysis refine(AuditScopeDefinition scope, ProjectArchiveSession session,
            AuthorizationPolicyPack policy, AssessmentValidator.ValidationContext validation,
            AuditUnitAssessment proposal) {
        AuditAuthorizationAnalysis initial = validation.getAuthorizationAnalysis();
        if (proposal == null || proposal.getContractVersion() != 2 || proposal.getCodeObservation() == null || initial == null
                || !Objects.equals(proposal.getRunFingerprint(), validation.getRunContext().fingerprint())
                || !Objects.equals(proposal.getScope(), validation.getScope())) return initial;
        AuditUnitAssessment.CodeObservation answer = proposal.getCodeObservation();
        if (!"CODE_OBSERVATION".equals(answer.getKind()) || !Objects.equals(initial.getOperationRef(), answer.getOperationRef())
                || answer.getSymbol() == null || !answer.getSymbol().matches("[a-zA-Z_][a-zA-Z_0-9]{0,127}")
                || initial.getGaps().stream().noneMatch(gap -> gap.getGapId().equals(answer.getGapId())
                    && ("CORE_PREDICATE_SOURCE_REQUIRED:" + answer.getSymbol()).equals(gap.getMissingFact()))) return initial;
        SourceEvidenceBundle receipt = validation.getTrustedReceipts().get(answer.getReceiptId());
        if (receipt == null || !validation.getFinalInputReceiptIds().contains(answer.getReceiptId())
                || !Objects.equals(receipt.getDeliveryReceiptId(), answer.getReceiptId())
                || !Objects.equals(validation.getRunContext().getArtifactRef(), receipt.getArtifactRef())
                || !Objects.equals(scope.getSnapshotId(), receipt.getSnapshotId())
                || !Objects.equals(scope.getAuthorizationOperation().getOperation().getFile(), receipt.getFile())
                || !"FOUND".equals(receipt.getResolution()) || !SourceEvidenceRequirement.validRange(receipt.getDeliveredRange())
                || receipt.getContent() == null || !SourceEvidenceBundle.sha256(receipt.getContent().getBytes(StandardCharsets.UTF_8))
                    .equals(receipt.getDeliveredSha256())) return initial;
        Map<String, Object> anchor = new LinkedHashMap<String, Object>();
        anchor.put("symbol", answer.getSymbol());
        anchor.put("receiptId", answer.getReceiptId());
        anchor.put("sourceSha256", receipt.getSourceSha256());
        anchor.put("range", receipt.getDeliveredRange());
        Map<String, Object> facts = verify(scope, session, policy, anchor);
        if (!"VERIFIED".equals(facts.get("status"))) return initial;
        return AuditAuthorizationAnalysis.derive(scope, policy, facts);
    }

    private Map<String, Object> verifySource(AuditScopeDefinition scope, String source, AuthorizationPolicyPack policy,
            Function<String, String> reader, String archiveSha, Map<String, Object> observation) {
        requireScope(scope);
        AuditAuthorizationOperationScope operation = scope.getAuthorizationOperation();
        String language = "py".equals(operation.getOperation().getLanguage()) ? "python" : operation.getOperation().getLanguage();
        if (source == null || source.getBytes(StandardCharsets.UTF_8).length > MAX_SOURCE_BYTES) {
            return failure(scope, policy, "SOURCE_UNAVAILABLE_OR_BYTE_LIMIT");
        }
        byte[] bytes = source.getBytes(StandardCharsets.UTF_8);
        String sha = SourceEvidenceBundle.sha256(bytes);
        List<Map<String, Object>> bindings = new ArrayList<Map<String, Object>>();
        collectBindings(MAPPER.convertValue(scope.getObservations(), List.class), operation.getOperation().getFile(), bindings, 0);
        if (bindings.isEmpty()) return failure(scope, policy, "FROZEN_SOURCE_SHA_AND_RANGE_BINDING_MISSING");
        boolean coversOperation = false;
        for (Map<String, Object> binding : bindings) {
            Object start = binding.get("byteStart");
            Object end = binding.get("byteEndExclusive");
            if (!sha.equals(binding.get("sourceSha256")) || !(start instanceof Number) || !(end instanceof Number)
                    || ((Number) start).intValue() < 0 || ((Number) end).intValue() <= ((Number) start).intValue()
                    || ((Number) end).intValue() > bytes.length) {
                return failure(scope, policy, "FROZEN_SOURCE_SHA_OR_RANGE_MISMATCH");
            }
            int startLine = lineAt(bytes, ((Number) start).intValue());
            int endLine = lineAt(bytes, ((Number) end).intValue() - 1);
            if (startLine <= operation.getOperation().getLine() && endLine >= operation.getOperation().getLine()) {
                coversOperation = true;
            }
            if (binding.get("line") instanceof Number && ((Number) binding.get("line")).intValue() != startLine
                    || binding.get("endLine") instanceof Number && ((Number) binding.get("endLine")).intValue() != endLine) {
                return failure(scope, policy, "FROZEN_SOURCE_LINE_RANGE_MISMATCH");
            }
        }
        if (!coversOperation) return failure(scope, policy, "FROZEN_SOURCE_RANGE_DOES_NOT_COVER_OPERATION");
        Map<?, ?> rawOperation = MAPPER.convertValue(scope.getObservations().get(0).get(
                "java".equals(language) ? "operation" : "pythonOperation"), Map.class);
        Object rawRange = rawOperation == null ? null : rawOperation.get("java".equals(language) ? "source" : "querySource");
        if (!(rawRange instanceof Map) || !(((Map<?, ?>) rawRange).get("byteStart") instanceof Number)
                || !(((Map<?, ?>) rawRange).get("byteEndExclusive") instanceof Number)) {
            return failure(scope, policy, "EXACT_OPERATION_SOURCE_RANGE_UNAVAILABLE");
        }
        if (policy == null) return failure(scope, null, "POLICY_MACHINE_TRUST_RULE_UNAVAILABLE");
        try { policy.validate(); }
        catch (IllegalArgumentException invalid) { return failure(scope, policy, "POLICY_PACK_INVALID"); }
        if (operation.getPolicyContextDigest() != null && !Objects.equals(operation.getPolicyContextDigest(), policy.digest())) {
            return failure(scope, policy, "POLICY_CONTEXT_DIGEST_MISMATCH");
        }
        List<Map<String, Object>> eligible = new ArrayList<Map<String, Object>>();
        for (AuthorizationPolicyPack.PolicyStatement statement : policy.applicable(operation.getResourceType(), operation.getAction())) {
            Map<String, Object> declared = MAPPER.convertValue(statement, Map.class);
            Object rawRules = declared.get("semanticRules");
            if (!(rawRules instanceof List)) continue;
            if (!"allow".equals(statement.getEffect()) || statement.getExceptions() == null || !statement.getExceptions().isEmpty()
                    || statement.getFields() == null || !statement.getFields().isEmpty()
                    || statement.getStatePreconditions() == null || !statement.getStatePreconditions().isEmpty()) continue;
            if (statement.getApplicableEntries() != null && !statement.getApplicableEntries().isEmpty()
                    && !statement.getApplicableEntries().contains(scope.getEntryKeys().get(0))) continue;
            for (Object rawRule : (List<?>) rawRules) {
                if (!(rawRule instanceof Map)) continue;
                Map<String, Object> rule = new LinkedHashMap<String, Object>((Map<String, Object>) rawRule);
                if (!RULE_VERSION.equals(rule.get("version")) || !language.equals(rule.get("language"))
                        || !operation.getOperation().getFile().equals(rule.get("file"))
                        || !operation.getOperation().getMethodName().equals(rule.get("function"))) continue;
                rule.put("policyStatementId", statement.getId());
                eligible.add(rule);
            }
        }
        if (eligible.size() != 1) return failure(scope, policy, eligible.isEmpty()
                ? "POLICY_MACHINE_TRUST_RULE_UNAVAILABLE" : "MULTIPLE_APPLICABLE_SEMANTIC_RULES_UNRESOLVED");
        if (policy.applicable(operation.getResourceType(), operation.getAction()).size() != 1) {
            return failure(scope, policy, "POLICY_COMBINATION_SEMANTICS_UNRESOLVED");
        }
        Map<String, Object> rule = eligible.get(0);
        if (!Objects.equals(scope.getEntryKeys().get(0), rule.get("entryKey"))
                || !Objects.equals(archiveSha, rule.get("artifactSha256"))) {
            return failure(scope, policy, "EXTERNAL_TRUST_ENTRY_OR_APPLICATION_ARTIFACT_BINDING_MISMATCH");
        }
        Map<?, ?> subject = (Map<?, ?>) rule.get("subject");
        String providerFile = (String) subject.get("providerFile");
        String providerSource = reader.apply(providerFile);
        if (providerSource == null || !Objects.equals(subject.get("providerSha256"),
                SourceEvidenceBundle.sha256(providerSource.getBytes(StandardCharsets.UTF_8)))) {
            return failure(scope, policy, "EXTERNAL_TRUST_PROVIDER_SOURCE_SHA_MISMATCH_OR_UNAVAILABLE");
        }
        Map<String, Object> packet = new LinkedHashMap<String, Object>();
        packet.put("source", source);
        packet.put("file", operation.getOperation().getFile());
        packet.put("function", operation.getOperation().getMethodName());
        packet.put("operationLine", operation.getOperation().getLine());
        packet.put("action", operation.getAction());
        packet.put("sourceSha256", sha);
        packet.put("operationRange", rawRange);
        packet.put("operationId", rawOperation.get("operationId"));
        packet.put("rule", rule);
        packet.put("entryKey", scope.getEntryKeys().get(0));
        packet.put("artifactSha256", archiveSha);
        packet.put("providerSource", providerSource);
        boolean core = "python".equals(language) && "SQLALCHEMY_CORE_QUERY".equals(((Map<?, ?>) rule.get("operation")).get("kind"));
        if (core) {
            packet.put("codeObservation", observation);
            Map<?, ?> sessionRule = (Map<?, ?>) rule.get("session");
            String sessionSource = reader.apply((String) sessionRule.get("providerFile"));
            if (sessionSource == null || !Objects.equals(sessionRule.get("providerSha256"),
                    SourceEvidenceBundle.sha256(sessionSource.getBytes(StandardCharsets.UTF_8)))) {
                return failure(scope, policy, "CORE_SESSION_PROVIDER_SOURCE_SHA_MISMATCH_OR_UNAVAILABLE");
            }
            packet.put("sessionProviderSource", sessionSource);
            packet.put("executionRange", rawOperation.get("source"));
            packet.put("handlerRange", rawOperation.get("handlerSource"));
            packet.put("pythonRoute", scope.getObservations().get(0).get("pythonRoute"));
            packet.put("pythonResource", scope.getObservations().get(0).get("pythonResource"));
        }
        Map<String, Object> result = "java".equals(language)
                ? AuditJavaAuthorizationSemantics.verify(packet)
                : AuditPythonAstRunner.parse(core ? "/audit/python_authorization_core_ast.py" : "/audit/python_authorization_semantics_ast.py", VERSION,
                    packet, new HashSet<String>(Arrays.asList("VERIFIED", "UNRESOLVED")));
        result.put("supportDomain", core ? "python:fastapi/sqlalchemy-core-conjunctive-query/1" : language + ":finite-single-object-guards/1");
        result.put("frozenSourceBindings", bindings);
        result.put("providerBinding", subject);
        if (!"VERIFIED".equals(result.get("status"))) {
            Map<String, Object> unresolved = new LinkedHashMap<String, Object>(failure(scope, policy, String.valueOf(result.get("reasonCode"))));
            for (String key : Arrays.asList("sourceBindings", "frozenSourceBindings", "scriptSha256", "providerBinding", "supportDomain")) {
                if (result.containsKey(key)) unresolved.put(key, result.get(key));
            }
            result = unresolved;
        }
        return new AuditAuthorizationVerifiedFacts(result, scope, policy);
    }

    private static int lineAt(byte[] bytes, int offset) {
        int line = 1;
        for (int index = 0; index < offset; index++) if (bytes[index] == '\n') line++;
        return line;
    }

    private static void collectBindings(Object value, String file, List<Map<String, Object>> bindings, int depth) {
        if (depth > 32 || bindings.size() > 128) return;
        if (value instanceof Map) {
            Map<String, Object> map = (Map<String, Object>) value;
            if (file.equals(map.get("file")) && map.get("sourceSha256") instanceof String
                    && map.containsKey("byteStart") && map.containsKey("byteEndExclusive")) bindings.add(map);
            else for (Object child : map.values()) collectBindings(child, file, bindings, depth + 1);
        } else if (value instanceof List) {
            for (Object child : (List<?>) value) collectBindings(child, file, bindings, depth + 1);
        }
    }

    private static void requireScope(AuditScopeDefinition scope) {
        if (scope == null || !"AUTHORIZATION_OPERATION".equals(scope.getKind())
                || scope.getAuthorizationOperation() == null || scope.getAuthorizationOperation().getOperation() == null
                || scope.getEntryKeys() == null || scope.getEntryKeys().size() != 1) {
            throw new IllegalArgumentException("INVALID_AUTHORIZATION_SEMANTIC_SCOPE");
        }
        scope.validate(scope.getSnapshotId());
    }

    private static Map<String, Object> failure(AuditScopeDefinition scope, AuthorizationPolicyPack policy, String reason) {
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        result.put("version", VERSION);
        result.put("status", "UNRESOLVED");
        result.put("reasonCode", reason);
        result.put("sourceBindings", Collections.emptyList());
        List<Map<String, Object>> relations = new ArrayList<Map<String, Object>>();
        for (String kind : Arrays.asList("IDENTITY_BINDING", "OBJECT_BINDING", "OBJECT_INSTANCE_IDENTITY",
                "CONTROL_EFFECT_ON_OPERATION", "COUNTEREXAMPLE_CANDIDATE")) {
            Map<String, Object> relation = new LinkedHashMap<String, Object>();
            relation.put("kind", kind);
            relation.put("relation", "UNRESOLVED");
            relation.put("reasonCode", reason);
            relation.put("sourceRefs", Collections.emptyList());
            relation.put("conditionRefs", Collections.emptyList());
            relations.add(relation);
        }
        result.put("relations", relations);
        Map<String, Object> guards = new LinkedHashMap<String, Object>();
        for (AuditUnitAssessment.Dimension dimension : AuditUnitAssessment.Dimension.values()) {
            Map<String, Object> guard = new LinkedHashMap<String, Object>();
            guard.put("relation", "UNRESOLVED");
            guard.put("counterexampleRelation", "UNRESOLVED");
            guard.put("policyApplicable", false);
            guard.put("reasonCode", reason);
            guards.put(dimension.name(), guard);
        }
        result.put("dimensionGuards", guards);
        return new AuditAuthorizationVerifiedFacts(result, scope, policy);
    }
}
