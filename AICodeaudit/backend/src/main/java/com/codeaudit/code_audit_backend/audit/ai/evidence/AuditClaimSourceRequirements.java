package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import com.codeaudit.code_audit_backend.scan.inventory.EntryVariant;
import java.util.*;

final class AuditClaimSourceRequirements {
    static final String VERSION = "claim-source-binding/10";
    static final String INVARIANT_VERSION = "business-invariant-source-references/1";
    private static final int MAX_TARGETS = 128;
    private final ProjectArchiveSession session;
    private final Map<String, SourceEvidenceRequirement> targets = new LinkedHashMap<String, SourceEvidenceRequirement>();
    private final Map<String, LinkedHashSet<String>> byEntry = new LinkedHashMap<String, LinkedHashSet<String>>();
    private String limitTarget;

    private AuditClaimSourceRequirements(ProjectArchiveSession session) { this.session = session; }

    static void bind(AssessmentValidator.ValidationContext validation, List<EntryVariant> entries,
            AuditScopeDefinition scope, ProjectArchiveSession session) {
        bind(validation, entries, scope, session, null);
    }

    static void bind(AssessmentValidator.ValidationContext validation, List<EntryVariant> entries,
            AuditScopeDefinition scope, ProjectArchiveSession session, Map<String, Object> frozenFacts) {
        AuditClaimSourceRequirements builder = new AuditClaimSourceRequirements(session);
        if (AuditPythonDiscoveryCoverage.recognizes(scope)) {
            Set<String> targets = new LinkedHashSet<String>();
            for (SourceEvidenceRequirement requirement : AuditPythonDiscoveryCoverage.requirements(scope, validation.getRunContext(), frozenFacts, entries, session)) targets.add(builder.target(requirement));
            for (AuditUnitAssessment.Claim claim : validation.getRequiredClaims()) validation.getClaimSourceRequirements().put(claim.getClaimId(), new ArrayList<String>(targets));
            validation.getSourceRequirements().putAll(builder.targets);
            return;
        }
        for (EntryVariant entry : entries) {
            if (scope == null && !validation.getScope().equals(entry.getEntryKey())
                    || scope != null && !scope.getEntryKeys().contains(entry.getEntryKey())) continue;
            EntryRecord location = entry.getLegacyEntry();
            String file = entry.getSourceFile();
            String method = location == null ? null : location.getMethodName();
            int line = entry.getStartLine();
            String target = builder.target(file, method, line, null);
            builder.byEntry.computeIfAbsent(entry.getEntryKey(), ignored -> new LinkedHashSet<String>()).add(target);
        }
        LinkedHashSet<String> globalGaps = new LinkedHashSet<String>();
        if (builder.byEntry.isEmpty()) globalGaps.add(builder.target(null, null, 0, "ENTRY_SOURCE_BINDING_MISSING"));
        if (scope != null) {
            Map<String, AuditCallBinding> calls = new HashMap<String, AuditCallBinding>();
            if (scope.getCallBindings() != null) for (AuditCallBinding binding : scope.getCallBindings()) {
                if (binding == null || !binding.valid() || !builder.byEntry.containsKey(binding.getEntryKey()) || calls.put(binding.getBindingId(), binding) != null) {
                    globalGaps.add(builder.target(null, null, 0, "CALL_MAPPING_BINDING_INVALID")); continue;
                }
                builder.byEntry.get(binding.getEntryKey()).add(builder.target(binding.getCaller()));
                builder.byEntry.get(binding.getEntryKey()).add(builder.target(binding.getCallee()));
            }
            Map<String, AuditValueOrigin> origins = new LinkedHashMap<String, AuditValueOrigin>();
            if (scope.getValueOrigins() != null) for (AuditValueOrigin origin : scope.getValueOrigins()) {
                if (origin == null || !builder.byEntry.containsKey(origin.getEntryKey()) || origins.containsKey(origin.getOriginId())
                        || !origin.valid(origins, calls, Arrays.asList("snapshot-flow-scope/2.10", AuditScopeDefinition.VERSION).contains(scope.getVersion()), AuditScopeDefinition.VERSION.equals(scope.getVersion()))) {
                    globalGaps.add(builder.target(null, null, 0, "VALUE_ORIGIN_GRAPH_INVALID")); continue;
                }
                origins.put(origin.getOriginId(), origin);
                builder.byEntry.get(origin.getEntryKey()).add(builder.target(origin.getMethod()));
            }
            AuditBusinessSourceRequirements business = new AuditBusinessSourceRequirements(session, scope);
            AuditGoSqlFlowPlanner goSql = new AuditGoSqlFlowPlanner(session);
            AuditNodeAuthorizationPlanner nodeAuthorization = new AuditNodeAuthorizationPlanner(session);
            AuditPythonAuthorizationPlanner pythonAuthorization = new AuditPythonAuthorizationPlanner(session);
            AuditPhpAuthorizationPlanner phpAuthorization = new AuditPhpAuthorizationPlanner(session);
            AuditCsharpAuthorizationPlanner csharpAuthorization = new AuditCsharpAuthorizationPlanner(session);
            for (Map<String, Object> observation : scope.getObservations()) {
                String entryKey = text(observation, "entryKey");
                if (!builder.byEntry.containsKey(entryKey)) {
                    globalGaps.add(builder.target(null, null, 0, "OBSERVATION_ENTRY_BINDING_MISSING")); continue;
                }
                String file = text(observation, "file");
                String method = text(observation, "methodName");
                Object rawLine = observation.get("line");
                int line = rawLine instanceof Number ? ((Number) rawLine).intValue() : 0;
                if (method == null) {
                    EntryVariant entry = entries.stream().filter(value -> entryKey.equals(value.getEntryKey())).findFirst().get();
                    if (Objects.equals(file, entry.getSourceFile()) && entry.getLegacyEntry() != null)
                        method = entry.getLegacyEntry().getMethodName();
                }
                builder.byEntry.get(entryKey).add(builder.target(file, method, line, null));
                if (AuditGoSqlFlowPlanner.KIND.equals(observation.get("kind"))) {
                    EntryVariant owner = entries.stream().filter(entry -> entryKey.equals(entry.getEntryKey())).findFirst().get();
                    for (SourceEvidenceRequirement requirement : goSql.requirements(observation, owner))
                        builder.byEntry.get(entryKey).add(builder.target(requirement));
                }
                if (AuditNodeAuthorizationPlanner.KIND.equals(observation.get("kind"))) {
                    EntryVariant owner = entries.stream().filter(entry -> entryKey.equals(entry.getEntryKey())).findFirst().get();
                    for (SourceEvidenceRequirement requirement : nodeAuthorization.requirements(observation, owner))
                        builder.byEntry.get(entryKey).add(builder.target(requirement));
                }
                if (AuditPythonAuthorizationPlanner.KIND.equals(observation.get("kind"))) {
                    EntryVariant owner = entries.stream().filter(entry -> entryKey.equals(entry.getEntryKey())).findFirst().get();
                    for (SourceEvidenceRequirement requirement : pythonAuthorization.requirements(observation, owner))
                        builder.byEntry.get(entryKey).add(builder.target(requirement));
                }
                if (AuditPhpAuthorizationPlanner.KIND.equals(observation.get("kind"))) {
                    EntryVariant owner = entries.stream().filter(entry -> entryKey.equals(entry.getEntryKey())).findFirst().get();
                    for (SourceEvidenceRequirement requirement : phpAuthorization.requirements(observation, owner))
                        builder.byEntry.get(entryKey).add(builder.target(requirement));
                }
                if (AuditCsharpAuthorizationPlanner.KIND.equals(observation.get("kind"))) {
                    EntryVariant owner = entries.stream().filter(entry -> entryKey.equals(entry.getEntryKey())).findFirst().get();
                    for (SourceEvidenceRequirement requirement : csharpAuthorization.requirements(observation, owner))
                        builder.byEntry.get(entryKey).add(builder.target(requirement));
                }
                if (!AuditGoSqlFlowPlanner.KIND.equals(observation.get("kind")) && Arrays.asList("snapshot-flow-scope/2.8", "snapshot-flow-scope/2.9", "snapshot-flow-scope/2.10", AuditScopeDefinition.VERSION).contains(scope.getVersion())) {
                    Object rawPath = observation.get("callPath"), rawRefs = observation.get("callBindingRefs");
                    EntryVariant owner = entries.stream().filter(entry -> entryKey.equals(entry.getEntryKey())).findFirst().get();
                    boolean downstream = !Objects.equals(file, owner.getSourceFile()) || owner.getLegacyEntry() == null
                            || !Objects.equals(method, owner.getLegacyEntry().getMethodName()) || line != owner.getStartLine();
                    if (rawPath == null && downstream || rawPath != null && (!(rawPath instanceof List) || ((List<?>) rawPath).size() > 6
                            || !(rawRefs instanceof List) || ((List<?>) rawRefs).size() > 6))
                        builder.byEntry.get(entryKey).add(builder.target(null, null, 0, "CALL_MAPPING_PATH_OR_REFS_MISSING"));
                    else if (rawPath instanceof List) {
                        Set<String> expectedRefs = new HashSet<String>();
                        for (Object rawHop : (List<?>) rawPath) {
                            String expected = rawHop instanceof Map ? AuditInterproceduralBindings.identity(entryKey, (Map<?, ?>) rawHop) : null;
                            expectedRefs.add(expected); AuditCallBinding binding = calls.get(expected);
                            if (binding == null || !entryKey.equals(binding.getEntryKey()) || !((List<?>) rawRefs).contains(expected))
                                builder.byEntry.get(entryKey).add(builder.target(null, null, 0, "CALL_MAPPING_PATH_BINDING_UNRESOLVED"));
                        }
                        if (!expectedRefs.containsAll((List<?>) rawRefs))
                            builder.byEntry.get(entryKey).add(builder.target(null, null, 0, "CALL_MAPPING_REFS_OUTSIDE_PATH"));
                    }
                }
                if ("DECLARED_REPOSITORY_ENTITY_OPERATION".equals(observation.get("kind"))) {
                    for (SourceEvidenceRequirement requirement : business.resolve(observation))
                        builder.byEntry.get(entryKey).add(builder.target(requirement));
                    if (Arrays.asList("snapshot-flow-scope/2.9", "snapshot-flow-scope/2.10", AuditScopeDefinition.VERSION).contains(scope.getVersion()) && !originRoots(observation, origins, scope))
                        builder.byEntry.get(entryKey).add(builder.target(null, null, 0, "VALUE_ORIGIN_ROOTS_MISSING_OR_INVALID"));
                }
            }
        }
        // AUTHORIZATION_OPERATION 单元（§13 逐操作来源绑定）：实际操作源位置必须成为全部 claim 的来源义务。
        if (scope != null && AuditScopeDefinition.AUTHZ_VERSION.equals(scope.getVersion())
                && scope.getAuthorizationOperation() != null) {
            AuditAuthorizationOperationScope.OperationLocation operation = scope.getAuthorizationOperation().getOperation();
            String operationTarget = builder.target(operation.getFile(), operation.getMethodName(), operation.getLine(), null);
            for (Set<String> requirements : builder.byEntry.values()) requirements.add(operationTarget);
        }
        LinkedHashSet<String> all = new LinkedHashSet<String>(globalGaps);
        for (Set<String> requirements : builder.byEntry.values()) all.addAll(requirements);
        for (AuditUnitAssessment.Claim claim : validation.getRequiredClaims()) {
            Set<String> applicable = scope != null && claim.getSubjectRef() != null && claim.getSubjectRef().startsWith("entry:")
                    ? builder.byEntry.get(claim.getSubjectRef().substring("entry:".length())) : all;
            LinkedHashSet<String> selected = new LinkedHashSet<String>(globalGaps);
            if (applicable != null) selected.addAll(applicable);
            if (selected.isEmpty()) selected.add(builder.target(null, null, 0, "CLAIM_ENTRY_BINDING_MISSING"));
            validation.getClaimSourceRequirements().put(claim.getClaimId(), new ArrayList<String>(selected));
        }
        validation.getSourceRequirements().putAll(builder.targets);
    }

    static Map<String, String> invariantSources(AssessmentValidator.ValidationContext validation, AuditScopeDefinition scope) {
        Map<String, String> result = new LinkedHashMap<String, String>();
        if (scope == null || scope.getBusinessInvariants() == null) return result;
        scope.validate(validation.getRunContext().getSnapshotId());
        for (AuditBusinessInvariantRelations.Relation relation : scope.getBusinessInvariants().allRelations()) {
            String sourceRef = "/sourceRequirements";
            for (AuditUnitAssessment.Claim claim : validation.getRequiredClaims()) {
                if (relation.getClaimActionRef().equals(claim.getActionRef()) && "flow-execution-subjects".equals(claim.getSubjectRef())
                        && validation.getClaimSourceRequirements().containsKey(claim.getClaimId())) {
                    sourceRef = "/claimSourceRequirements/" + claim.getClaimId();
                    break;
                }
            }
            result.put(relation.getRelationId(), sourceRef);
        }
        return result;
    }

    private static boolean originRoots(Map<String, Object> observation, Map<String, AuditValueOrigin> origins, AuditScopeDefinition scope) {
        BusinessRelationFacts.Operation operation;
        try { operation = new com.fasterxml.jackson.databind.ObjectMapper().convertValue(observation.get("operation"), BusinessRelationFacts.Operation.class); }
        catch (IllegalArgumentException invalid) { return false; }
        Object raw = observation.get("operationOriginRefs");
        if (operation == null || operation.getSource() == null || operation.getArguments() == null || !(raw instanceof List)
                || ((List<?>) raw).size() != operation.getArguments().size() || ((List<?>) raw).size() > 16) return false;
        for (Object reference : (List<?>) raw) {
            AuditValueOrigin origin = origins.get(reference);
            if (origin == null || !Objects.equals(observation.get("entryKey"), origin.getEntryKey())
                    || !Objects.equals(operation.getMethodName(), origin.getMethod().getMethodName()) || !Objects.equals(operation.getMethodLine(), origin.getMethod().getMethodLine())
                    || !Objects.equals(operation.getSource().getFile(), origin.getSource().getFile()) || !Objects.equals(operation.getSource().getSourceSha256(), origin.getSource().getSourceSha256())
                    || operation.getSource().getByteStart() > origin.getSource().getByteStart() || operation.getSource().getByteEndExclusive() < origin.getSource().getByteEndExclusive()) return false;
        }
        Object rawPredicates = observation.get("predicateOriginRefs"); if (!(rawPredicates instanceof Map)) return false;
        if (observation.get("controlRefs") instanceof List && scope.getControlBindings() != null && scope.getPredicates() != null)
            for (BusinessRelationFacts.ControlBinding binding : scope.getControlBindings()) {
                if (!((List<?>) observation.get("controlRefs")).contains(binding.getBindingId())) continue;
                BusinessRelationFacts.Predicate predicate = scope.getPredicates().stream().filter(value -> value.getPredicateId().equals(binding.getPredicateId())).findFirst().orElse(null);
                if (predicate == null) return false;
                Object references = ((Map<?, ?>) rawPredicates).get(predicate.getPredicateId());
                if (!(references instanceof List) || ((List<?>) references).size() != (predicate.getInputs() == null ? 0 : predicate.getInputs().size())) return false;
                for (int index = 0; index < ((List<?>) references).size(); index++) {
                    AuditValueOrigin origin = origins.get(((List<?>) references).get(index));
                    if (origin == null || !Objects.equals(observation.get("entryKey"), origin.getEntryKey()) || !origin.getSource().equals(predicate.getInputs().get(index).getSource())) return false;
                }
            }
        return true;
    }

    private String target(AuditCallBinding.MethodTarget method) {
        BusinessRelationFacts.Source source = method.getSource();
        String identity = target(source.getFile(), method.getMethodName(), method.getMethodLine(), null);
        SourceEvidenceRequirement actual = targets.get(identity);
        if (actual == null || !"RESOLVED".equals(actual.getResolution()) || !Objects.equals(source.getSourceSha256(), actual.getSourceSha256())
                || !AuditBusinessRelationGraph.range(source).equals(actual.getRequiredRange()))
            return target(null, null, 0, "CALL_MAPPING_METHOD_SOURCE_CHANGED");
        return identity;
    }

    private String target(SourceEvidenceRequirement requirement) {
        for (SourceEvidenceRequirement existing : targets.values()) {
            if ("RESOLVED".equals(requirement.getResolution()) && "RESOLVED".equals(existing.getResolution())
                    && Objects.equals(existing.getFile(), requirement.getFile())
                    && Objects.equals(existing.getSourceSha256(), requirement.getSourceSha256())
                    && AuditBusinessSourceRequirements.contains(existing.getRequiredRange(), requirement.getRequiredRange()))
                return existing.getTargetId();
        }
        if (targets.containsKey(requirement.getTargetId())) return requirement.getTargetId();
        if (targets.size() >= MAX_TARGETS - 1) return limit();
        targets.put(requirement.getTargetId(), requirement);
        return requirement.getTargetId();
    }

    private String limit() {
        if (limitTarget == null) {
            SourceEvidenceRequirement limit = new SourceEvidenceRequirement();
            limitTarget = AuditRunContext.digest(Arrays.asList(SourceEvidenceRequirement.VERSION, "SOURCE_TARGET_LIMIT"));
            limit.setTargetId(limitTarget); limit.setReasonCode("SOURCE_TARGET_LIMIT"); targets.put(limitTarget, limit);
        }
        return limitTarget;
    }

    private String target(String file, String method, int line, String failure) {
        String targetId = AuditRunContext.digest(Arrays.asList(SourceEvidenceRequirement.VERSION, file, method, line, failure));
        if (targets.containsKey(targetId)) return targetId;
        if (targets.size() >= MAX_TARGETS - 1) return limit();
        SourceEvidenceRequirement requirement = new SourceEvidenceRequirement();
        requirement.setTargetId(targetId); requirement.setFile(file); requirement.setMethodName(method);
        requirement.setAnchorLine(line > 0 ? line : null);
        requirement.setReasonCode(failure == null ? "SOURCE_LOCATION_UNRESOLVED" : failure);
        if (failure == null && file != null && method != null && !method.trim().isEmpty()) {
            SourceEvidenceBundle source = session.readEntryMethod(file, method, line > 0 ? line : null, 1);
            requirement.setSourceSha256(source.getSourceSha256());
            requirement.setRequiredRange(source.getResolvedMethodRange());
            if ("FOUND".equals(source.getResolution()) && "METHOD_COMPLETE".equals(source.getExtent())
                    && SourceEvidenceRequirement.validRange(source.getResolvedMethodRange()) && source.getSourceSha256() != null) {
                requirement.setResolution("RESOLVED"); requirement.setReasonCode(null);
            } else requirement.setReasonCode(source.getReasonCode() == null ? source.getResolution() : source.getReasonCode());
        }
        targets.put(targetId, requirement);
        return targetId;
    }

    private static String text(Map<String, Object> row, String key) {
        Object value = row == null ? null : row.get(key);
        return value instanceof String && !((String) value).trim().isEmpty() ? (String) value : null;
    }
}
