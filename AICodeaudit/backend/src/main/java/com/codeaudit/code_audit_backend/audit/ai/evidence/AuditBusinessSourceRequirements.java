package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.MapperFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.*;

final class AuditBusinessSourceRequirements {
    private final ProjectArchiveSession session;
    private final ObjectMapper mapper = new ObjectMapper().disable(DeserializationFeature.ACCEPT_FLOAT_AS_INT)
            .disable(MapperFeature.ALLOW_COERCION_OF_SCALARS);
    private final Map<String, SourceEvidenceRequirement> cache = new HashMap<String, SourceEvidenceRequirement>();
    private long remainingReadBytes = 64L * 1024 * 1024;
    private final Map<String, BusinessRelationFacts.Value> values = new HashMap<String, BusinessRelationFacts.Value>();
    private final Map<String, BusinessRelationFacts.KeyBinding> bindings = new HashMap<String, BusinessRelationFacts.KeyBinding>();
    private final Map<String, BusinessRelationFacts.Predicate> predicates = new HashMap<String, BusinessRelationFacts.Predicate>();
    private final Map<String, BusinessRelationFacts.ControlBinding> controls = new HashMap<String, BusinessRelationFacts.ControlBinding>();
    private final Map<String, AuditJavaPredicateRelations.Relation> relationCache = new HashMap<String, AuditJavaPredicateRelations.Relation>();
    private int remainingRelationNodes = 4096;
    private int remainingRelationWork = 20000;
    private int remainingConstraintChecks = 128;
    private int remainingConstraintUnits = 4096;

    AuditBusinessSourceRequirements(ProjectArchiveSession session, AuditScopeDefinition scope) {
        this.session = session;
        if (scope.getValues() != null) for (BusinessRelationFacts.Value value : scope.getValues()) values.put(value.getValueId(), value);
        if (scope.getKeyBindings() != null) for (BusinessRelationFacts.KeyBinding binding : scope.getKeyBindings()) bindings.put(binding.getBindingId(), binding);
        if (scope.getPredicates() != null) for (BusinessRelationFacts.Predicate predicate : scope.getPredicates()) predicates.put(predicate.getPredicateId(), predicate);
        if (scope.getControlBindings() != null) for (BusinessRelationFacts.ControlBinding binding : scope.getControlBindings()) controls.put(binding.getBindingId(), binding);
    }

    List<SourceEvidenceRequirement> resolve(Map<String, Object> observation) {
        BusinessRelationFacts.Resource resource;
        BusinessRelationFacts.Operation operation;
        try {
            resource = mapper.convertValue(observation.get("resource"), BusinessRelationFacts.Resource.class);
            operation = mapper.convertValue(observation.get("operation"), BusinessRelationFacts.Operation.class);
        } catch (IllegalArgumentException invalid) {
            return Collections.singletonList(unresolved("BUSINESS_SOURCE_DECLARATION_INVALID"));
        }
        if (resource == null || operation == null || resource.getResourceId() == null
                || !resource.getResourceId().equals(operation.getResourceId())
                || resource.getKeys() == null || resource.getKeys().size() > 32
                || resource.getSource() == null || operation.getSource() == null || operation.getRepositorySource() == null
                || !Objects.equals(observation.get("file"), operation.getSource().getFile())
                || !Objects.equals(observation.get("methodName"), operation.getMethodName())
                || operation.getMethodLine() == null || operation.getMethodLine() < 1
                || !(observation.get("line") instanceof Integer || observation.get("line") instanceof Long)
                || ((Number) observation.get("line")).longValue() != operation.getMethodLine().longValue()) {
            return Collections.singletonList(unresolved("BUSINESS_SOURCE_DECLARATION_INVALID"));
        }
        List<SourceEvidenceRequirement> requirements = new ArrayList<SourceEvidenceRequirement>();
        requirements.add(resolve(resource.getSource()));
        for (BusinessRelationFacts.Key key : resource.getKeys()) {
            if (key == null || !nested(resource.getSource(), key.getSource()))
                requirements.add(unresolved("BUSINESS_SOURCE_KEY_BINDING_INVALID"));
            else requirements.add(resolve(key.getSource()));
        }
        requirements.add(resolve(operation.getRepositorySource()));
        requirements.add(resolve(operation.getSource()));
        if (operation.getArgumentValueRefs() != null) {
            Object rawRefs = observation.get("valueRefs"); Object rawBindings = observation.get("bindingRefs");
            if (!(rawRefs instanceof List) || ((List<?>) rawRefs).size() > 128 || !(rawBindings instanceof List) || ((List<?>) rawBindings).size() > 16)
                requirements.add(unresolved("BUSINESS_SOURCE_VALUE_TARGETS_INVALID"));
            else {
                Set<?> refs = new HashSet<Object>((List<?>) rawRefs);
                if (!refs.containsAll(operation.getArgumentValueRefs()) || operation.getArgumentValueRefs().size() != operation.getArguments().size())
                    requirements.add(unresolved("BUSINESS_SOURCE_VALUE_TARGETS_MISSING"));
                for (Object identity : (List<?>) rawRefs) {
                    BusinessRelationFacts.Value value = values.get(identity);
                    if (value == null || value.getSource() == null || !Objects.equals(value.getMethodName(), operation.getMethodName())
                            || !Objects.equals(value.getMethodLine(), operation.getMethodLine())
                            || !Objects.equals(value.getSource().getFile(), operation.getSource().getFile())
                            || !refs.containsAll(value.getInputs())) requirements.add(unresolved("BUSINESS_SOURCE_VALUE_TARGETS_INVALID"));
                    else requirements.add(resolve(value.getSource()));
                }
                for (Object identity : (List<?>) rawBindings) {
                    BusinessRelationFacts.KeyBinding binding = bindings.get(identity);
                    if (binding == null || binding.getSource() == null || !Objects.equals(binding.getOperationId(), operation.getOperationId())
                            || !refs.contains(binding.getValueId())) requirements.add(unresolved("BUSINESS_SOURCE_KEY_TARGETS_INVALID"));
                    else requirements.add(resolve(binding.getSource()));
                }
            }
        }
        Object rawControls = observation.get("controlRefs");
        Set<String> expectedControls = new HashSet<String>();
        for (BusinessRelationFacts.ControlBinding binding : controls.values())
            if (Objects.equals(operation.getOperationId(), binding.getOperationId())) expectedControls.add(binding.getBindingId());
        if (!(rawControls instanceof List) && !expectedControls.isEmpty()
                || rawControls instanceof List && !new HashSet<Object>((List<?>) rawControls).containsAll(expectedControls))
            requirements.add(unresolved("BUSINESS_SOURCE_CONTROL_TARGETS_MISSING"));
        if (rawControls != null) {
            if (!(rawControls instanceof List) || ((List<?>) rawControls).size() > 16) requirements.add(unresolved("BUSINESS_SOURCE_CONTROL_TARGETS_INVALID"));
            else for (Object identity : (List<?>) rawControls) {
                BusinessRelationFacts.ControlBinding binding = controls.get(identity);
                BusinessRelationFacts.Predicate predicate = binding == null ? null : predicates.get(binding.getPredicateId());
                if (binding == null || predicate == null || !Objects.equals(operation.getOperationId(), binding.getOperationId())
                        || !"AST_RECHECKED_STRUCTURAL".equals(binding.getResolution()) || binding.getSource() == null
                        || predicate.getSource() == null || predicate.getStatementSource() == null
                        || !Objects.equals(predicate.getMethodName(), operation.getMethodName())
                        || !Objects.equals(predicate.getMethodLine(), operation.getMethodLine()))
                    requirements.add(unresolved("BUSINESS_SOURCE_CONTROL_TARGETS_INVALID"));
                else {
                    requirements.add(resolve(predicate.getSource())); requirements.add(resolve(predicate.getStatementSource()));
                    requirements.add(resolve(binding.getSource()));
                    if (predicate.getInputs() == null && "AST_RECHECKED_LEXICAL".equals(predicate.getInputResolution())
                            || predicate.getInputs() != null && predicate.getInputs().size() > 16)
                        requirements.add(unresolved("BUSINESS_SOURCE_PREDICATE_INPUT_TARGETS_INVALID"));
                    else if (predicate.getInputs() != null) for (BusinessRelationFacts.PredicateInput input : predicate.getInputs()) {
                        BusinessRelationFacts.Value value = input == null ? null : values.get(input.getValueId());
                        Object rawValues = observation.get("valueRefs");
                        if (value == null || input.getSource() == null || !Objects.equals(value.getMethodRef(), predicate.getMethodRef())
                                || !(rawValues instanceof List) || !((List<?>) rawValues).contains(input.getValueId())
                                || !Objects.equals(input.getSource().getFile(), predicate.getSource().getFile())
                                || !Objects.equals(input.getSource().getSourceSha256(), predicate.getSource().getSourceSha256()))
                            requirements.add(unresolved("BUSINESS_SOURCE_PREDICATE_INPUT_TARGETS_INVALID"));
                        else requirements.add(resolve(input.getSource()));
                    }
                }
            }
        }
        if (observation.containsKey("predicateRelations") && !validRelations(observation))
            requirements.add(unresolved("BUSINESS_SOURCE_PREDICATE_RELATION_INVALID"));
        if (observation.containsKey("operationConstraints") && !validOperationConstraints(observation, operation))
            requirements.add(unresolved("BUSINESS_SOURCE_OPERATION_CONSTRAINT_INVALID"));
        return requirements;
    }

    private boolean validOperationConstraints(Map<String, Object> observation, BusinessRelationFacts.Operation operation) {
        Object raw = observation.get("operationConstraints"); Object rawRelations = observation.get("predicateRelations");
        Object rawControls = observation.get("controlRefs");
        if (!(raw instanceof List) || ((List<?>) raw).isEmpty() || ((List<?>) raw).size() > 16
                || !(rawRelations instanceof List) || !(rawControls instanceof List)) return false;
        Set<String> seen = new HashSet<String>();
        for (Object row : (List<?>) raw) {
            if (!(row instanceof Map) || remainingConstraintChecks-- <= 0) return false;
            Map<?, ?> constraint = (Map<?, ?>) row;
            BusinessRelationFacts.ControlBinding binding = controls.get(constraint.get("controlBindingId"));
            BusinessRelationFacts.Predicate predicate = binding == null ? null : predicates.get(binding.getPredicateId());
            if (binding == null || predicate == null || !seen.add(binding.getBindingId())
                    || !((List<?>) rawControls).contains(binding.getBindingId()) || !operation.getOperationId().equals(binding.getOperationId())) return false;
            boolean hasRelation = false;
            for (Object related : (List<?>) rawRelations) if (related instanceof Map
                    && binding.getBindingId().equals(((Map<?, ?>) related).get("controlBindingId"))) hasRelation = true;
            if (!hasRelation) return false;
            long[] remaining = {remainingReadBytes};
            Map<String, Object> expected = AuditBusinessControlGraph.recheckOperationConstraint(predicate, binding, operation, values, session, remaining);
            remainingReadBytes = remaining[0];
            if (expected == null || !constraint.equals(expected)) return false;
            int units = ((Number) expected.get("workUnits")).intValue();
            if (units > remainingConstraintUnits) return false;
            remainingConstraintUnits -= units;
        }
        return true;
    }

    private boolean validRelations(Map<String, Object> observation) {
        Object raw = observation.get("predicateRelations");
        if (!(raw instanceof List) || ((List<?>) raw).isEmpty() || ((List<?>) raw).size() > 16) return false;
        Set<String> seen = new HashSet<String>();
        for (Object row : (List<?>) raw) {
            if (!(row instanceof Map)) return false;
            Map<?, ?> relation = (Map<?, ?>) row;
            Object reference = relation.get("controlBindingId");
            BusinessRelationFacts.ControlBinding binding = controls.get(reference);
            BusinessRelationFacts.Predicate predicate = binding == null ? null : predicates.get(binding.getPredicateId());
            Object rawControls = observation.get("controlRefs"); Object rawValues = observation.get("valueRefs");
            if (binding == null || predicate == null || !seen.add(binding.getBindingId())
                    || !(rawControls instanceof List) || !((List<?>) rawControls).contains(reference)
                    || !(rawValues instanceof List) || predicate.getInputs() == null) return false;
            for (BusinessRelationFacts.PredicateInput input : predicate.getInputs())
                if (input == null || !values.containsKey(input.getValueId()) || !((List<?>) rawValues).contains(input.getValueId())) return false;
            AuditJavaPredicateRelations.Relation expected = relation(predicate);
            if (expected == null || !relation.equals(expected.observation(binding))) return false;
        }
        return true;
    }

    private AuditJavaPredicateRelations.Relation relation(BusinessRelationFacts.Predicate predicate) {
        String identity = predicate.getPredicateId();
        if (relationCache.containsKey(identity)) return relationCache.get(identity);
        relationCache.put(identity, null);
        BusinessRelationFacts.Source source = predicate.getSource();
        if (relationCache.size() > 128 || !valid(source) || !"RESOLVED".equals(resolve(source).getResolution())
                || source.getByteEndExclusive() - source.getByteStart() > 4096) return null;
        long size = session.sourceEntrySize(source.getFile());
        if (size < 0 || size > 16L * 1024 * 1024 || size > remainingReadBytes) return null;
        remainingReadBytes -= size;
        SourceEvidenceBundle delivered = session.readEntryByteRange(source.getFile(), source.getByteStart(), source.getByteEndExclusive(), 4096);
        if (!"FOUND".equals(delivered.getResolution()) || delivered.isTruncated()
                || !source.getSourceSha256().equals(delivered.getSourceSha256()) || !range(source).equals(delivered.getDeliveredRange())) return null;
        com.github.javaparser.ParseResult<com.github.javaparser.ast.expr.Expression> parsed = new com.github.javaparser.JavaParser(
                new com.github.javaparser.ParserConfiguration().setLanguageLevel(com.github.javaparser.ParserConfiguration.LanguageLevel.JAVA_17)
                        .setTabSize(1)).parseExpression(delivered.getContent());
        if (!parsed.isSuccessful() || !parsed.getResult().isPresent() || !fragmentMatches(parsed.getResult().get(), source, source)) return null;
        AuditJavaPredicateRelations.Relation result = AuditJavaPredicateRelations.analyze(parsed.getResult().get(), predicate,
                (node, anchor) -> fragmentMatches(node, source, anchor), () -> remainingRelationWork-- > 0);
        if (result == null || result.size() > remainingRelationNodes) return null;
        remainingRelationNodes -= result.size(); relationCache.put(identity, result); return result;
    }

    private static boolean fragmentMatches(com.github.javaparser.ast.Node node, BusinessRelationFacts.Source root, BusinessRelationFacts.Source anchor) {
        if (!nested(root, anchor) || !node.getRange().isPresent() || !node.getClass().getSimpleName().equals(anchor.getNodeKind())) return false;
        com.github.javaparser.Range location = node.getRange().get();
        SourceEvidenceBundle.Range actual = new SourceEvidenceBundle.Range(root.getLine() + location.begin.line - 1,
                location.begin.column + (location.begin.line == 1 ? root.getColumn() - 1 : 0),
                root.getLine() + location.end.line - 1, location.end.column + 1 + (location.end.line == 1 ? root.getColumn() - 1 : 0));
        return actual.equals(range(anchor));
    }

    private SourceEvidenceRequirement resolve(BusinessRelationFacts.Source source) {
        String identity = AuditRunContext.digest(Arrays.asList(AuditClaimSourceRequirements.VERSION, source));
        if (cache.containsKey(identity)) return cache.get(identity);
        SourceEvidenceRequirement requirement = new SourceEvidenceRequirement();
        requirement.setTargetId(identity); requirement.setFile(source.getFile()); requirement.setAnchorLine(source.getLine());
        requirement.setRangeKind("DECLARATION");
        requirement.setReasonCode("BUSINESS_SOURCE_LOCATION_INVALID");
        if (valid(source)) {
            requirement.setSourceSha256(source.getSourceSha256());
            long size = session.sourceEntrySize(source.getFile());
            if (size < 0) requirement.setReasonCode("BUSINESS_SOURCE_UNAVAILABLE");
            else if (size > 16L * 1024 * 1024 || size > remainingReadBytes)
                requirement.setReasonCode("BUSINESS_SOURCE_READ_LIMIT");
            else {
                remainingReadBytes -= size;
                SourceEvidenceBundle metadata = session.readEntryByteRange(source.getFile(), source.getByteStart(), source.getByteEndExclusive(), 1);
                if ("FOUND".equals(metadata.getResolution()) && source.getSourceSha256().equals(metadata.getSourceSha256())
                        && range(source).equals(metadata.getExtractedRange())) {
                    requirement.setRequiredRange(range(source)); requirement.setResolution("RESOLVED"); requirement.setReasonCode(null);
                } else requirement.setReasonCode("BUSINESS_SOURCE_BINDING_CHANGED");
            }
        }
        cache.put(identity, requirement);
        return requirement;
    }

    private static SourceEvidenceRequirement unresolved(String reason) {
        SourceEvidenceRequirement requirement = new SourceEvidenceRequirement();
        requirement.setTargetId(AuditRunContext.digest(Arrays.asList(AuditClaimSourceRequirements.VERSION, reason)));
        requirement.setReasonCode(reason); return requirement;
    }

    private static boolean valid(BusinessRelationFacts.Source source) {
        return source != null && source.getFile() != null && !source.getFile().trim().isEmpty() && source.getFile().length() <= 1024
                && source.getSourceSha256() != null && source.getSourceSha256().matches("[0-9a-f]{64}")
                && source.getByteStart() != null && source.getByteEndExclusive() != null && source.getByteStart() >= 0
                && source.getByteEndExclusive() > source.getByteStart() && source.getLine() != null && source.getColumn() != null
                && source.getEndLine() != null && source.getEndColumnExclusive() != null && SourceEvidenceRequirement.validRange(range(source));
    }

    private static boolean nested(BusinessRelationFacts.Source parent, BusinessRelationFacts.Source child) {
        return valid(parent) && valid(child) && parent.getFile().equals(child.getFile())
                && parent.getSourceSha256().equals(child.getSourceSha256()) && parent.getByteStart() <= child.getByteStart()
                && parent.getByteEndExclusive() >= child.getByteEndExclusive() && contains(range(parent), range(child));
    }

    static boolean contains(SourceEvidenceBundle.Range outer, SourceEvidenceBundle.Range inner) {
        return SourceEvidenceRequirement.validRange(outer) && SourceEvidenceRequirement.validRange(inner)
                && (outer.getStartLine() < inner.getStartLine() || outer.getStartLine() == inner.getStartLine() && outer.getStartColumn() <= inner.getStartColumn())
                && (outer.getEndLine() > inner.getEndLine() || outer.getEndLine() == inner.getEndLine() && outer.getEndColumnExclusive() >= inner.getEndColumnExclusive());
    }

    private static SourceEvidenceBundle.Range range(BusinessRelationFacts.Source source) {
        return new SourceEvidenceBundle.Range(source.getLine(), source.getColumn(), source.getEndLine(), source.getEndColumnExclusive());
    }
}
