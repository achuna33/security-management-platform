package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import java.nio.charset.StandardCharsets;
import java.util.*;

final class AuditBusinessValueGraph {
    private AuditBusinessValueGraph() { }

    static void assemble(BusinessRelationFacts graph, AuditBusinessRelationGraph.Result result, ProjectArchiveSession session,
            Map<String, Boolean> sources, Set<String> failures, long[] remaining, Map<String, SourceEvidenceBundle> methods) {
        Set<String> seen = new HashSet<String>(); Set<String> duplicate = new HashSet<String>();
        for (BusinessRelationFacts.Value value : graph.getValues())
            if (value != null && !seen.add(value.getValueId())) duplicate.add(value.getValueId());
        Map<String, Integer> perMethod = new HashMap<String, Integer>();
        for (BusinessRelationFacts.Value value : graph.getValues()) {
            if (value == null || !text(value.getValueId()) || duplicate.contains(value.getValueId()) || !text(value.getMethodRef())
                    || !text(value.getLexicalScopeRef()) || !text(value.getMethodName()) || value.getMethodLine() == null || value.getMethodLine() < 1
                    || value.getAssignmentVersion() == null || value.getAssignmentVersion() < 0 || value.getAssignmentVersion() > 512
                    || !Arrays.asList("PARAMETER", "COPY", "LITERAL", "UNRESOLVED").contains(value.getKind())
                    || value.getSource() == null || value.getInputs() == null || value.getInputs().size() > 16
                    || value.getInputs().stream().anyMatch(input -> !text(input))
                    || !Arrays.asList("TRACKED", "UNRESOLVED").contains(value.getResolution())
                    || "UNRESOLVED".equals(value.getResolution()) && !text(value.getReasonCode())
                    || "TRACKED".equals(value.getResolution()) && (value.getReasonCode() != null || "UNRESOLVED".equals(value.getKind()))
                    || "COPY".equals(value.getKind()) && value.getInputs().size() != 1
                    || Arrays.asList("PARAMETER", "LITERAL").contains(value.getKind()) && !value.getInputs().isEmpty()) {
                result.debts.add("BUSINESS_VALUE_INVALID_OR_AMBIGUOUS"); continue;
            }
            String key = AuditRunContext.digest(Arrays.asList(value.getSource().getFile(), value.getMethodName(), value.getMethodLine()));
            SourceEvidenceBundle method = methods.get(key);
            if (method == null || !"METHOD_COMPLETE".equals(method.getExtent()) || method.getResolvedMethodRange() == null
                    || !Objects.equals(method.getSourceSha256(), value.getSource().getSourceSha256())
                    || !value.getMethodRef().equals(methodRef(value, method))
                    || !AuditBusinessRelationGraph.validSource(value.getSource(), session, sources, failures, remaining)
                    || !AuditBusinessRelationGraph.contains(method.getResolvedMethodRange(), AuditBusinessRelationGraph.range(value.getSource()))
                    || perMethod.merge(value.getMethodRef(), 1, Integer::sum) > 512) {
                result.debts.add("BUSINESS_VALUE_METHOD_OR_SOURCE_UNRESOLVED"); continue;
            }
            boolean linked = true;
            for (String input : value.getInputs()) {
                BusinessRelationFacts.Value previous = result.values.get(input);
                if (previous == null || !previous.getMethodRef().equals(value.getMethodRef())
                        || "TRACKED".equals(value.getResolution()) && !"TRACKED".equals(previous.getResolution())) linked = false;
            }
            if (!linked) { result.debts.add("BUSINESS_VALUE_INPUT_UNRESOLVED"); continue; }
            result.values.put(value.getValueId(), value);
        }
        Map<String, BusinessRelationFacts.Operation> operations = new HashMap<String, BusinessRelationFacts.Operation>();
        for (List<BusinessRelationFacts.Operation> method : result.byMethod.values()) for (BusinessRelationFacts.Operation operation : method) {
            operations.put(operation.getOperationId(), operation);
            if (operation.getArgumentValueRefs().size() != operation.getArguments().size()
                    || operation.getArgumentValueRefs().stream().anyMatch(identity -> !sameMethod(result.values.get(identity), operation)))
                result.debts.add("BUSINESS_RESOURCE_VALUE_BINDING_UNRESOLVED");
        }
        seen.clear(); duplicate.clear();
        for (BusinessRelationFacts.KeyBinding binding : graph.getKeyBindings())
            if (binding != null && !seen.add(binding.getBindingId())) duplicate.add(binding.getBindingId());
        for (BusinessRelationFacts.KeyBinding binding : graph.getKeyBindings()) {
            BusinessRelationFacts.Operation operation = binding == null ? null : operations.get(binding.getOperationId());
            BusinessRelationFacts.Resource resource = operation == null ? null : result.resources.get(operation.getResourceId());
            if (binding == null || !text(binding.getBindingId()) || duplicate.contains(binding.getBindingId()) || operation == null
                    || !operation.getResourceId().equals(binding.getResourceId()) || binding.getArgumentIndex() == null
                    || binding.getArgumentIndex() < 0 || binding.getArgumentIndex() >= operation.getArgumentValueRefs().size()
                    || !Objects.equals(binding.getValueId(), operation.getArgumentValueRefs().get(binding.getArgumentIndex()))
                    || !sameMethod(result.values.get(binding.getValueId()), operation)
                    || !Arrays.asList("PRIMARY_KEY_ARGUMENT", "ENTITY_ARGUMENT", "BATCH_KEY_ARGUMENT", "BATCH_ENTITY_ARGUMENT", "UNRESOLVED_ARGUMENT").contains(binding.getRole())
                    || !Arrays.asList("DECLARED_ARGUMENT_ROLE", "UNRESOLVED").contains(binding.getResolution())
                    || !validKey(binding, resource)
                    || !AuditBusinessRelationGraph.validSource(binding.getSource(), session, sources, failures, remaining)
                    || !Objects.equals(binding.getSource().getFile(), operation.getSource().getFile())
                    || !Objects.equals(binding.getSource().getSourceSha256(), operation.getSource().getSourceSha256())
                    || !AuditBusinessRelationGraph.contains(AuditBusinessRelationGraph.range(operation.getSource()), AuditBusinessRelationGraph.range(binding.getSource()))) {
                result.debts.add("BUSINESS_RESOURCE_KEY_BINDING_UNRESOLVED"); continue;
            }
            result.bindings.computeIfAbsent(operation.getOperationId(), ignored -> new ArrayList<BusinessRelationFacts.KeyBinding>()).add(binding);
        }
        result.debts.add("BUSINESS_RESOURCE_VALUE_FLOW_WORKER_REPORTED_NOT_POLICY_OR_EXECUTION_PROOF");
    }

    private static boolean validKey(BusinessRelationFacts.KeyBinding binding, BusinessRelationFacts.Resource resource) {
        boolean primary = "PRIMARY_KEY_ARGUMENT".equals(binding.getRole());
        if (binding.getKeyField() != null && (!primary || !"DECLARED_SINGLE_FIELD".equals(resource.getKeyResolution())
                || resource.getKeys().size() != 1 || !Objects.equals(binding.getKeyField(), resource.getKeys().get(0).getField()))) return false;
        return !"DECLARED_ARGUMENT_ROLE".equals(binding.getResolution()) || "ENTITY_ARGUMENT".equals(binding.getRole())
                && binding.getKeyField() == null || primary && binding.getKeyField() != null;
    }

    private static boolean sameMethod(BusinessRelationFacts.Value value, BusinessRelationFacts.Operation operation) {
        return value != null && Objects.equals(value.getSource().getFile(), operation.getSource().getFile())
                && Objects.equals(value.getSource().getSourceSha256(), operation.getSource().getSourceSha256())
                && Objects.equals(value.getMethodName(), operation.getMethodName()) && Objects.equals(value.getMethodLine(), operation.getMethodLine());
    }

    private static String methodRef(BusinessRelationFacts.Value value, SourceEvidenceBundle method) {
        return "method:" + SourceEvidenceBundle.sha256((method.getSourceSha256() + "\0" + value.getSource().getFile() + "\0"
                + value.getMethodName() + "\0" + method.getResolvedMethodRange().getStartLine() + "\0"
                + method.getResolvedMethodRange().getStartColumn()).getBytes(StandardCharsets.UTF_8));
    }
    private static boolean text(String value) { return value != null && !value.trim().isEmpty() && value.length() <= 256; }
}
