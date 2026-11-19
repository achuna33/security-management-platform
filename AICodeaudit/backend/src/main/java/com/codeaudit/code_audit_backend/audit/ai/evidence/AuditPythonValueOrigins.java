package com.codeaudit.code_audit_backend.audit.ai.evidence;

import java.util.*;
import java.util.function.Function;
import java.util.function.Predicate;

final class AuditPythonValueOrigins {
    static final String VERSION = "python-value-origin-source-recheck/1";
    static final String SCHEMA = "python-value-origins/1";
    static final String RELATIONSHIP = "WORKER_REPORTED_BINDINGS_NOT_IDENTITY_OBJECT_OR_POLICY_PROOF";
    private long work;

    boolean valid(PythonAuthorizationFacts.Operation operation, PythonAuthorizationFacts.ValueUse use,
            Predicate<BusinessRelationFacts.Source> check, Function<BusinessRelationFacts.Source, String> read) {
        PythonAuthorizationFacts.ValueOrigin origin = use.getValueOrigin();
        if (origin == null) return true;
        if (!SCHEMA.equals(origin.getSchemaVersion()) || !RELATIONSHIP.equals(origin.getRelationship())) return false;
        if ("UNRESOLVED".equals(origin.getResolution())) return "UNRESOLVED".equals(use.getResolution())
                && origin.getReasonCode() != null && origin.getRootName() == null && origin.getParameterName() == null
                && origin.getAccessPath().isEmpty() && origin.getParameterPath().isEmpty() && origin.getBindings().isEmpty()
                && Arrays.asList("DYNAMIC_SCOPE_EFFECT_UNRESOLVED", "VALUE_EXPRESSION_NOT_NAME_ATTRIBUTE_PATH", "ALIAS_CYCLE", "PARAMETER_VALUE_REASSIGNED",
                        "ALIAS_VALUE_REASSIGNED", "LOCAL_DEFINITION_NOT_SUPPORTED", "NON_PARAMETER_ROOT", "ALIAS_DEPTH_LIMIT", "DEFINITION_NOT_BEFORE_READ",
                        "ALIAS_INPUT_NOT_NAME_ATTRIBUTE_PATH", "ATTRIBUTE_PATH_LIMIT", "VALUE_PATH_SOURCE_LIMIT", "ALIAS_DECLARATION_SOURCE_LIMIT").contains(origin.getReasonCode());
        if ("UNRESOLVED".equals(use.getResolution()) || origin.getReasonCode() != null || !identifier(origin.getRootName()) || !identifier(origin.getParameterName())
                || !(origin.getBindings().isEmpty() ? "PARAMETER_PATH" : "LOCAL_ALIAS_CHAIN").equals(origin.getResolution())) return false;
        if (!path(use.getSource(), origin.getRootName(), origin.getAccessPath(), read)) return false;
        String name = origin.getRootName();
        List<String> attributes = new ArrayList<String>(origin.getAccessPath());
        Set<String> visited = new HashSet<String>();
        BusinessRelationFacts.Source previous = use.getSource();
        for (PythonAuthorizationFacts.ValueBinding binding : origin.getBindings()) {
            if (!name.equals(binding.getName()) || !visited.add(name) || !identifier(binding.getInputName())
                    || !check.test(binding.getSource()) || !check.test(binding.getTargetSource()) || !check.test(binding.getValueSource())
                    || !"Assign".equals(binding.getSource().getNodeKind()) || !"Name".equals(binding.getTargetSource().getNodeKind())
                    || !Arrays.asList("Name", "Attribute").contains(binding.getValueSource().getNodeKind())
                    || !nested(operation.getHandlerSource(), binding.getSource()) || !nested(binding.getSource(), binding.getTargetSource())
                    || !nested(binding.getSource(), binding.getValueSource()) || binding.getTargetSource().getByteEndExclusive() > binding.getValueSource().getByteStart()
                    || binding.getSource().getByteEndExclusive() > previous.getByteStart()
                    || !path(binding.getTargetSource(), binding.getName(), Collections.<String>emptyList(), read)
                    || !path(binding.getValueSource(), binding.getInputName(), binding.getInputPath(), read)) return false;
            String statement = fragment(binding.getSource(), read);
            if (statement == null || !new PathReader(statement).assignment(binding.getName(), binding.getInputName(), binding.getInputPath())) return false;
            attributes.addAll(0, binding.getInputPath());
            if (attributes.size() > 16) return false;
            name = binding.getInputName(); previous = binding.getValueSource();
        }
        if (!name.equals(origin.getParameterName()) || visited.contains(name) || !attributes.equals(origin.getParameterPath()) || use.getParameterSource() == null) return false;
        String parameter = fragment(use.getParameterSource(), read);
        return parameter != null && name.equals(new PathReader(parameter).identifier());
    }

    static Map<String, Object> recheck(PythonAuthorizationFacts.Operation operation) {
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        result.put("schemaVersion", VERSION);
        result.put("resolution", "SOURCE_PATH_REFERENCES_RECHECKED_BINDINGS_WORKER_REPORTED");
        result.put("relationship", "NOT_INDEPENDENT_PYTHON_SCOPE_HEAP_IDENTITY_POLICY_OR_EXECUTION_PROOF");
        result.put("valueUseCount", operation.getValueUses().size());
        result.put("resolvedPathCount", (int) operation.getValueUses().stream().filter(use -> use.getValueOrigin() != null && !"UNRESOLVED".equals(use.getValueOrigin().getResolution())).count());
        result.put("graphDigest", AuditRunContext.digest(operation.getValueUses()));
        return result;
    }

    static List<BusinessRelationFacts.Source> sources(PythonAuthorizationFacts.ValueUse use) {
        List<BusinessRelationFacts.Source> result = new ArrayList<BusinessRelationFacts.Source>();
        if (use.getValueOrigin() != null) for (PythonAuthorizationFacts.ValueBinding binding : use.getValueOrigin().getBindings())
            result.addAll(Arrays.asList(binding.getSource(), binding.getTargetSource(), binding.getValueSource()));
        return result;
    }

    private boolean path(BusinessRelationFacts.Source source, String name, List<String> attributes, Function<BusinessRelationFacts.Source, String> read) {
        String content = fragment(source, read);
        if (content == null) return false;
        List<String> expected = new ArrayList<String>(); expected.add(name); expected.addAll(attributes);
        return expected.equals(new PathReader(content).completePath());
    }

    private String fragment(BusinessRelationFacts.Source source, Function<BusinessRelationFacts.Source, String> read) {
        long size = source.getByteEndExclusive() - source.getByteStart();
        if (work + size > 64L * 1024 * 1024) return null;
        work += size;
        return read.apply(source);
    }

    static boolean identifier(String value) { return value != null && value.matches("[A-Za-z_][A-Za-z_0-9]{0,255}"); }

    private static boolean nested(BusinessRelationFacts.Source outer, BusinessRelationFacts.Source inner) {
        return Objects.equals(outer.getFile(), inner.getFile()) && Objects.equals(outer.getSourceSha256(), inner.getSourceSha256())
                && outer.getByteStart() <= inner.getByteStart() && outer.getByteEndExclusive() >= inner.getByteEndExclusive();
    }

    private static final class PathReader {
        private final String text;
        private int offset;
        private int depth;
        PathReader(String text) { this.text = text; }

        String identifier() {
            space(); int start = offset;
            while (offset < text.length() && (text.charAt(offset) >= 'a' && text.charAt(offset) <= 'z' || text.charAt(offset) >= 'A' && text.charAt(offset) <= 'Z'
                    || text.charAt(offset) >= '0' && text.charAt(offset) <= '9' || text.charAt(offset) == '_')) offset++;
            String result = text.substring(start, offset);
            return AuditPythonValueOrigins.identifier(result) ? result : null;
        }

        List<String> completePath() {
            List<String> result = path(); space();
            return offset == text.length() ? result : null;
        }

        boolean assignment(String target, String root, List<String> attributes) {
            List<String> left = path();
            if (!Collections.singletonList(target).equals(left) || !take('=')) return false;
            List<String> expected = new ArrayList<String>(); expected.add(root); expected.addAll(attributes);
            return expected.equals(completePath());
        }

        private List<String> path() {
            if (++depth > 32) return null;
            List<String> result;
            if (take('(')) { result = path(); if (!take(')')) return null; }
            else { String root = identifier(); if (root == null) return null; result = new ArrayList<String>(); result.add(root); }
            if (result == null) return null;
            while (take('.')) {
                String attribute = identifier(); if (attribute == null || result.size() > 16) return null;
                result.add(attribute);
            }
            depth--; return result;
        }

        private boolean take(char expected) {
            space(); if (offset < text.length() && text.charAt(offset) == expected) { offset++; return true; }
            return false;
        }

        private void space() {
            while (offset < text.length()) {
                char current = text.charAt(offset);
                if (current == ' ' || current == '\t' || current == '\r' || current == '\n' || current == '\f') offset++;
                else if (current == '#') { while (offset < text.length() && text.charAt(offset) != '\n') offset++; }
                else if (current == '\\' && offset + 1 < text.length() && text.charAt(offset + 1) == '\n') offset += 2;
                else if (current == '\\' && offset + 2 < text.length() && text.charAt(offset + 1) == '\r' && text.charAt(offset + 2) == '\n') offset += 3;
                else break;
            }
        }
    }
}
