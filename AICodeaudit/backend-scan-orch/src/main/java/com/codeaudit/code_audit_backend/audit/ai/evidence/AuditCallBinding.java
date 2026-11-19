package com.codeaudit.code_audit_backend.audit.ai.evidence;

import lombok.Data;
import java.util.*;

@Data
public class AuditCallBinding {
    private String bindingId;
    private String entryKey;
    private MethodTarget caller;
    private MethodTarget callee;
    private BusinessRelationFacts.Source callSource;
    private String resolution;
    private String dispatchResolution;
    private List<Argument> arguments = new ArrayList<Argument>();
    private List<ValueTrace> returns = new ArrayList<ValueTrace>();

    @Data
    public static class MethodTarget {
        private String methodName;
        private Integer methodLine;
        private String declaredOwner;
        private BusinessRelationFacts.Source source;
    }

    @Data
    public static class ValueTrace {
        private BusinessRelationFacts.Source source;
        private List<BusinessRelationFacts.Source> definitions = new ArrayList<BusinessRelationFacts.Source>();
        private String resolution;
        private String reasonCode;
    }

    @Data
    public static class Argument {
        private Integer index;
        private BusinessRelationFacts.Source parameterSource;
        private ValueTrace actual;
    }

    public boolean valid() {
        if (bindingId == null || entryKey == null || !method(caller) || !method(callee)
                || !"AST_RECHECKED_DECLARED_MAPPING".equals(resolution)
                || !"DECLARED_TARGET_CANDIDATE_NOT_RUNTIME_PROOF".equals(dispatchResolution)
                || !within(caller.getSource(), callSource) || !"MethodCallExpr".equals(callSource.getNodeKind())
                || arguments == null || arguments.size() > 16 || returns == null || returns.size() > 16) return false;
        for (int index = 0; index < arguments.size(); index++) {
            Argument argument = arguments.get(index);
            if (argument == null || !Objects.equals(index, argument.getIndex())
                    || !within(callee.getSource(), argument.getParameterSource())
                    || !"Parameter".equals(argument.getParameterSource().getNodeKind())
                    || !trace(argument.getActual(), caller.getSource()) || !within(callSource, argument.getActual().getSource())) return false;
        }
        for (ValueTrace value : returns) if (!trace(value, callee.getSource())) return false;
        return true;
    }

    private static boolean method(MethodTarget target) {
        return target != null && target.getMethodName() != null && target.getMethodLine() != null && target.getMethodLine() > 0
                && target.getDeclaredOwner() != null && source(target.getSource())
                && Objects.equals(target.getMethodLine(), target.getSource().getLine())
                && "MethodDeclaration".equals(target.getSource().getNodeKind());
    }

    private static boolean trace(ValueTrace trace, BusinessRelationFacts.Source method) {
        if (trace == null || !within(method, trace.getSource()) || trace.getDefinitions() == null || trace.getDefinitions().size() > 64
                || !Arrays.asList("AST_RECHECKED_LEXICAL", "UNRESOLVED").contains(trace.getResolution())) return false;
        if ("AST_RECHECKED_LEXICAL".equals(trace.getResolution()) ? trace.getDefinitions().isEmpty() || trace.getReasonCode() != null
                : trace.getReasonCode() == null || !trace.getDefinitions().isEmpty()) return false;
        for (BusinessRelationFacts.Source definition : trace.getDefinitions()) if (!within(method, definition)) return false;
        return true;
    }

    private static boolean within(BusinessRelationFacts.Source parent, BusinessRelationFacts.Source child) {
        return source(parent) && source(child) && Objects.equals(parent.getFile(), child.getFile())
                && Objects.equals(parent.getSourceSha256(), child.getSourceSha256())
                && parent.getByteStart() <= child.getByteStart() && parent.getByteEndExclusive() >= child.getByteEndExclusive();
    }

    private static boolean source(BusinessRelationFacts.Source source) {
        return source != null && source.getFile() != null && source.getFile().length() <= 1024
                && source.getSourceSha256() != null && source.getSourceSha256().matches("[0-9a-f]{64}")
                && source.getByteStart() != null && source.getByteEndExclusive() != null && source.getByteStart() >= 0
                && source.getByteEndExclusive() > source.getByteStart() && source.getNodeKind() != null
                && source.getLine() != null && source.getColumn() != null && source.getEndLine() != null && source.getEndColumnExclusive() != null
                && SourceEvidenceRequirement.validRange(new SourceEvidenceBundle.Range(source.getLine(), source.getColumn(), source.getEndLine(), source.getEndColumnExclusive()));
    }
}
