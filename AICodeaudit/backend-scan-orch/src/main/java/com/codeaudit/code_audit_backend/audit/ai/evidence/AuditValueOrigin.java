package com.codeaudit.code_audit_backend.audit.ai.evidence;

import lombok.Data;
import java.util.*;

@Data
public class AuditValueOrigin {
    private String originId;
    private String entryKey;
    private AuditCallBinding.MethodTarget method;
    private BusinessRelationFacts.Source source;
    private List<BusinessRelationFacts.Source> definitions = new ArrayList<BusinessRelationFacts.Source>();
    private String kind;
    private String relationship = "SOURCE_CANDIDATES_NOT_RUNTIME_VALUE_OR_POLICY_PROOF";
    private String reasonCode;
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private String expressionOperator;
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private String declaredType;
    @com.fasterxml.jackson.annotation.JsonInclude(com.fasterxml.jackson.annotation.JsonInclude.Include.NON_NULL)
    private Branch branch;
    private List<Input> inputs = new ArrayList<Input>();

    @Data
    public static class Input {
        private String originId;
        private String bindingId;
        private String kind;
        private Integer argumentIndex;
    }

    @Data
    public static class Branch {
        private String symbol;
        private BusinessRelationFacts.Source conditionSource;
        private BusinessRelationFacts.Source thenSource;
        private BusinessRelationFacts.Source elseSource;
        private String thenOutcome;
        private String elseOutcome;
        private BusinessRelationFacts.Source thenExitSource;
        private BusinessRelationFacts.Source elseExitSource;
    }

    public boolean valid(Map<String, AuditValueOrigin> preceding, Map<String, AuditCallBinding> calls) {
        return valid(preceding, calls, true, true);
    }

    public boolean valid(Map<String, AuditValueOrigin> preceding, Map<String, AuditCallBinding> calls, boolean expressionsAllowed) {
        return valid(preceding, calls, expressionsAllowed, false);
    }

    public boolean valid(Map<String, AuditValueOrigin> preceding, Map<String, AuditCallBinding> calls, boolean expressionsAllowed, boolean branchesAllowed) {
        if (originId == null || entryKey == null || method == null || method.getMethodName() == null || method.getMethodLine() == null || method.getDeclaredOwner() == null
                || !within(method.getSource(), source) || !"MethodDeclaration".equals(method.getSource().getNodeKind())
                || !Objects.equals(method.getMethodLine(), method.getSource().getLine())
                || !"SOURCE_CANDIDATES_NOT_RUNTIME_VALUE_OR_POLICY_PROOF".equals(relationship)
                || !Arrays.asList("LOCAL_ROOT", "PARAMETER_SUBSTITUTION", "CALL_RETURNS", "EXPRESSION", "BRANCH_MERGE", "UNRESOLVED").contains(kind)
                || !branchesAllowed && ("BRANCH_MERGE".equals(kind) || branch != null)
                || !"BRANCH_MERGE".equals(kind) && branch != null
                || !expressionsAllowed && ("EXPRESSION".equals(kind) || expressionOperator != null || declaredType != null)
                || !"EXPRESSION".equals(kind) && (expressionOperator != null || declaredType != null)
                || definitions == null || definitions.size() > 64 || inputs == null || inputs.size() > 16
                || "UNRESOLVED".equals(kind) && (reasonCode == null || !inputs.isEmpty())
                || !"UNRESOLVED".equals(kind) && definitions.isEmpty()
                || "LOCAL_ROOT".equals(kind) && !inputs.isEmpty()
                || "PARAMETER_SUBSTITUTION".equals(kind) && inputs.size() != 1
                || "CALL_RETURNS".equals(kind) && inputs.isEmpty()) return false;
        for (BusinessRelationFacts.Source definition : definitions) if (!within(method.getSource(), definition)) return false;
        if ("LOCAL_ROOT".equals(kind) && !Arrays.asList("Parameter", "NullLiteralExpr", "BooleanLiteralExpr", "StringLiteralExpr", "CharLiteralExpr",
                "IntegerLiteralExpr", "LongLiteralExpr", "DoubleLiteralExpr", "TextBlockLiteralExpr").contains(definitions.get(definitions.size() - 1).getNodeKind())) return false;
        if ("EXPRESSION".equals(kind)) return validExpression(preceding);
        if ("BRANCH_MERGE".equals(kind)) return validBranch(preceding);
        for (Input input : inputs) {
            AuditValueOrigin child = input == null ? null : preceding.get(input.getOriginId());
            AuditCallBinding binding = input == null ? null : calls.get(input.getBindingId());
            if (child == null || binding == null || !entryKey.equals(child.getEntryKey()) || !entryKey.equals(binding.getEntryKey())) return false;
            BusinessRelationFacts.Source terminal = definitions.get(definitions.size() - 1);
            if ("PARAMETER_SUBSTITUTION".equals(kind)) {
                if (!"ACTUAL_ARGUMENT".equals(input.getKind()) || input.getArgumentIndex() == null || input.getArgumentIndex() < 0
                        || input.getArgumentIndex() >= binding.getArguments().size() || !method.equals(binding.getCallee())
                        || !terminal.equals(binding.getArguments().get(input.getArgumentIndex()).getParameterSource())
                        || !child.getMethod().equals(binding.getCaller()) || !child.getSource().equals(binding.getArguments().get(input.getArgumentIndex()).getActual().getSource())) return false;
            } else if (!"CALL_RETURNS".equals(kind) || !"RETURN_SOURCE".equals(input.getKind()) || input.getArgumentIndex() != null
                    || !method.equals(binding.getCaller()) || !terminal.equals(binding.getCallSource()) || !child.getMethod().equals(binding.getCallee())
                    || binding.getReturns().stream().noneMatch(value -> Objects.equals(value.getSource(), child.getSource()))) return false;
        }
        return true;
    }

    private boolean validBranch(Map<String, AuditValueOrigin> preceding) {
        BusinessRelationFacts.Source statement = definitions.get(definitions.size() - 1);
        if (branch == null || branch.symbol == null || branch.symbol.trim().isEmpty() || branch.symbol.length() > 256 || !"IfStmt".equals(statement.getNodeKind())
                || !within(statement, branch.conditionSource) || !within(statement, branch.thenSource)
                || branch.conditionSource.getByteEndExclusive() > branch.thenSource.getByteStart()
                || branch.elseSource != null && (!within(statement, branch.elseSource) || branch.thenSource.getByteEndExclusive() > branch.elseSource.getByteStart())
                || !Arrays.asList("DEFINITION", "CARRIED", "EXITED", "UNRESOLVED").contains(branch.thenOutcome)
                || !Arrays.asList("DEFINITION", "CARRIED", "EXITED", "UNRESOLVED").contains(branch.elseOutcome)
                || branch.elseSource == null && !Arrays.asList("CARRIED", "UNRESOLVED").contains(branch.elseOutcome)
                || "EXITED".equals(branch.thenOutcome) && "EXITED".equals(branch.elseOutcome)) return false;
        List<String> roles = new ArrayList<String>(); roles.add("CONDITION");
        if (!"EXITED".equals(branch.thenOutcome)) roles.add("WHEN_TRUE");
        if (!"EXITED".equals(branch.elseOutcome)) roles.add("WHEN_FALSE");
        if (inputs.size() != roles.size()) return false;
        if (!exit(branch.thenOutcome, branch.thenSource, branch.thenExitSource) || !exit(branch.elseOutcome, branch.elseSource, branch.elseExitSource)) return false;
        for (int index = 0; index < inputs.size(); index++) {
            Input input = inputs.get(index); AuditValueOrigin child = input == null ? null : preceding.get(input.getOriginId());
            if (child == null || !entryKey.equals(child.getEntryKey()) || !method.equals(child.getMethod()) || input.getBindingId() != null
                    || input.getArgumentIndex() != null || !roles.get(index).equals(input.getKind())) return false;
            if (index == 0) { if (!branch.conditionSource.equals(child.getSource())) return false; continue; }
            boolean whenTrue = "WHEN_TRUE".equals(input.getKind()); String outcome = whenTrue ? branch.thenOutcome : branch.elseOutcome;
            BusinessRelationFacts.Source body = whenTrue ? branch.thenSource : branch.elseSource;
            if ("DEFINITION".equals(outcome) && !within(body, child.getSource())
                    || "CARRIED".equals(outcome) && (!within(method.getSource(), child.getSource()) || child.getSource().getByteEndExclusive() > statement.getByteStart())
                    || "UNRESOLVED".equals(outcome) && (!"UNRESOLVED".equals(child.getKind()) || !within(statement, child.getSource()))) return false;
        }
        return true;
    }

    private static boolean exit(String outcome, BusinessRelationFacts.Source body, BusinessRelationFacts.Source source) {
        return "EXITED".equals(outcome) ? within(body, source) && Arrays.asList("ReturnStmt", "ThrowStmt", "IfStmt").contains(source.getNodeKind()) : source == null;
    }

    private boolean validExpression(Map<String, AuditValueOrigin> preceding) {
        BusinessRelationFacts.Source terminal = definitions.get(definitions.size() - 1);
        List<String> roles;
        if (Arrays.asList("BINARY_OR", "BINARY_AND", "BINARY_BINARY_OR", "BINARY_BINARY_AND", "BINARY_XOR", "BINARY_EQUALS", "BINARY_NOT_EQUALS",
                "BINARY_LESS", "BINARY_GREATER", "BINARY_LESS_EQUALS", "BINARY_GREATER_EQUALS", "BINARY_LEFT_SHIFT", "BINARY_SIGNED_RIGHT_SHIFT",
                "BINARY_UNSIGNED_RIGHT_SHIFT", "BINARY_PLUS", "BINARY_MINUS", "BINARY_MULTIPLY", "BINARY_DIVIDE", "BINARY_REMAINDER").contains(expressionOperator)) {
            if (!"BinaryExpr".equals(terminal.getNodeKind())) return false;
            roles = Arrays.asList("LEFT_OPERAND", Arrays.asList("BINARY_OR", "BINARY_AND").contains(expressionOperator) ? "RIGHT_IF_REQUIRED" : "RIGHT_OPERAND");
        } else if (Arrays.asList("UNARY_PLUS", "UNARY_MINUS", "UNARY_LOGICAL_COMPLEMENT", "UNARY_BITWISE_COMPLEMENT").contains(expressionOperator)) {
            if (!"UnaryExpr".equals(terminal.getNodeKind())) return false;
            roles = Collections.singletonList("OPERAND");
        } else if ("CONDITIONAL".equals(expressionOperator)) {
            if (!"ConditionalExpr".equals(terminal.getNodeKind())) return false;
            roles = Arrays.asList("CONDITION", "WHEN_TRUE", "WHEN_FALSE");
        } else if ("CAST".equals(expressionOperator)) {
            if (!"CastExpr".equals(terminal.getNodeKind()) || declaredType == null || declaredType.trim().isEmpty() || declaredType.length() > 512) return false;
            roles = Collections.singletonList("OPERAND");
        } else return false;
        if (!"CAST".equals(expressionOperator) && declaredType != null || inputs.size() != roles.size()) return false;
        int previousEnd = terminal.getByteStart();
        for (int index = 0; index < inputs.size(); index++) {
            Input input = inputs.get(index);
            AuditValueOrigin child = input == null ? null : preceding.get(input.getOriginId());
            if (child == null || !entryKey.equals(child.getEntryKey()) || !method.equals(child.getMethod()) || input.getBindingId() != null
                    || input.getArgumentIndex() != null || !roles.get(index).equals(input.getKind()) || !within(terminal, child.getSource())
                    || child.getSource().getByteStart() < previousEnd
                    || Objects.equals(terminal.getByteStart(), child.getSource().getByteStart()) && Objects.equals(terminal.getByteEndExclusive(), child.getSource().getByteEndExclusive())) return false;
            previousEnd = child.getSource().getByteEndExclusive();
        }
        return true;
    }

    private static boolean within(BusinessRelationFacts.Source parent, BusinessRelationFacts.Source child) {
        return parent != null && child != null && parent.getFile() != null && Objects.equals(parent.getFile(), child.getFile())
                && parent.getSourceSha256() != null && parent.getSourceSha256().matches("[0-9a-f]{64}") && Objects.equals(parent.getSourceSha256(), child.getSourceSha256())
                && parent.getByteStart() != null && parent.getByteEndExclusive() != null && child.getByteStart() != null && child.getByteEndExclusive() != null
                && parent.getByteStart() >= 0 && parent.getByteStart() <= child.getByteStart() && child.getByteEndExclusive() > child.getByteStart()
                && parent.getByteEndExclusive() >= child.getByteEndExclusive() && child.getNodeKind() != null
                && child.getLine() != null && child.getColumn() != null && child.getEndLine() != null && child.getEndColumnExclusive() != null
                && SourceEvidenceRequirement.validRange(new SourceEvidenceBundle.Range(child.getLine(), child.getColumn(), child.getEndLine(), child.getEndColumnExclusive()));
    }
}
