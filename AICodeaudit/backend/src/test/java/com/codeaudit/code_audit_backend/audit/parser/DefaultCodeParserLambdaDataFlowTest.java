package com.codeaudit.code_audit_backend.audit.parser;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultCodeParserLambdaDataFlowTest {

    private final DefaultCodeParser parser = new DefaultCodeParser();

    @Test
    void streamLambdaBodyPropagatesCapturedVariableIntoSinkArgument() {
        String code = "package com.demo;\n"
                + "import java.util.List;\n"
                + "class Demo {\n"
                + "  void run(List<String> input, String cmd) {\n"
                + "    input.stream().map(x -> sink(cmd + x)).forEach(y -> audit(y));\n"
                + "  }\n"
                + "  String sink(String value) { return value; }\n"
                + "  void audit(String value) { }\n"
                + "}\n";

        List<CodeParser.DataFlowRelation> relations = analyzeMethod(code, "run");

        assertTrue(hasArgFlow(relations, "cmd", "sink"),
                "stream lambda body should propagate cmd into sink: " + dump(relations));
    }

    @Test
    void asyncLambdaBodyPropagatesCapturedVariableIntoSinkArgument() {
        String code = "package com.demo;\n"
                + "import java.util.concurrent.CompletableFuture;\n"
                + "class Demo {\n"
                + "  void run(String cmd) {\n"
                + "    CompletableFuture.supplyAsync(() -> { sink(cmd); return cmd; });\n"
                + "  }\n"
                + "  void sink(String value) { }\n"
                + "}\n";

        List<CodeParser.DataFlowRelation> relations = analyzeMethod(code, "run");

        assertTrue(hasArgFlow(relations, "cmd", "sink"),
                "async lambda body should propagate cmd into sink: " + dump(relations));
    }

    private List<CodeParser.DataFlowRelation> analyzeMethod(String code, String methodName) {
        CodeParser.ParseResult result = parser.parseSourceCode(code);
        for (CodeParser.MethodInfo method : result.getMethods()) {
            if (methodName.equals(method.getName())) {
                return parser.analyzeDataFlow(method, code);
            }
        }
        throw new AssertionError("method not found: " + methodName);
    }

    private static boolean hasArgFlow(List<CodeParser.DataFlowRelation> relations,
                                      String sourceName,
                                      String targetMethod) {
        for (CodeParser.DataFlowRelation relation : relations) {
            String source = relation.getSourceVariable() != null ? relation.getSourceVariable() : "";
            String target = relation.getTargetVariable() != null ? relation.getTargetVariable() : "";
            if (relation.getArgIndex() >= 0
                    && source.contains(sourceName)
                    && target.contains(targetMethod)) {
                return true;
            }
        }
        return false;
    }

    private static String dump(List<CodeParser.DataFlowRelation> relations) {
        StringBuilder sb = new StringBuilder();
        for (CodeParser.DataFlowRelation relation : relations) {
            sb.append('\n')
                    .append(relation.getSourceVariable())
                    .append(" -> ")
                    .append(relation.getTargetVariable())
                    .append(" arg=")
                    .append(relation.getArgIndex());
        }
        return sb.toString();
    }
}
