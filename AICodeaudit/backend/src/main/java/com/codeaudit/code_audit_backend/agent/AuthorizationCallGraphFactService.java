package com.codeaudit.code_audit_backend.agent;

import com.codeaudit.code_audit_backend.audit.SastCallChainQueryService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

@Service
@RequiredArgsConstructor
public class AuthorizationCallGraphFactService {

    private static final int QUERY_LIMIT = 80;
    private static final String DEFAULT_AUTHZ_SINK_PATTERN =
            "(?i).*(deletebyid|updatebyid|delete|remove|update|save|persist|insert|create|patch).*";

    private final SastCallChainQueryService callChainQueryService;

    public CallGraphFacts resolve(SecurityAgentAnalysisContext context,
                                  String entryClassName,
                                  String entryMethodName,
                                  String detectedSink) {
        if (context == null || context.getProjectId() == null
                || !StringUtils.hasText(entryMethodName)) {
            return null;
        }
        List<Map<String, Object>> rows = callChainQueryService.queryCallChains(
                context.getProjectId().intValue(), sinkPattern(detectedSink), QUERY_LIMIT);
        if (rows == null || rows.isEmpty()) {
            return null;
        }
        CallGraphFacts best = null;
        int bestScore = 0;
        for (Map<String, Object> row : rows) {
            List<CallGraphMethodNode> nodes = pathNodes(row);
            if (nodes.size() < 2) {
                continue;
            }
            int entryIndex = findEntryIndex(nodes, entryClassName, entryMethodName);
            if (entryIndex < 0 || entryIndex >= nodes.size() - 1) {
                continue;
            }
            List<CallGraphMethodNode> subPath =
                    new ArrayList<CallGraphMethodNode>(nodes.subList(entryIndex, nodes.size()));
            int score = score(subPath, entryClassName, entryMethodName, detectedSink);
            if (score > bestScore) {
                bestScore = score;
                best = new CallGraphFacts(subPath);
            }
        }
        return best;
    }

    private String sinkPattern(String detectedSink) {
        String operation = operationName(detectedSink);
        if (!StringUtils.hasText(operation)) {
            return DEFAULT_AUTHZ_SINK_PATTERN;
        }
        return "(?i).*" + regexLiteral(operation) + ".*";
    }

    private String operationName(String detectedSink) {
        if (!StringUtils.hasText(detectedSink)) {
            return "";
        }
        String value = detectedSink.trim();
        int dot = value.lastIndexOf('.');
        if (dot >= 0 && dot + 1 < value.length()) {
            value = value.substring(dot + 1);
        }
        int paren = value.indexOf('(');
        if (paren >= 0) {
            value = value.substring(0, paren);
        }
        return value.replaceAll("[^A-Za-z0-9_$]", "");
    }

    private String regexLiteral(String value) {
        StringBuilder builder = new StringBuilder();
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if ("\\.^$|?*+()[]{}".indexOf(ch) >= 0) {
                builder.append('\\');
            }
            builder.append(ch);
        }
        return builder.toString();
    }

    private int findEntryIndex(List<CallGraphMethodNode> nodes,
                               String entryClassName,
                               String entryMethodName) {
        for (int i = 0; i < nodes.size(); i++) {
            CallGraphMethodNode node = nodes.get(i);
            if (methodMatches(node, entryMethodName)
                    && classMatches(node.getClassName(), entryClassName)) {
                return i;
            }
        }
        for (int i = 0; i < nodes.size(); i++) {
            if (methodMatches(nodes.get(i), entryMethodName)) {
                return i;
            }
        }
        return -1;
    }

    private int score(List<CallGraphMethodNode> nodes,
                      String entryClassName,
                      String entryMethodName,
                      String detectedSink) {
        int score = 0;
        CallGraphMethodNode first = nodes.get(0);
        CallGraphMethodNode last = nodes.get(nodes.size() - 1);
        if (methodMatches(first, entryMethodName)) {
            score += 50;
        }
        if (classMatches(first.getClassName(), entryClassName)) {
            score += 40;
        }
        String operation = operationName(detectedSink);
        if (StringUtils.hasText(operation) && methodMatches(last, operation)) {
            score += 30;
        }
        if (looksLikeRepository(last.getClassName())) {
            score += 10;
        }
        score += Math.min(10, nodes.size());
        return score;
    }

    @SuppressWarnings("unchecked")
    private List<CallGraphMethodNode> pathNodes(Map<String, Object> row) {
        List<CallGraphMethodNode> nodes = new ArrayList<CallGraphMethodNode>();
        if (row == null) {
            return nodes;
        }
        Object relationshipObj = row.get("relationship");
        if (!StringUtils.hasText(relationshipObj != null ? relationshipObj.toString() : null)) {
            return nodes;
        }
        String[] vars = relationshipObj.toString().split("->");
        for (String var : vars) {
            Object nodeObj = row.get(var);
            if (!(nodeObj instanceof Map)) {
                continue;
            }
            Map<String, Object> node = (Map<String, Object>) nodeObj;
            Object propsObj = node.get("properties");
            Map<String, Object> props = propsObj instanceof Map
                    ? (Map<String, Object>) propsObj
                    : new HashMap<String, Object>();
            nodes.add(new CallGraphMethodNode(
                    stringValue(props.get("className")),
                    firstText(props.get("name"), node.get("name")),
                    firstText(props.get("logicalId"), props.get("id"), node.get("id")),
                    integerValue(props.get("line"))));
        }
        return nodes;
    }

    private boolean methodMatches(CallGraphMethodNode node, String methodName) {
        if (node == null || !StringUtils.hasText(methodName)) {
            return false;
        }
        String target = methodName.toLowerCase(Locale.ROOT);
        String name = node.getMethodName() != null
                ? node.getMethodName().toLowerCase(Locale.ROOT) : "";
        String logicalId = node.getLogicalId() != null
                ? node.getLogicalId().toLowerCase(Locale.ROOT) : "";
        return target.equals(name)
                || logicalId.contains("." + target + "(")
                || logicalId.endsWith("." + target);
    }

    private boolean classMatches(String graphClassName, String expectedClassName) {
        if (!StringUtils.hasText(graphClassName) || !StringUtils.hasText(expectedClassName)) {
            return false;
        }
        String graph = graphClassName.trim();
        String expected = expectedClassName.trim();
        return graph.equals(expected)
                || graph.endsWith("." + expected)
                || graph.endsWith("$" + expected)
                || expected.endsWith("." + graph);
    }

    private boolean looksLikeRepository(String className) {
        return StringUtils.hasText(className)
                && className.toLowerCase(Locale.ROOT).contains("repository");
    }

    private String firstText(Object... values) {
        for (Object value : values) {
            String text = stringValue(value);
            if (StringUtils.hasText(text)) {
                return text;
            }
        }
        return "";
    }

    private String stringValue(Object value) {
        return value != null ? value.toString() : "";
    }

    private Integer integerValue(Object value) {
        if (value instanceof Number) {
            return Integer.valueOf(((Number) value).intValue());
        }
        if (value != null) {
            try {
                return Integer.valueOf(value.toString());
            } catch (NumberFormatException ignored) {
                return null;
            }
        }
        return null;
    }

    public static final class CallGraphFacts {
        private final List<CallGraphMethodNode> nodes;

        private CallGraphFacts(List<CallGraphMethodNode> nodes) {
            this.nodes = nodes != null
                    ? new ArrayList<CallGraphMethodNode>(nodes)
                    : new ArrayList<CallGraphMethodNode>();
        }

        public boolean isResolved() {
            return nodes.size() >= 2;
        }

        public String firstCalleeClassName() {
            return nodes.size() > 1 ? nodes.get(1).getClassName() : null;
        }

        public String firstCalleeMethodName() {
            return nodes.size() > 1 ? nodes.get(1).getMethodName() : null;
        }

        public String sinkClassName() {
            return !nodes.isEmpty() ? nodes.get(nodes.size() - 1).getClassName() : null;
        }

        public String sinkMethodName() {
            return !nodes.isEmpty() ? nodes.get(nodes.size() - 1).getMethodName() : null;
        }

        public int depth() {
            return Math.max(0, nodes.size() - 1);
        }

        public List<Map<String, Object>> pathSteps() {
            List<Map<String, Object>> steps = new ArrayList<Map<String, Object>>();
            for (int i = 0; i < nodes.size(); i++) {
                CallGraphMethodNode node = nodes.get(i);
                Map<String, Object> step = new LinkedHashMap<String, Object>();
                step.put("kind", i == 0 ? "CALL_GRAPH_ENTRY"
                        : (i == nodes.size() - 1 ? "CALL_GRAPH_SINK" : "CALL_GRAPH_CALL"));
                step.put("factSource", "NEO4J_CALLS");
                step.put("className", node.getClassName());
                step.put("method", node.getMethodName());
                step.put("logicalId", node.getLogicalId());
                if (node.getLine() != null) {
                    step.put("line", node.getLine());
                }
                steps.add(step);
            }
            return steps;
        }
    }

    public static final class CallGraphMethodNode {
        private final String className;
        private final String methodName;
        private final String logicalId;
        private final Integer line;

        private CallGraphMethodNode(String className,
                                    String methodName,
                                    String logicalId,
                                    Integer line) {
            this.className = className;
            this.methodName = methodName;
            this.logicalId = logicalId;
            this.line = line;
        }

        public String getClassName() {
            return className;
        }

        public String getMethodName() {
            return methodName;
        }

        public String getLogicalId() {
            return logicalId;
        }

        public Integer getLine() {
            return line;
        }
    }
}
