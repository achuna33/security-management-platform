package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.regex.Pattern;

final class AuditPrismaQueryConstraints {
    static final String VERSION = "node-query-source-recheck/1";
    static final String WIRE_VERSION = "prisma-query-constraints/1";
    private static final List<String> ROLES = Arrays.asList("where", "data", "create", "update");
    private static final String PATH_FORM = "SOURCE_PROPERTY_PATH_NOT_VALUE_OR_TRUST_PROOF";
    private static final Pattern IDENTIFIER = Pattern.compile("[A-Za-z_$][A-Za-z0-9_$]{0,127}");
    private static final Pattern PATH = Pattern.compile("[A-Za-z_$][A-Za-z0-9_$]*(?:\\s*\\.\\s*[A-Za-z_$][A-Za-z0-9_$]*){0,7}");
    private static final Pattern LITERAL = Pattern.compile("(?:true|false|null|(?:0|[1-9][0-9]*)(?:\\.[0-9]+)?|'[^'\\\\\\r\\n]*'|\"[^\"\\\\\\r\\n]*\")");
    private final Predicate<BusinessRelationFacts.Source> validSource;
    private final Function<BusinessRelationFacts.Source, String> text;
    private final int[] remainingGrammarBytes;
    private final ObjectMapper mapper = new ObjectMapper();

    AuditPrismaQueryConstraints(Predicate<BusinessRelationFacts.Source> validSource, Function<BusinessRelationFacts.Source, String> text, int[] remainingGrammarBytes) {
        this.validSource = validSource; this.text = text; this.remainingGrammarBytes = remainingGrammarBytes;
    }

    static int wire(Object raw, Object argumentSource, Consumer<Object> sourceWire) {
        Map<?, ?> query = object(raw); boolean unresolved = "UNRESOLVED".equals(query.get("resolution"));
        if (unresolved) keys(query, "schemaVersion", "argumentSource", "resolution", "rootRef", "nodes", "slots", "policyAndPrincipalTrust", "runtimeQueryEffect", "reasonCode");
        else keys(query, "schemaVersion", "argumentSource", "resolution", "rootRef", "nodes", "slots", "policyAndPrincipalTrust", "runtimeQueryEffect");
        require(WIRE_VERSION.equals(query.get("schemaVersion")) && Objects.equals(argumentSource, query.get("argumentSource"))
                && "UNRESOLVED".equals(query.get("policyAndPrincipalTrust")) && "UNRESOLVED".equals(query.get("runtimeQueryEffect")));
        sourceWire.accept(query.get("argumentSource"));
        List<?> nodes = list(query.get("nodes"), 256); List<?> bindings = list(query.get("slots"), 4);
        if (unresolved) {
            require(query.get("rootRef") == null && nodes.isEmpty() && bindings.isEmpty()
                    && Arrays.asList("QUERY_SOURCE_LIMIT", "QUERY_NODE_OR_DEPTH_LIMIT", "QUERY_MEMBER_LIMIT", "QUERY_OMITTED_ELEMENT").contains(query.get("reasonCode")));
            return 0;
        }
        require("WORKER_REPORTED_LITERAL_STRUCTURE_NOT_RUNTIME_QUERY_PROOF".equals(query.get("resolution")) && "q0".equals(query.get("rootRef")) && !nodes.isEmpty());
        for (int index = 0; index < nodes.size(); index++) {
            Map<?, ?> node = object(nodes.get(index)); Object kind = node.get("kind");
            require(("q" + index).equals(node.get("nodeId")));
            if ("PROPERTY".equals(kind)) {
                keys(node, "nodeId", "kind", "source", "children", "key", "keySource");
                require(node.get("key") instanceof String && IDENTIFIER.matcher((String) node.get("key")).matches() && !"__proto__".equals(node.get("key")));
                sourceWire.accept(node.get("keySource")); require(list(node.get("children"), 1).size() == 1);
            } else if ("EXPRESSION".equals(kind)) {
                Object form = node.get("valueForm");
                if (PATH_FORM.equals(form)) {
                    keys(node, "nodeId", "kind", "source", "children", "valueForm", "path");
                    List<?> path = list(node.get("path"), 8); require(!path.isEmpty());
                    for (Object part : path) require(part instanceof String && IDENTIFIER.matcher((String) part).matches());
                } else {
                    keys(node, "nodeId", "kind", "source", "children", "valueForm");
                    require(Arrays.asList("LITERAL_SOURCE_ONLY", "UNRESOLVED_EXPRESSION").contains(form));
                }
                require(list(node.get("children"), 0).isEmpty());
            } else {
                keys(node, "nodeId", "kind", "source", "children");
                require(Arrays.asList("OBJECT", "ARRAY", "SPREAD", "UNRESOLVED_PROPERTY").contains(kind));
                list(node.get("children"), "OBJECT".equals(kind) || "ARRAY".equals(kind) ? 64 : 0);
            }
            sourceWire.accept(node.get("source"));
            for (Object reference : list(node.get("children"), 64)) require(reference instanceof String && ((String) reference).matches("q[0-9]{1,3}"));
        }
        require("OBJECT".equals(object(nodes.get(0)).get("kind")));
        Set<String> seen = new HashSet<String>(); graph(nodes, "q0", seen, 0); require(seen.size() == nodes.size());
        require(slots(nodes).equals(bindings)); return nodes.size();
    }

    private static void graph(List<?> nodes, String reference, Set<String> seen, int depth) {
        require(depth <= 16 && seen.add(reference));
        int index;
        try { index = Integer.parseInt(reference.substring(1)); } catch (RuntimeException invalid) { throw new IllegalArgumentException("NODE_QUERY_REFERENCE_INVALID"); }
        require(index >= 0 && index < nodes.size()); Map<?, ?> node = object(nodes.get(index)); require(reference.equals(node.get("nodeId")));
        for (Object child : list(node.get("children"), 64)) {
            int childIndex = Integer.parseInt(((String) child).substring(1)); require(childIndex > index && childIndex < nodes.size());
            String childKind = String.valueOf(object(nodes.get(childIndex)).get("kind"));
            require(!"OBJECT".equals(node.get("kind")) || Arrays.asList("PROPERTY", "SPREAD", "UNRESOLVED_PROPERTY").contains(childKind));
            require(!"ARRAY".equals(node.get("kind")) || !Arrays.asList("PROPERTY", "UNRESOLVED_PROPERTY").contains(childKind));
            graph(nodes, (String) child, seen, depth + 1);
        }
    }

    static List<Map<String, Object>> slots(List<?> nodes) {
        Map<String, Map<?, ?>> indexed = new LinkedHashMap<String, Map<?, ?>>();
        for (Object raw : nodes) { Map<?, ?> node = object(raw); indexed.put((String) node.get("nodeId"), node); }
        List<Map<String, Object>> result = new ArrayList<Map<String, Object>>();
        for (String role : ROLES) {
            Map<String, Object> binding = new LinkedHashMap<String, Object>(); binding.put("role", role);
            List<String> properties = new ArrayList<String>(); binding.put("propertyRefs", properties); binding.put("effectivePropertyRef", null);
            binding.put("resolution", "NO_LITERAL_PROPERTY_NOT_RUNTIME_ABSENCE_PROOF");
            for (Object reference : list(object(nodes.get(0)).get("children"), 64)) {
                Map<?, ?> node = indexed.get(reference); require(node != null);
                if ("PROPERTY".equals(node.get("kind")) && role.equals(node.get("key"))) {
                    properties.add((String) reference); binding.put("effectivePropertyRef", reference); binding.put("resolution", "SOURCE_LAST_LITERAL_PROPERTY");
                } else if (!"PROPERTY".equals(node.get("kind"))) {
                    binding.put("effectivePropertyRef", null); binding.put("resolution", "SOURCE_DYNAMIC_OVERRIDE_UNRESOLVED");
                }
            }
            result.add(binding);
        }
        return result;
    }

    Map<String, Object> recheck(Map<String, Object> query, BusinessRelationFacts.Source argument) {
        BusinessRelationFacts.Source anchor = source(query.get("argumentSource"));
        require(anchor.equals(argument) && validSource.test(anchor));
        Map<String, Object> result = new LinkedHashMap<String, Object>(); result.put("schemaVersion", VERSION);
        result.put("queryDigest", AuditRunContext.digest(query)); result.put("policyAndPrincipalTrust", "UNRESOLVED"); result.put("runtimeQueryEffect", "UNRESOLVED");
        if ("UNRESOLVED".equals(query.get("resolution"))) {
            result.put("resolution", "UNRESOLVED"); result.put("reasonCode", query.get("reasonCode")); result.put("roleBindings", Collections.emptyList()); return result;
        }
        require(argument.getByteEndExclusive() - argument.getByteStart() <= 65536);
        List<?> nodes = list(query.get("nodes"), 256); Map<String, Map<?, ?>> indexed = new LinkedHashMap<String, Map<?, ?>>();
        for (Object raw : nodes) { Map<?, ?> node = object(raw); indexed.put((String) node.get("nodeId"), node); }
        boolean completeGrammar = true;
        for (Object raw : nodes) {
            Map<?, ?> node = object(raw); BusinessRelationFacts.Source location = source(node.get("source"));
            require(validSource.test(location) && nested(anchor, location));
            String content = text.apply(location); require(content != null && !content.isEmpty());
            int size = content.getBytes(StandardCharsets.UTF_8).length; require(size <= remainingGrammarBytes[0]); remainingGrammarBytes[0] -= size;
            String kind = (String) node.get("kind"); List<?> children = list(node.get("children"), 64);
            if ("OBJECT".equals(kind) || "ARRAY".equals(kind)) {
                require(("OBJECT".equals(kind) ? "ObjectLiteralExpression" : "ArrayLiteralExpression").equals(location.getNodeKind()));
                require(content.charAt(0) == ("OBJECT".equals(kind) ? '{' : '[') && content.charAt(content.length() - 1) == ("OBJECT".equals(kind) ? '}' : ']'));
                byte[] bytes = content.getBytes(StandardCharsets.UTF_8); long previous = location.getByteStart() + 1;
                for (int index = 0; index < children.size(); index++) {
                    BusinessRelationFacts.Source child = source(indexed.get(children.get(index)).get("source")); require(nested(location, child) && child.getByteStart() >= previous);
                    require(trivia(fragment(bytes, previous - location.getByteStart(), child.getByteStart() - location.getByteStart())).equals(index == 0 ? "" : ","));
                    previous = child.getByteEndExclusive();
                }
                String tail = trivia(fragment(bytes, previous - location.getByteStart(), bytes.length - 1)); require(tail.isEmpty() || !children.isEmpty() && ",".equals(tail));
            } else if ("PROPERTY".equals(kind)) {
                require("PropertyAssignment".equals(location.getNodeKind())); BusinessRelationFacts.Source key = source(node.get("keySource"));
                BusinessRelationFacts.Source value = source(indexed.get(children.get(0)).get("source"));
                require(validSource.test(key) && nested(location, key) && nested(location, value)
                        && key.getByteStart().equals(location.getByteStart()) && value.getByteEndExclusive().equals(location.getByteEndExclusive())
                        && key.getByteEndExclusive() <= value.getByteStart());
                String name = (String) node.get("key"), keyText = text.apply(key);
                require(Arrays.asList("Identifier", "StringLiteral").contains(key.getNodeKind())
                        && (name.equals(keyText) || ("'" + name + "'").equals(keyText) || ("\"" + name + "\"").equals(keyText)));
                require(":".equals(trivia(fragment(content.getBytes(StandardCharsets.UTF_8), key.getByteEndExclusive() - location.getByteStart(), value.getByteStart() - location.getByteStart()))));
            } else if ("SPREAD".equals(kind)) {
                require(Arrays.asList("SpreadAssignment", "SpreadElement").contains(location.getNodeKind()) && content.startsWith("..."));
                completeGrammar &= expressionBoundary(content.substring(3));
            } else if ("UNRESOLVED_PROPERTY".equals(kind)) {
                require(Arrays.asList("PropertyAssignment", "ShorthandPropertyAssignment", "MethodDeclaration", "GetAccessor", "SetAccessor").contains(location.getNodeKind()));
                completeGrammar = false;
            } else {
                require(!Arrays.asList("ObjectLiteralExpression", "ArrayLiteralExpression", "PropertyAssignment", "SpreadAssignment", "SpreadElement").contains(location.getNodeKind()));
                if (PATH_FORM.equals(node.get("valueForm"))) {
                    require(Arrays.asList("Identifier", "PropertyAccessExpression").contains(location.getNodeKind()) && PATH.matcher(content).matches());
                    List<String> parts = new ArrayList<String>(); for (String part : content.split("\\.")) parts.add(part.trim());
                    require(parts.equals(node.get("path")));
                } else if ("LITERAL_SOURCE_ONLY".equals(node.get("valueForm"))) {
                    require(Arrays.asList("FirstLiteralToken", "NumericLiteral", "StringLiteral", "TrueKeyword", "FalseKeyword", "NullKeyword").contains(location.getNodeKind()) && LITERAL.matcher(content).matches());
                } else completeGrammar &= expressionBoundary(content);
            }
        }
        require(source(object(nodes.get(0)).get("source")).equals(anchor));
        result.put("resolution", completeGrammar ? "SOURCE_RANGES_LITERAL_BOUNDARIES_AND_SLOT_ORDER_RECHECKED" : "SOURCE_RANGES_ONLY_UNSUPPORTED_EXPRESSION_GRAMMAR");
        result.put("roleBindings", completeGrammar ? slots(nodes) : Collections.emptyList()); return result;
    }

    List<BusinessRelationFacts.Source> sources(Map<String, Object> query) {
        List<BusinessRelationFacts.Source> result = new ArrayList<BusinessRelationFacts.Source>(); result.add(source(query.get("argumentSource")));
        for (Object raw : list(query.get("nodes"), 256)) {
            Map<?, ?> node = object(raw); result.add(source(node.get("source"))); if (node.containsKey("keySource")) result.add(source(node.get("keySource")));
        }
        return result;
    }

    private static boolean expressionBoundary(String value) {
        Deque<Character> delimiters = new ArrayDeque<Character>(); char quote = 0; boolean escaped = false;
        for (int index = 0; index < value.length(); index++) {
            char current = value.charAt(index);
            if (quote != 0) {
                if (escaped) escaped = false; else if (current == '\\') escaped = true; else if (current == quote) quote = 0;
                continue;
            }
            if (current == '\'' || current == '"') { quote = current; continue; }
            if (current == '`' || current == '/') return false;
            if (current == '(' || current == '[' || current == '{') delimiters.push(current);
            else if (current == ')' || current == ']' || current == '}') {
                if (delimiters.isEmpty()) return false; char opening = delimiters.pop();
                if (current == ')' && opening != '(' || current == ']' && opening != '[' || current == '}' && opening != '{') return false;
            } else if (current == ',' && delimiters.isEmpty()) return false;
        }
        return quote == 0 && delimiters.isEmpty();
    }

    private static String trivia(String value) {
        StringBuilder result = new StringBuilder();
        for (int index = 0; index < value.length();) {
            char current = value.charAt(index);
            if (Character.isWhitespace(current) || current == '\uFEFF') { index++; continue; }
            if (current == '/' && index + 1 < value.length() && value.charAt(index + 1) == '/') {
                index += 2; while (index < value.length() && value.charAt(index) != '\r' && value.charAt(index) != '\n') index++;
            } else if (current == '/' && index + 1 < value.length() && value.charAt(index + 1) == '*') {
                int end = value.indexOf("*/", index + 2); require(end >= 0); index = end + 2;
            } else { require(current == ',' || current == ':'); result.append(current); index++; }
        }
        return result.toString();
    }

    private static String fragment(byte[] bytes, long start, long end) {
        require(start >= 0 && end >= start && end <= bytes.length);
        return new String(bytes, (int) start, (int) (end - start), StandardCharsets.UTF_8);
    }
    private BusinessRelationFacts.Source source(Object raw) { return mapper.convertValue(raw, BusinessRelationFacts.Source.class); }
    private static boolean nested(BusinessRelationFacts.Source outer, BusinessRelationFacts.Source inner) {
        return outer.getFile().equals(inner.getFile()) && outer.getSourceSha256().equals(inner.getSourceSha256())
                && inner.getByteStart() >= outer.getByteStart() && inner.getByteEndExclusive() <= outer.getByteEndExclusive();
    }
    private static Map<?, ?> object(Object value) { require(value instanceof Map); return (Map<?, ?>) value; }
    private static List<?> list(Object value, int maximum) { require(value instanceof List && ((List<?>) value).size() <= maximum); return (List<?>) value; }
    private static void keys(Map<?, ?> value, String... names) { require(value.keySet().equals(new HashSet<String>(Arrays.asList(names)))); }
    private static void require(boolean valid) { if (!valid) throw new IllegalArgumentException("NODE_QUERY_CONSTRAINT_INVALID"); }
}
