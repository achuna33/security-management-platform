package com.codeaudit.code_audit_backend.audit.ai.evidence;

import java.nio.charset.StandardCharsets;
import java.util.*;

final class AuditNodeLexicalRecheck {
    static final String VERSION = "node-finite-lexical-recheck/1";
    static final String VERIFIED = "FINITE_LEXICAL_CANDIDATE_DEFINITIONS_RECHECKED";
    private static final Set<String> RESERVED = new HashSet<String>(Arrays.asList("var", "function", "class", "for", "while", "do", "switch", "try", "catch", "finally", "with", "yield", "new", "delete", "typeof", "void", "instanceof", "in", "of", "eval", "arguments", "this", "super", "import", "export", "async", "let", "const", "return", "throw", "if", "else", "break", "continue", "debugger"));
    private static final Map<String, Integer> PRECEDENCE = new HashMap<String, Integer>();
    static {
        for (String operator : Arrays.asList("=", "+=", "-=", "*=", "%=")) PRECEDENCE.put(operator, 1);
        PRECEDENCE.put("??", 3); PRECEDENCE.put("||", 3); PRECEDENCE.put("&&", 4);
        for (String operator : Arrays.asList("==", "!=", "===", "!==")) PRECEDENCE.put(operator, 5);
        for (String operator : Arrays.asList("<", ">", "<=", ">=")) PRECEDENCE.put(operator, 6);
        PRECEDENCE.put("+", 7); PRECEDENCE.put("-", 7); PRECEDENCE.put("*", 8); PRECEDENCE.put("%", 8);
    }
    private final String text;
    private final List<Token> tokens = new ArrayList<Token>();
    private final Map<String, Event> expected = new LinkedHashMap<String, Event>();
    private final Map<Integer, Integer> byteToCharacter = new HashMap<Integer, Integer>();
    private int cursor;
    private int depth;
    private int events;
    private Map<Binding, Set<String>> state = new IdentityHashMap<Binding, Set<String>>();

    private AuditNodeLexicalRecheck(String text, int byteBase) {
        this.text = text;
        int bytePosition = 0;
        for (int index = 0; index < text.length();) {
            byteToCharacter.put(byteBase + bytePosition, index);
            int codePoint = text.codePointAt(index); int width = Character.charCount(codePoint);
            bytePosition += text.substring(index, index + width).getBytes(StandardCharsets.UTF_8).length; index += width;
        }
        byteToCharacter.put(byteBase + bytePosition, text.length());
        tokenize();
    }

    static Map<String, Object> check(Map<String, Object> graph, String handler, int[] remainingBytes) {
        Map<String, Object> result = new TreeMap<String, Object>(); result.put("schemaVersion", VERSION);
        result.put("resolution", "NOT_RECHECKED"); result.put("reasonCode", "VALUE_GRAPH_UNRESOLVED");
        if ("UNRESOLVED".equals(graph.get("resolution"))) return result;
        if (handler == null) throw new IllegalArgumentException("NODE_LEXICAL_SOURCE_MISSING");
        int bytes = handler.getBytes(StandardCharsets.UTF_8).length;
        if (bytes > 65536 || bytes > remainingBytes[0]) { result.put("reasonCode", "LEXICAL_SOURCE_BUDGET"); return result; }
        remainingBytes[0] -= bytes;
        try {
            Map<?, ?> location = object(graph.get("handlerSource"));
            AuditNodeLexicalRecheck parser = new AuditNodeLexicalRecheck(handler, ((Number) location.get("byteStart")).intValue());
            parser.handler();
            parser.compare(graph);
            result.put("resolution", VERIFIED); result.put("reasonCode", null);
        } catch (Unsupported unsupported) { result.put("reasonCode", unsupported.getMessage()); }
        return result;
    }

    static List<String> sourcePath(String source) {
        if (source == null || source.length() > 65536) return null;
        try {
            AuditNodeLexicalRecheck parser = new AuditNodeLexicalRecheck(source, 0); List<String> result = new ArrayList<String>();
            while (true) {
                Token part = parser.take();
                if (!part.identifier() || part.text.length() > 128 || result.size() >= 8) return null;
                result.add(part.text);
                if (parser.at("<END>")) return result;
                if (!parser.accept(".")) return null;
            }
        } catch (Unsupported unsupported) { return null; }
    }

    private void tokenize() {
        int position = 0;
        while (position < text.length()) {
            char current = text.charAt(position);
            if (Character.isWhitespace(current)) { position++; continue; }
            if (text.startsWith("//", position)) { while (position < text.length() && !lineTerminator(text.charAt(position))) position++; continue; }
            if (text.startsWith("/*", position)) { int end = text.indexOf("*/", position + 2); unsupported(end < 0, "LEXICAL_UNTERMINATED_COMMENT"); position = end + 2; continue; }
            int begin = position;
            if (identifierStart(current)) { while (position < text.length() && identifierPart(text.charAt(position))) position++; }
            else if (current == '\'' || current == '"') {
                char quote = current; position++; boolean closed = false;
                while (position < text.length()) {
                    char part = text.charAt(position++);
                    unsupported(lineTerminator(part), "LEXICAL_STRING_LINE_UNSUPPORTED");
                    if (part == '\\') { unsupported(position >= text.length() || lineTerminator(text.charAt(position)), "LEXICAL_STRING_UNTERMINATED"); position++; }
                    else if (part == quote) { closed = true; break; }
                }
                unsupported(!closed, "LEXICAL_STRING_UNTERMINATED");
            } else if (current >= '0' && current <= '9') {
                while (position < text.length() && text.charAt(position) >= '0' && text.charAt(position) <= '9') position++;
                if (position < text.length() && text.charAt(position) == '.' && position + 1 < text.length() && Character.isDigit(text.charAt(position + 1))) {
                    position++; while (position < text.length() && text.charAt(position) >= '0' && text.charAt(position) <= '9') position++;
                }
                unsupported(position < text.length() && identifierPart(text.charAt(position)), "LEXICAL_NUMERIC_FORM_UNSUPPORTED");
            } else {
                unsupported(current == '`' || current == '/' || current == '\\' || current > 127, "LEXICAL_TOKEN_UNSUPPORTED");
                String operator = null;
                for (String candidate : Arrays.asList("&&=", "||=", "??=", "===", "!==", "...", "=>", "?.", "**", "++", "--", "&&", "||", "??", "==", "!=", "<=", ">=", "+=", "-=", "*=", "%=")) {
                    if (text.startsWith(candidate, position)) { operator = candidate; break; }
                }
                if (operator == null) {
                    unsupported("{}()[],;:.?=+-*%!<>".indexOf(current) < 0, "LEXICAL_PUNCTUATION_UNSUPPORTED"); position++;
                } else {
                    unsupported(Arrays.asList("&&=", "||=", "??=", "=>", "?.", "**").contains(operator), "LEXICAL_OPERATOR_UNSUPPORTED"); position += operator.length();
                }
            }
            unsupported(tokens.size() >= 8192, "LEXICAL_TOKEN_LIMIT"); tokens.add(new Token(text.substring(begin, position), begin, position));
        }
        tokens.add(new Token("<END>", text.length(), text.length()));
    }

    private void handler() {
        if (at("async")) take();
        requireToken("function");
        if (!at("(")) identifier();
        requireToken("("); Scope parameters = new Scope(null); List<Binding> bindings = new ArrayList<Binding>();
        if (!at(")")) {
            do {
                Token name = identifier(); Binding binding = parameters.bind(name); bindings.add(binding);
                unsupported(!at(",") && !at(")"), "LEXICAL_PARAMETER_FORM_UNSUPPORTED");
            } while (accept(","));
        }
        requireToken(")"); Statement body = block(parameters); requireToken("<END>");
        for (Binding binding : bindings) {
            Event event = event("PARAMETER", binding.name.start, binding.name.end, binding, Collections.<String>emptySet(), Collections.<String>emptyList());
            state.put(binding, singleton(event.key));
        }
        execute(body);
    }

    private Statement block(Scope parent) {
        enter();
        try {
            requireToken("{"); Scope scope = new Scope(parent); Statement block = new Statement("BLOCK", scope); block.statements = new ArrayList<Statement>();
            while (!at("}")) { unsupported(at("<END>"), "LEXICAL_BLOCK_UNTERMINATED"); block.statements.add(statement(scope)); }
            requireToken("}"); return block;
        } finally { depth--; }
    }

    private Statement statement(Scope scope) {
        enter();
        try {
            if (at("{")) return block(scope);
            if (accept(";")) return new Statement("EMPTY", scope);
            if (accept("if")) {
                Statement result = new Statement("IF", scope); requireToken("("); result.expression = expression(1); requireToken(")");
                result.first = statement(scope); if (accept("else")) result.second = statement(scope); return result;
            }
            if (at("let") || at("const")) {
                take(); Statement result = new Statement("VARIABLES", scope); result.declarations = new ArrayList<Declaration>();
                do {
                    Token name = identifier(); Binding binding = scope.bind(name); Expr initializer = accept("=") ? expression(1) : null;
                    result.declarations.add(new Declaration(binding, initializer, name.start, initializer == null ? name.end : initializer.end));
                } while (accept(","));
                endStatement(); return result;
            }
            if (at("return") || at("throw")) {
                Token keyword = take(); Statement result = new Statement("EXPRESSION", scope);
                if (!at(";") && !at("}")) {
                    unsupported(lineBreak(keyword.end, peek().start), "LEXICAL_ASI_UNSUPPORTED"); result.expression = expression(1);
                }
                endStatement(); return result;
            }
            unsupported(RESERVED.contains(peek().text), "LEXICAL_STATEMENT_UNSUPPORTED");
            Statement result = new Statement("EXPRESSION", scope); result.expression = expression(1); endStatement(); return result;
        } finally { depth--; }
    }

    private Expr expression(int minimum) {
        enter();
        try {
            Expr left = prefix();
            while (true) {
                if (at("?") && minimum <= 2) {
                    take(); Expr whenTrue = expression(1); requireToken(":"); Expr whenFalse = expression(1);
                    left = new Expr("CONDITIONAL", left.start, whenFalse.end, Arrays.asList(left, whenTrue, whenFalse)); continue;
                }
                Integer precedence = PRECEDENCE.get(peek().text);
                if (precedence == null || precedence < minimum) break;
                String operator = take().text; Expr right = expression(precedence == 1 ? precedence : precedence + 1);
                Expr next = new Expr(precedence == 1 ? "ASSIGN" : Arrays.asList("&&", "||", "??").contains(operator) ? "LOGICAL" : "BINARY", left.start, right.end, Arrays.asList(left, right));
                next.operator = operator; left = next;
            }
            return left;
        } finally { depth--; }
    }

    private Expr prefix() {
        Token begin = peek(); Expr result;
        if (Arrays.asList("!", "+", "-", "await", "++", "--").contains(begin.text)) {
            take(); Expr operand = expression(9); result = new Expr(Arrays.asList("++", "--").contains(begin.text) ? "INCREMENT" : "UNARY", begin.start, operand.end, Collections.singletonList(operand));
            result.operator = begin.text; return result;
        }
        if (accept("(")) {
            Expr inner = expression(1); Token end = requireToken(")"); result = new Expr("PAREN", begin.start, end.end, Collections.singletonList(inner));
        } else if (accept("{")) {
            List<Expr> children = new ArrayList<Expr>();
            while (!at("}")) {
                if (accept("...")) { Token spread = tokens.get(cursor - 1); Expr value = expression(1); children.add(new Expr("SPREAD", spread.start, value.end, Collections.singletonList(value))); }
                else {
                    Token name = take(); unsupported(!name.identifier() && !name.quoted() && !name.numeric(), "LEXICAL_OBJECT_MEMBER_UNSUPPORTED");
                    if (accept(":")) children.add(expression(1));
                    else { unsupported(!name.identifier() || RESERVED.contains(name.text), "LEXICAL_OBJECT_SHORTHAND_UNSUPPORTED"); children.add(Expr.name(name)); }
                }
                if (!accept(",")) break;
            }
            Token end = requireToken("}"); result = new Expr("OBJECT", begin.start, end.end, children);
        } else if (accept("[")) {
            List<Expr> children = new ArrayList<Expr>();
            while (!at("]")) {
                unsupported(at(","), "LEXICAL_ARRAY_HOLE_UNSUPPORTED");
                if (accept("...")) { Token spread = tokens.get(cursor - 1); Expr value = expression(1); children.add(new Expr("SPREAD", spread.start, value.end, Collections.singletonList(value))); }
                else children.add(expression(1));
                if (!accept(",")) break;
            }
            Token end = requireToken("]"); result = new Expr("ARRAY", begin.start, end.end, children);
        } else if (begin.quoted() || begin.numeric() || Arrays.asList("true", "false", "null").contains(begin.text)) {
            take(); result = new Expr("LITERAL", begin.start, begin.end, Collections.<Expr>emptyList());
        } else result = Expr.name(identifier());
        while (true) {
            if (accept(".")) {
                unsupported(path(result) == null || path(result).size() >= 8, "LEXICAL_NON_SIMPLE_PROPERTY_UNSUPPORTED");
                Token name = take(); unsupported(!name.identifier(), "LEXICAL_PROPERTY_UNSUPPORTED");
                unsupported(name.text.length() > 128, "LEXICAL_PROPERTY_FORM_UNSUPPORTED");
                Expr member = new Expr("MEMBER", result.start, name.end, Collections.singletonList(result)); member.operator = name.text; result = member;
            } else if (accept("[")) {
                Expr index = expression(1); Token end = requireToken("]"); result = new Expr("INDEX", result.start, end.end, Arrays.asList(result, index));
            } else if (accept("(")) {
                List<Expr> arguments = new ArrayList<Expr>(); arguments.add(result);
                while (!at(")")) {
                    unsupported(at("..."), "LEXICAL_CALL_SPREAD_UNSUPPORTED"); arguments.add(expression(1)); if (!accept(",")) break;
                }
                Token end = requireToken(")"); result = new Expr("CALL", result.start, end.end, arguments);
            } else if (at("++") || at("--")) {
                Token operator = take(); unsupported(lineBreak(result.end, operator.start), "LEXICAL_ASI_UNSUPPORTED");
                Expr increment = new Expr("INCREMENT", result.start, operator.end, Collections.singletonList(result)); increment.operator = operator.text; result = increment;
            } else break;
        }
        return result;
    }

    private void execute(Statement statement) {
        if ("BLOCK".equals(statement.kind)) for (Statement child : statement.statements) execute(child);
        else if ("VARIABLES".equals(statement.kind)) {
            for (Declaration declaration : statement.declarations) {
                String input = declaration.initializer == null ? null : evaluate(declaration.initializer, statement.scope);
                Event event = event("DECLARATION", declaration.start, declaration.end, declaration.binding,
                        input == null ? Collections.<String>emptySet() : singleton(input), Collections.<String>emptyList());
                state.put(declaration.binding, singleton(event.key));
            }
        } else if ("IF".equals(statement.kind)) {
            evaluate(statement.expression, statement.scope); Map<Binding, Set<String>> before = copy(state);
            execute(statement.first); Map<Binding, Set<String>> first = copy(state); state = before;
            if (statement.second != null) execute(statement.second); state = merge(first, state);
        } else if (statement.expression != null) evaluate(statement.expression, statement.scope);
    }

    private String evaluate(Expr expression, Scope scope) {
        enter();
        try { return evaluateInner(expression, scope); } finally { depth--; }
    }

    private String evaluateInner(Expr expression, Scope scope) {
        List<String> path = path(expression);
        if (path != null) {
            Binding binding = scope.lookup(path.get(0)); Set<String> inputs = binding == null || !state.containsKey(binding) ? Collections.<String>emptySet() : state.get(binding);
            return event("READ", expression.start, expression.end, binding, inputs, path).key;
        }
        if ("ASSIGN".equals(expression.kind)) {
            Expr target = expression.children.get(0), value = expression.children.get(1);
            unsupported(!Arrays.asList("NAME", "MEMBER", "INDEX").contains(target.kind), "LEXICAL_ASSIGN_TARGET_UNSUPPORTED");
            if (!"NAME".equals(target.kind)) evaluate(target, scope);
            String input = evaluate(value, scope); Binding binding = "NAME".equals(target.kind) ? scope.lookup(target.operator) : null;
            if (binding != null) {
                Event event = event("ASSIGNMENT", expression.start, expression.end, binding, "=".equals(expression.operator) ? singleton(input) : Collections.<String>emptySet(), Collections.<String>emptyList());
                state.put(binding, singleton(event.key)); return event.key;
            }
        } else if ("INCREMENT".equals(expression.kind) && "NAME".equals(expression.children.get(0).kind)) {
            Binding binding = scope.lookup(expression.children.get(0).operator);
            if (binding != null) {
                Event event = event("ASSIGNMENT", expression.start, expression.end, binding, Collections.<String>emptySet(), Collections.<String>emptyList());
                state.put(binding, singleton(event.key)); return event.key;
            }
            evaluate(expression.children.get(0), scope);
        } else if ("LOGICAL".equals(expression.kind) || "CONDITIONAL".equals(expression.kind)) {
            evaluate(expression.children.get(0), scope); Map<Binding, Set<String>> before = copy(state);
            evaluate(expression.children.get(1), scope);
            if ("CONDITIONAL".equals(expression.kind)) {
                Map<Binding, Set<String>> first = copy(state); state = before; evaluate(expression.children.get(2), scope); state = merge(first, state);
            } else state = merge(before, state);
        } else for (Expr child : expression.children) evaluate(child, scope);
        return key("EXPRESSION", expression.start, expression.end);
    }

    private List<String> path(Expr expression) {
        if ("NAME".equals(expression.kind)) return new ArrayList<String>(Collections.singletonList(expression.operator));
        if (!"MEMBER".equals(expression.kind)) return null;
        List<String> parent = path(expression.children.get(0));
        if (parent == null || parent.size() >= 8) return null;
        parent.add(expression.operator); return parent;
    }

    private Event event(String kind, int start, int end, Binding binding, Set<String> inputs, List<String> path) {
        unsupported(++events > 256, "LEXICAL_EVENT_LIMIT"); Event event = new Event(kind, start, end, binding, inputs, path);
        unsupported(expected.put(event.key, event) != null, "LEXICAL_DUPLICATE_EVENT"); return event;
    }

    private void compare(Map<String, Object> graph) {
        Map<String, Map<?, ?>> byId = new LinkedHashMap<String, Map<?, ?>>(); Set<String> actual = new HashSet<String>();
        for (Object item : list(graph.get("nodes"))) { Map<?, ?> node = object(item); byId.put((String) node.get("nodeId"), node); }
        for (Map<?, ?> node : byId.values()) {
            String kind = (String) node.get("kind"); if ("EXPRESSION".equals(kind)) continue;
            Map<?, ?> location = object(node.get("source")); String identity = sourceKey(kind, location); Event event = expected.get(identity);
            mismatch(event == null || !actual.add(identity));
            if (event.binding == null) mismatch(node.get("symbolRef") != null || node.get("declarationSource") != null || node.get("name") != null);
            else {
                Map<?, ?> declaration = object(node.get("declarationSource"));
                mismatch(!event.binding.name.text.equals(node.get("name")) || !Objects.equals(event.binding.name.start, character(declaration.get("byteStart")))
                        || !Objects.equals(event.binding.name.end, character(declaration.get("byteEndExclusive")))
                        || !("s" + declaration.get("byteStart")).equals(node.get("symbolRef")));
            }
            mismatch(!event.path.equals(node.get("path")));
            Set<String> inputs = new LinkedHashSet<String>();
            for (Object reference : list(node.get("inputRefs"))) {
                Map<?, ?> input = byId.get(reference); mismatch(input == null); inputs.add(sourceKey((String) input.get("kind"), object(input.get("source"))));
            }
            mismatch(!event.inputs.equals(inputs));
        }
        mismatch(!actual.equals(expected.keySet()));
    }

    private String sourceKey(String kind, Map<?, ?> source) {
        Integer start = character(source.get("byteStart")), end = character(source.get("byteEndExclusive")); mismatch(start == null || end == null); return key(kind, start, end);
    }
    private Integer character(Object number) { return number instanceof Number ? byteToCharacter.get(((Number) number).intValue()) : null; }
    private void endStatement() { if (!accept(";")) unsupported(!at("}"), "LEXICAL_ASI_UNSUPPORTED"); }
    private boolean lineBreak(int begin, int end) { for (int index = begin; index < end; index++) if (lineTerminator(text.charAt(index))) return true; return false; }
    private static boolean lineTerminator(char value) { return value == '\r' || value == '\n' || value == '\u2028' || value == '\u2029'; }
    private void enter() { unsupported(++depth > 64, "LEXICAL_DEPTH_LIMIT"); }
    private Token identifier() { Token token = take(); unsupported(!token.identifier() || RESERVED.contains(token.text) || token.text.length() > 128, "LEXICAL_IDENTIFIER_UNSUPPORTED"); return token; }
    private boolean at(String value) { return value.equals(peek().text); }
    private Token peek() { return tokens.get(Math.min(cursor, tokens.size() - 1)); }
    private Token take() { Token token = peek(); cursor++; return token; }
    private boolean accept(String value) { if (!at(value)) return false; take(); return true; }
    private Token requireToken(String value) { unsupported(!at(value), "LEXICAL_GRAMMAR_UNSUPPORTED"); return take(); }
    private static String key(String kind, int start, int end) { return kind + ":" + start + ":" + end; }
    private static boolean identifierStart(char value) { return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' || value == '_' || value == '$'; }
    private static boolean identifierPart(char value) { return identifierStart(value) || value >= '0' && value <= '9'; }
    private static Set<String> singleton(String value) { return new LinkedHashSet<String>(Collections.singletonList(value)); }
    private static Map<Binding, Set<String>> copy(Map<Binding, Set<String>> values) {
        Map<Binding, Set<String>> result = new IdentityHashMap<Binding, Set<String>>(); for (Map.Entry<Binding, Set<String>> entry : values.entrySet()) result.put(entry.getKey(), new LinkedHashSet<String>(entry.getValue())); return result;
    }
    private static Map<Binding, Set<String>> merge(Map<Binding, Set<String>> first, Map<Binding, Set<String>> second) {
        Map<Binding, Set<String>> result = new IdentityHashMap<Binding, Set<String>>(); Set<Binding> all = Collections.newSetFromMap(new IdentityHashMap<Binding, Boolean>()); all.addAll(first.keySet()); all.addAll(second.keySet());
        for (Binding binding : all) {
            Set<String> left = first.get(binding), right = second.get(binding); Set<String> merged = new LinkedHashSet<String>();
            if (left != null && !left.isEmpty() && right != null && !right.isEmpty()) { merged.addAll(left); merged.addAll(right); } result.put(binding, merged);
        }
        return result;
    }
    private static Map<?, ?> object(Object value) { mismatch(!(value instanceof Map)); return (Map<?, ?>) value; }
    private static List<?> list(Object value) { mismatch(!(value instanceof List)); return (List<?>) value; }
    private static void unsupported(boolean condition, String reason) { if (condition) throw new Unsupported(reason); }
    private static void mismatch(boolean condition) { if (condition) throw new IllegalArgumentException("NODE_LEXICAL_RELATION_MISMATCH"); }
    private static final class Unsupported extends RuntimeException { Unsupported(String message) { super(message); } }
    private static final class Token {
        final String text; final int start; final int end;
        Token(String text, int start, int end) { this.text = text; this.start = start; this.end = end; }
        boolean identifier() { if (text.isEmpty() || !identifierStart(text.charAt(0))) return false; for (int index = 1; index < text.length(); index++) if (!identifierPart(text.charAt(index))) return false; return true; }
        boolean quoted() { return text.startsWith("'") || text.startsWith("\""); }
        boolean numeric() { return text.matches("[0-9]+(?:\\.[0-9]+)?"); }
    }
    private static final class Binding { final Token name; Binding(Token name) { this.name = name; } }
    private static final class Scope {
        final Scope parent; final Map<String, Binding> bindings = new LinkedHashMap<String, Binding>();
        Scope(Scope parent) { this.parent = parent; }
        Binding bind(Token name) { unsupported(bindings.size() >= 256 || bindings.containsKey(name.text), "LEXICAL_BINDING_UNSUPPORTED"); Binding binding = new Binding(name); bindings.put(name.text, binding); return binding; }
        Binding lookup(String name) { for (Scope current = this; current != null; current = current.parent) if (current.bindings.containsKey(name)) return current.bindings.get(name); return null; }
    }
    private static final class Expr {
        final String kind; final int start; final int end; final List<Expr> children; String operator;
        Expr(String kind, int start, int end, List<Expr> children) { this.kind = kind; this.start = start; this.end = end; this.children = children; }
        static Expr name(Token name) { Expr result = new Expr("NAME", name.start, name.end, Collections.<Expr>emptyList()); result.operator = name.text; return result; }
    }
    private static final class Statement {
        final String kind; final Scope scope; Expr expression; List<Statement> statements; List<Declaration> declarations; Statement first; Statement second;
        Statement(String kind, Scope scope) { this.kind = kind; this.scope = scope; }
    }
    private static final class Declaration {
        final Binding binding; final Expr initializer; final int start; final int end;
        Declaration(Binding binding, Expr initializer, int start, int end) { this.binding = binding; this.initializer = initializer; this.start = start; this.end = end; }
    }
    private static final class Event {
        final String key; final Binding binding; final Set<String> inputs; final List<String> path;
        Event(String kind, int start, int end, Binding binding, Set<String> inputs, List<String> path) { this.key = key(kind, start, end); this.binding = binding; this.inputs = new LinkedHashSet<String>(inputs); this.path = path; }
    }
}
