package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.github.javaparser.*;
import com.github.javaparser.ast.*;
import com.github.javaparser.ast.body.*;
import com.github.javaparser.ast.expr.*;
import com.github.javaparser.ast.stmt.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

final class AuditInterproceduralBindings {
    static final String VERSION = "source-call-value-mapping/1";
    private final ProjectArchiveSession session;
    private final Map<String, Map<?, ?>> nodes = new HashMap<String, Map<?, ?>>();
    private final Set<String> duplicates = new HashSet<String>();
    private final Map<String, FileAst> files = new HashMap<String, FileAst>();
    private final Map<String, MethodAst> methods = new HashMap<String, MethodAst>();
    private final Map<String, AuditCallBinding> bindings = new HashMap<String, AuditCallBinding>();
    private final Map<String, List<String>> locations = new HashMap<String, List<String>>();
    private final Map<Map<?, ?>, Map<Integer, List<Map<?, ?>>>> outgoing = new IdentityHashMap<Map<?, ?>, Map<Integer, List<Map<?, ?>>>>();
    private final Set<String> debts = new TreeSet<String>();
    private long readRemaining = 64L * 1024 * 1024;
    private int astRemaining = 250000;

    AuditInterproceduralBindings(AuditRunContext context, Map<String, Object> facts, ProjectArchiveSession session) {
        this.session = session;
        if (context == null || facts == null || !Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true).equals(facts.get("_snapshotSourceBinding"))
                || !(facts.get("nodes") instanceof List) || ((List<?>) facts.get("nodes")).size() > 50000) {
            debt("GRAPH_UNBOUND_OR_INVALID"); return;
        }
        for (Object value : (List<?>) facts.get("nodes")) {
            if (!(value instanceof Map)) continue;
            Map<?, ?> node = (Map<?, ?>) value;
            for (String key : Arrays.asList(text(node.get("logicalId")), text(node.get("id")))) {
                if (key == null) continue;
                if (nodes.containsKey(key) && nodes.get(key) != node) duplicates.add(key);
                else nodes.put(key, node);
            }
            String reference = text(node.get("logicalId")); if (reference == null) reference = text(node.get("id"));
            if (reference != null) locations.computeIfAbsent(location(text(node.get("file")), text(node.get("name")), positive(node.get("startLine"))), ignored -> new ArrayList<String>()).add(reference);
        }
        if (facts.get("edges") instanceof List && ((List<?>) facts.get("edges")).size() <= 100000) for (Object raw : (List<?>) facts.get("edges")) {
            if (!(raw instanceof Map)) continue;
            Map<?, ?> edge = (Map<?, ?>) raw; Map<?, ?> caller = nodes.get(text(edge.get("callerId")));
            Integer line = positive(edge.get("line"));
            if (caller != null && line != null) outgoing.computeIfAbsent(caller, ignored -> new HashMap<Integer, List<Map<?, ?>>>() )
                    .computeIfAbsent(line, ignored -> new ArrayList<Map<?, ?>>()).add(edge);
        }
    }

    static String identity(String entryKey, Map<?, ?> hop) {
        return "call:" + AuditRunContext.digest(Arrays.asList(VERSION, entryKey, hop.get("callerRef"), hop.get("calleeRef"), hop.get("file"), hop.get("line")));
    }

    List<AuditCallBinding> derive(String entryKey, List<Map<String, Object>> path, Set<String> scopeDebts) {
        List<AuditCallBinding> result = new ArrayList<AuditCallBinding>();
        if (path == null || path.size() > 6) { debt("PATH_LIMIT_OR_INVALID"); scopeDebts.addAll(debts); return result; }
        for (int index = 1; index < path.size(); index++) {
            Map<String, Object> previous = path.get(index - 1), current = path.get(index);
            Map<?, ?> priorTarget = previous == null ? null : nodes.get(text(previous.get("calleeRef")));
            if (priorTarget == null || current == null || priorTarget != nodes.get(text(current.get("callerRef")))) {
                debt("PATH_DISCONNECTED"); scopeDebts.addAll(debts); return result;
            }
        }
        for (Map<String, Object> hop : path) {
            if (hop == null) { debt("HOP_INVALID"); continue; }
            String identity = identity(entryKey, hop);
            if (!bindings.containsKey(identity)) {
                if (bindings.size() >= 512) { debt("BINDING_LIMIT"); break; }
                bindings.put(identity, derive(entryKey, identity, hop));
            }
            AuditCallBinding binding = bindings.get(identity);
            if (binding != null) result.add(binding);
        }
        scopeDebts.addAll(debts);
        if (!path.isEmpty()) scopeDebts.add("BUSINESS_RESOURCE_CALL_MAPPING_NOT_RUNTIME_POLICY_OR_VALUE_EQUALITY_PROOF");
        return result;
    }

    private AuditCallBinding derive(String entryKey, String identity, Map<String, Object> hop) {
        MethodAst caller = method(text(hop.get("callerRef"))), callee = method(text(hop.get("calleeRef")));
        if (caller == null || callee == null || !Objects.equals(hop.get("file"), caller.file.path) || positive(hop.get("line")) == null) {
            debt("METHOD_OR_CALL_LOCATION_UNRESOLVED"); return null;
        }
        List<MethodCallExpr> matching = new ArrayList<MethodCallExpr>();
        for (MethodCallExpr call : caller.calls) {
            if (!caller.step()) break;
            if (call.getBegin().get().line == positive(hop.get("line")) && call.getNameAsString().equals(callee.method.getNameAsString())) matching.add(call);
        }
        if (matching.size() != 1) { debt("CALL_SITE_AMBIGUOUS_OR_MISSING"); return null; }
        MethodCallExpr call = matching.get(0);
        return binding(entryKey, identity, caller, callee, call);
    }

    private AuditCallBinding binding(String entryKey, String identity, MethodAst caller, MethodAst callee, MethodCallExpr call) {
        if (call.getArguments().size() > 16 || call.getArguments().size() != callee.method.getParameters().size()
                || callee.method.getParameters().stream().anyMatch(Parameter::isVarArgs)
                || !declaredTarget(caller, callee, call)) { debt("DECLARED_TARGET_OR_ARITY_UNRESOLVED"); return null; }
        AuditCallBinding binding = new AuditCallBinding(); binding.setBindingId(identity); binding.setEntryKey(entryKey);
        binding.setCaller(caller.target); binding.setCallee(callee.target); binding.setCallSource(caller.file.anchor(call));
        binding.setResolution("AST_RECHECKED_DECLARED_MAPPING"); binding.setDispatchResolution("DECLARED_TARGET_CANDIDATE_NOT_RUNTIME_PROOF");
        for (int index = 0; index < call.getArguments().size(); index++) {
            AuditCallBinding.Argument argument = new AuditCallBinding.Argument(); argument.setIndex(index);
            argument.setParameterSource(callee.file.anchor(callee.method.getParameter(index)));
            argument.setActual(trace(caller, call.getArgument(index))); binding.getArguments().add(argument);
        }
        for (ReturnStmt statement : callee.returns) {
            if (binding.getReturns().size() >= 16) { debt("RETURN_LIMIT"); break; }
            if (statement.getExpression().isPresent()) binding.getReturns().add(trace(callee, statement.getExpression().get()));
        }
        if (!callee.method.getBody().isPresent()) debt("CALLEE_BODY_UNAVAILABLE");
        if (caller.lexical.isLimited() || callee.lexical.isLimited()) debt("DEFINITION_DEPTH_OR_READ_LIMIT");
        if (!binding.valid()) { debt("DERIVED_BINDING_INVALID"); return null; }
        return binding;
    }

    private AuditCallBinding.ValueTrace trace(MethodAst method, Expression use) {
        AuditCallBinding.ValueTrace trace = new AuditCallBinding.ValueTrace(); trace.setSource(method.file.anchor(use));
        List<Node> definitions = method.lexical.definitions(use);
        if (definitions == null || definitions.size() > 64) {
            trace.setResolution("UNRESOLVED"); trace.setReasonCode("LEXICAL_DEFINITION_UNRESOLVED"); debt("VALUE_DEFINITION_UNRESOLVED");
        } else {
            trace.setResolution("AST_RECHECKED_LEXICAL");
            for (Node definition : definitions) trace.getDefinitions().add(method.file.anchor(definition));
        }
        return trace;
    }

    private MethodAst method(String reference) {
        if (reference == null || duplicates.contains(reference)) return null;
        if (methods.containsKey(reference)) return methods.get(reference);
        if (methods.size() >= 256) { debt("METHOD_LIMIT"); return null; }
        methods.put(reference, null);
        Map<?, ?> node = nodes.get(reference);
        if (node == null || !"java".equals(node.get("language")) || !(node.get("sourceBoundary") instanceof Map)) return null;
        Map<?, ?> boundary = (Map<?, ?>) node.get("sourceBoundary");
        String path = text(node.get("file")), name = text(boundary.get("methodName"));
        FileAst file = file(path);
        if (file == null || !file.hash.equals(boundary.get("sourceSha256")) || !Objects.equals(path, boundary.get("file"))) return null;
        Integer first = nonnegative(boundary.get("byteStart")), last = positive(boundary.get("byteEndExclusive"));
        if (first == null || last == null || last <= first) return null;
        MethodDeclaration selected = null;
        for (MethodDeclaration declaration : file.methods) {
            if (!step()) return null;
            BusinessRelationFacts.Source source = file.anchor(declaration);
            if (Objects.equals(name, declaration.getNameAsString()) && Objects.equals(first, source.getByteStart()) && Objects.equals(last, source.getByteEndExclusive())) {
                if (selected != null) return null;
                selected = declaration;
            }
        }
        if (selected == null || !Objects.equals(positive(node.get("startLine")), selected.getBegin().get().line)
                || !reserve(file.path)) return null;
        SourceEvidenceBundle source = session.readEntryMethod(file.path, name, selected.getBegin().get().line, 1);
        if (!"FOUND".equals(source.getResolution()) || !"METHOD_COMPLETE".equals(source.getExtent()) || !file.hash.equals(source.getSourceSha256())
                || !AuditBusinessRelationGraph.range(file.anchor(selected)).equals(source.getResolvedMethodRange())) { debt("METHOD_SOURCE_BOUNDARY_UNRESOLVED"); return null; }
        MethodAst method = new MethodAst(reference, file, selected);
        if (!method.index()) return null;
        methods.put(reference, method); return method;
    }

    MethodAst locate(String file, String name, Integer line) {
        List<String> candidates = locations.getOrDefault(location(file, name, line), Collections.emptyList());
        if (candidates.size() != 1) { debt("METHOD_LOCATION_AMBIGUOUS_OR_MISSING"); return null; }
        return method(candidates.get(0));
    }

    MethodAst locate(AuditCallBinding.MethodTarget target) {
        if (target == null || target.getSource() == null) return null;
        MethodAst method = locate(target.getSource().getFile(), target.getMethodName(), target.getMethodLine());
        return method != null && target.equals(method.target) ? method : null;
    }

    List<AuditCallBinding> candidates(String entryKey, MethodAst caller, MethodCallExpr call, Set<String> scopeDebts) {
        List<AuditCallBinding> result = new ArrayList<AuditCallBinding>(); Set<String> seen = new HashSet<String>();
        for (Map<?, ?> edge : outgoing.getOrDefault(nodes.get(caller.reference), Collections.emptyMap()).getOrDefault(call.getBegin().get().line, Collections.emptyList())) {
            if (!caller.step()) break;
            if (!Objects.equals(edge.get("file"), caller.target.getSource().getFile()) || !Objects.equals(positive(edge.get("line")), call.getBegin().get().line)) continue;
            MethodAst callee = method(text(edge.get("calleeId")));
            if (callee == null || !callee.method.getNameAsString().equals(call.getNameAsString()) || !declaredTarget(caller, callee, call)) continue;
            String identity = "call:" + AuditRunContext.digest(Arrays.asList(VERSION, "exact-source", entryKey, caller.source(call), callee.target));
            if (!seen.add(identity)) continue;
            if (result.size() >= 16 || !bindings.containsKey(identity) && bindings.size() >= 512) { debt("EXACT_CANDIDATE_LIMIT"); break; }
            if (!bindings.containsKey(identity)) bindings.put(identity, binding(entryKey, identity, caller, callee, call));
            AuditCallBinding binding = bindings.get(identity); if (binding != null) result.add(binding);
        }
        scopeDebts.addAll(debts); return result;
    }

    private static String location(String file, String name, Integer line) { return file + "\0" + name + "\0" + line; }

    private boolean declaredTarget(MethodAst caller, MethodAst callee, MethodCallExpr call) {
        if (!call.getScope().isPresent() || call.getScope().get().isThisExpr())
            return (!call.getScope().isPresent() || !call.getScope().get().asThisExpr().getTypeName().isPresent())
                    && caller.target.getDeclaredOwner().equals(callee.target.getDeclaredOwner());
        Expression receiver = call.getScope().get(); String declared = null; boolean staticReceiver = false;
        if (receiver.isObjectCreationExpr()) declared = receiver.asObjectCreationExpr().getType().asString();
        else if (receiver.isFieldAccessExpr() && receiver.asFieldAccessExpr().getScope().isThisExpr()
                && !receiver.asFieldAccessExpr().getScope().asThisExpr().getTypeName().isPresent())
            declared = fieldType(caller, receiver.asFieldAccessExpr().getNameAsString());
        else if (receiver.isNameExpr()) {
            String name = receiver.asNameExpr().getNameAsString();
            for (VariableDeclarator variable : caller.variables) {
                if (!caller.step()) return false;
                if (!name.equals(variable.getNameAsString()) || variable.getBegin().get().compareTo(call.getBegin().get()) >= 0) continue;
                Node scope = variable.getParentNode().orElse(null);
                if (!(scope instanceof VariableDeclarationExpr) || !(scope.getParentNode().orElse(null) instanceof ExpressionStmt)) return false;
                BlockStmt block = variable.findAncestor(BlockStmt.class).orElse(null);
                if (block != null && ancestor(block, call)) declared = variable.getType().asString();
            }
            if (declared == null) for (Parameter parameter : caller.method.getParameters()) if (name.equals(parameter.getNameAsString())) declared = parameter.getType().asString();
            if (declared == null) declared = fieldType(caller, name);
            if (declared == null) { declared = name; staticReceiver = true; }
        } else if (receiver.isFieldAccessExpr()) { declared = receiver.toString(); staticReceiver = true; }
        return declared != null && (!staticReceiver || callee.method.isStatic()) && Objects.equals(resolveType(caller, declared), callee.target.getDeclaredOwner());
    }

    private String fieldType(MethodAst method, String name) {
        String result = null;
        for (FieldDeclaration field : method.owner.getFields()) for (VariableDeclarator variable : field.getVariables()) {
            if (!method.step()) return null;
            if (name.equals(variable.getNameAsString())) { if (result != null) return null; result = variable.getType().asString(); }
        }
        return result;
    }

    private String resolveType(MethodAst caller, String name) {
        if (!name.matches("[\\p{javaJavaIdentifierStart}][\\p{javaJavaIdentifierPart}]*(\\.[\\p{javaJavaIdentifierStart}][\\p{javaJavaIdentifierPart}]*)*")) return null;
        if (name.contains(".")) return name;
        Set<String> imports = new HashSet<String>();
        for (ImportDeclaration declaration : caller.file.unit.getImports()) {
            if (!caller.step()) return null;
            if (!declaration.isStatic() && !declaration.isAsterisk() && declaration.getName().getIdentifier().equals(name)) imports.add(declaration.getNameAsString());
        }
        if (imports.size() > 1) return null;
        if (imports.size() == 1) return imports.iterator().next();
        return caller.file.unit.getPackageDeclaration().map(declaration -> declaration.getNameAsString() + ".").orElse("") + name;
    }

    private FileAst file(String path) {
        if (path == null || !path.endsWith(".java") || path.startsWith("/") || path.contains("\\") || Arrays.asList(path.split("/")).contains("..")) return null;
        if (files.containsKey(path)) return files.get(path);
        if (files.size() >= 64) { debt("FILE_LIMIT"); return null; }
        files.put(path, null);
        long size = session.sourceEntrySize(path);
        if (size <= 0 || size > 1024 * 1024 || !reserve(path)) { debt("FILE_READ_LIMIT"); return null; }
        String source = session.readEntryText(path, size);
        if (source == null || source.length() > 262144 || source.getBytes(StandardCharsets.UTF_8).length != size || source.contains("\\u")) { debt("FILE_ENCODING_OR_SIZE_UNRESOLVED"); return null; }
        ParseResult<CompilationUnit> parsed = new JavaParser(new ParserConfiguration().setLanguageLevel(ParserConfiguration.LanguageLevel.JAVA_17).setTabSize(1))
                .parse(source.startsWith("\uFEFF") ? " " + source.substring(1) : source);
        if (!parsed.isSuccessful() || !parsed.getResult().isPresent()) { debt("FILE_PARSE_UNRESOLVED"); return null; }
        FileAst file = new FileAst(path, source, parsed.getResult().get());
        Deque<Node> pending = new ArrayDeque<Node>(); pending.push(file.unit); int visited = 0;
        while (!pending.isEmpty()) {
            if (++visited > 50000 || !step()) { debt("FILE_AST_LIMIT"); return null; }
            Node node = pending.pop(); if (node instanceof MethodDeclaration) file.methods.add((MethodDeclaration) node); pending.addAll(node.getChildNodes());
        }
        files.put(path, file); return file;
    }

    private boolean reserve(String path) {
        long size = session.sourceEntrySize(path);
        if (size < 0 || size > readRemaining) { debt("SOURCE_READ_LIMIT"); return false; }
        readRemaining -= size; return true;
    }
    private boolean step() { if (astRemaining-- > 0) return true; debt("CUMULATIVE_AST_LIMIT"); return false; }
    private void debt(String reason) { debts.add("BUSINESS_RESOURCE_CALL_MAPPING_" + reason); }
    private static String text(Object value) { return value instanceof String && !((String) value).trim().isEmpty() && ((String) value).length() <= 1024 ? (String) value : null; }
    private static Integer nonnegative(Object value) { return value instanceof Integer && (Integer) value >= 0 ? (Integer) value : value instanceof Long && (Long) value >= 0 && (Long) value <= Integer.MAX_VALUE ? ((Long) value).intValue() : null; }
    private static Integer positive(Object value) { Integer number = nonnegative(value); return number != null && number > 0 ? number : null; }
    private static boolean ancestor(Node parent, Node node) { while (node != null) { if (node == parent) return true; node = node.getParentNode().orElse(null); } return false; }

    final class MethodAst {
        final String reference;
        final FileAst file; final MethodDeclaration method; final TypeDeclaration<?> owner;
        final AuditCallBinding.MethodTarget target = new AuditCallBinding.MethodTarget();
        final List<MethodCallExpr> calls = new ArrayList<MethodCallExpr>(); final List<ReturnStmt> returns = new ArrayList<ReturnStmt>();
        final List<VariableDeclarator> variables = new ArrayList<VariableDeclarator>(); final AuditJavaLexicalBindings lexical;
        final AuditJavaLexicalBindings origins;
        final Map<BusinessRelationFacts.Source, Expression> expressions = new HashMap<BusinessRelationFacts.Source, Expression>();
        int remaining = 20000;
        MethodAst(String reference, FileAst file, MethodDeclaration method) {
            this.reference = reference; this.file = file; this.method = method; this.owner = method.findAncestor(TypeDeclaration.class).get();
            target.setMethodName(method.getNameAsString()); target.setMethodLine(method.getBegin().get().line); target.setSource(file.anchor(method));
            target.setDeclaredOwner(file.unit.getPackageDeclaration().map(declaration -> declaration.getNameAsString() + ".").orElse("") + owner.getNameAsString());
            lexical = new AuditJavaLexicalBindings(method, this::step, (node, source) -> Objects.equals(file.anchor(node), source));
            origins = new AuditJavaLexicalBindings(method, this::step, (node, source) -> Objects.equals(file.anchor(node), source), true);
        }
        BusinessRelationFacts.Source source(Node node) { return file.anchor(node); }
        boolean step() { if (remaining-- > 0 && AuditInterproceduralBindings.this.step()) return true; debt("METHOD_AST_LIMIT"); return false; }
        boolean index() {
            if (!(owner.getParentNode().orElse(null) instanceof CompilationUnit) || method.getParentNode().orElse(null) != owner) { debt("NESTED_OWNER_UNRESOLVED"); return false; }
            Deque<Node> pending = new ArrayDeque<Node>(); pending.push(method);
            while (!pending.isEmpty()) {
                if (!step()) return false;
                Node node = pending.pop();
                if (node != method && (node instanceof LambdaExpr || node instanceof TypeDeclaration || node instanceof MethodDeclaration)) continue;
                if (node instanceof ObjectCreationExpr && ((ObjectCreationExpr) node).getAnonymousClassBody().isPresent()) {
                    ObjectCreationExpr creation = (ObjectCreationExpr) node; pending.addAll(creation.getArguments()); if (creation.getScope().isPresent()) pending.push(creation.getScope().get()); continue;
                }
                if (node instanceof MethodCallExpr) calls.add((MethodCallExpr) node);
                if (node instanceof Expression) expressions.put(source(node), (Expression) node);
                if (node instanceof ReturnStmt) returns.add((ReturnStmt) node);
                if (node instanceof VariableDeclarator) variables.add((VariableDeclarator) node);
                pending.addAll(node.getChildNodes());
            }
            variables.sort(Comparator.comparing(variable -> variable.getBegin().get()));
            return true;
        }
    }

    private static final class FileAst {
        final String path; final String source; final String hash; final CompilationUnit unit;
        final List<MethodDeclaration> methods = new ArrayList<MethodDeclaration>(); final int[] starts; final int[] bytes;
        FileAst(String path, String source, CompilationUnit unit) {
            this.path = path; this.source = source; this.unit = unit; this.hash = SourceEvidenceBundle.sha256(source.getBytes(StandardCharsets.UTF_8));
            List<Integer> lines = new ArrayList<Integer>(); lines.add(0); bytes = new int[source.length() + 1]; int offset = 0;
            for (int index = 0; index < source.length();) {
                int point = source.codePointAt(index), count = Character.charCount(point); bytes[index] = offset;
                if (count == 2) bytes[index + 1] = -1;
                offset += new String(Character.toChars(point)).getBytes(StandardCharsets.UTF_8).length; index += count; bytes[index] = offset;
            }
            for (int index = 0; index < source.length(); index++) {
                char value = source.charAt(index);
                if (value == '\r') { if (index + 1 < source.length() && source.charAt(index + 1) == '\n') index++; lines.add(index + 1); }
                else if (value == '\n') lines.add(index + 1);
            }
            starts = lines.stream().mapToInt(Integer::intValue).toArray();
        }
        BusinessRelationFacts.Source anchor(Node node) {
            Range range = node.getRange().get(); BusinessRelationFacts.Source anchor = new BusinessRelationFacts.Source();
            anchor.setFile(path); anchor.setSourceSha256(hash); anchor.setByteStart(bytes[starts[range.begin.line - 1] + range.begin.column - 1]);
            anchor.setByteEndExclusive(bytes[starts[range.end.line - 1] + range.end.column]); anchor.setLine(range.begin.line); anchor.setColumn(range.begin.column);
            anchor.setEndLine(range.end.line); anchor.setEndColumnExclusive(range.end.column + 1); anchor.setNodeKind(node.getClass().getSimpleName()); return anchor;
        }
    }
}
