package com.codeaudit.javaanalysisworker.analysis;

import com.github.javaparser.JavaParser;
import com.github.javaparser.ParseResult;
import com.github.javaparser.ParserConfiguration;
import com.github.javaparser.Position;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.CallableDeclaration;
import com.github.javaparser.ast.body.FieldDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.body.TypeDeclaration;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.LambdaExpr;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.MethodReferenceExpr;
import com.github.javaparser.ast.expr.ObjectCreationExpr;
import com.github.javaparser.ast.stmt.BlockStmt;
import com.github.javaparser.ast.stmt.CatchClause;
import com.github.javaparser.ast.stmt.ForEachStmt;
import com.github.javaparser.ast.stmt.ForStmt;
import com.github.javaparser.ast.stmt.TryStmt;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.stream.Collectors;

final class JavaSourceCallGraphExporter {
    static final String VERSION = "java-source-call-graph/1";
    private static final int MAX_NODES = 50000;
    private static final int MAX_EDGES = 100000;
    private static final int MAX_CANDIDATES = 32;
    private static final long MAX_SOURCE_BYTES = 32L * 1024 * 1024;
    private static final int MAX_SOURCE_FILES = 512;
    private final List<Map<String, Object>> nodes = new ArrayList<>();
    private final List<Map<String, Object>> edges = new ArrayList<>();
    private final TreeSet<String> debts = new TreeSet<>();
    private final Map<String, List<TypeInfo>> types = new HashMap<>();
    private final List<MethodInfo> methods = new ArrayList<>();
    private int omittedDebts;
    private int callSites;
    private int resolutionSteps;

    Map<String, Object> export(ArtifactExtractionResult extraction, CancellationSignal signal) throws IOException {
        checkCancelled(signal);
        JavaParser parser = new JavaParser(new ParserConfiguration()
                .setLanguageLevel(ParserConfiguration.LanguageLevel.JAVA_17).setTabSize(1));
        List<TextArtifact> artifacts = new ArrayList<>(extraction.getTextArtifacts());
        artifacts.sort(Comparator.comparing(TextArtifact::getPath));
        long sourceBytes = 0;
        int sourceFiles = 0;
        for (TextArtifact artifact : artifacts) {
            checkCancelled(signal);
            if (!artifact.getPath().endsWith(".java")) continue;
            byte[] bytes = artifact.getSourceBytes();
            if (bytes == null || !artifact.isSourceComplete()) {
                debt("SOURCE_BYTES_UNAVAILABLE_OR_PARTIAL:" + artifact.getPath()); continue;
            }
            sourceBytes += bytes.length;
            if (++sourceFiles > MAX_SOURCE_FILES || sourceBytes > MAX_SOURCE_BYTES) {
                debt("SOURCE_INDEX_LIMIT"); break;
            }
            String source;
            try {
                source = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
            } catch (CharacterCodingException invalid) {
                debt("SOURCE_ENCODING_INVALID:" + artifact.getPath()); continue;
            }
            if (source.indexOf("\\u") >= 0) {
                debt("SOURCE_UNICODE_ESCAPE_UNSUPPORTED:" + artifact.getPath()); continue;
            }
            String parserSource = source.startsWith("\uFEFF") ? " " + source.substring(1) : source;
            ParseResult<CompilationUnit> parsed = parser.parse(parserSource);
            if (!parsed.isSuccessful() || !parsed.getResult().isPresent()) {
                debt("SOURCE_PARSE_FAILED:" + artifact.getPath()); continue;
            }
            SourceInfo file = new SourceInfo(artifact.getPath(), source, bytes, parsed.getResult().get());
            index(file, signal);
        }
        if (extraction.isScanTruncated()) debt("ARTIFACT_SCAN_TRUNCATED");
        for (Map<String, Object> warning : extraction.getWarnings()) {
            Object code = warning.get("code");
            if (code instanceof String && ((String) code).matches("[A-Z0-9_]{1,128}"))
                debt("ARTIFACT_EXTRACTION_WARNING:" + code);
            else debt("ARTIFACT_EXTRACTION_WARNING_UNCLASSIFIED");
        }
        if (extraction.getClassFileCount() > 0) debt("BYTECODE_DECLARATIONS_NOT_SOURCE_INDEXED");
        if (extraction.getNestedArchiveCount() > 0) debt("NESTED_ARCHIVE_SOURCE_UNINDEXED");
        if (nodes.isEmpty()) debt("JAVA_SOURCE_DECLARATIONS_UNAVAILABLE");
        for (MethodInfo method : methods) {
            checkCancelled(signal);
            if (callSites >= MAX_EDGES || resolutionSteps >= 1000000 || edges.size() >= MAX_EDGES) {
                debt("SOURCE_CALL_RESOLUTION_LIMIT"); break;
            }
            exportCalls(method, signal);
        }
        if (!edges.isEmpty()) debt("ARGUMENT_TYPES_AND_ACCESSIBILITY_UNRESOLVED");
        if (omittedDebts > 0) debts.add("GRAPH_DEBT_LIMIT:" + omittedDebts);
        Map<String, Object> graph = new LinkedHashMap<>();
        graph.put("schemaVersion", VERSION);
        graph.put("language", "java");
        graph.put("completeness", "PARTIAL");
        graph.put("resolutionPolicy", "LEXICAL_SOURCE_CANDIDATES_NOT_EXECUTION_PROOF");
        graph.put("nodes", nodes);
        graph.put("edges", edges);
        graph.put("discoveryDebtVersion", VERSION);
        graph.put("discoveryDebts", new ArrayList<>(debts));
        return graph;
    }

    private void index(SourceInfo file, CancellationSignal signal) throws IOException {
        Map<TypeDeclaration<?>, TypeInfo> localTypes = new IdentityHashMap<>();
        for (TypeDeclaration<?> declaration : file.unit.findAll(TypeDeclaration.class)) {
            checkCancelled(signal);
            if (!(declaration.getParentNode().orElse(null) instanceof CompilationUnit)
                    && !(declaration.getParentNode().orElse(null) instanceof TypeDeclaration)) {
                debt("LOCAL_OR_ANONYMOUS_TYPE_UNINDEXED:" + file.path + ":" + line(declaration)); continue;
            }
            List<String> names = new ArrayList<>();
            Node parent = declaration;
            while (parent instanceof TypeDeclaration) {
                names.add(0, ((TypeDeclaration<?>) parent).getNameAsString());
                parent = parent.getParentNode().orElse(null);
            }
            if (!(parent instanceof CompilationUnit)) continue;
            String packageName = file.unit.getPackageDeclaration().map(value -> value.getNameAsString() + ".").orElse("");
            TypeInfo owner = new TypeInfo(file, declaration, packageName + String.join(".", names));
            localTypes.put(declaration, owner);
            types.computeIfAbsent(owner.name, ignored -> new ArrayList<>()).add(owner);
            if (declaration.isClassOrInterfaceDeclaration()
                    && (!declaration.asClassOrInterfaceDeclaration().getExtendedTypes().isEmpty()
                    || !declaration.asClassOrInterfaceDeclaration().getImplementedTypes().isEmpty())) {
                debt("INHERITED_OR_INTERFACE_DISPATCH_UNRESOLVED:" + owner.name);
            }
        }
        for (CallableDeclaration<?> declaration : file.unit.findAll(CallableDeclaration.class)) {
            checkCancelled(signal);
            TypeInfo owner = localTypes.get(declaration.getParentNode().orElse(null));
            if (owner == null) {
                debt("DECLARATION_OWNER_UNINDEXED:" + file.path + ":" + line(declaration)); continue;
            }
            if (nodes.size() >= MAX_NODES) { debt("SOURCE_NODE_LIMIT"); break; }
            MethodInfo method = new MethodInfo(owner, declaration);
            owner.namedMethods.computeIfAbsent(declaration.getNameAsString(), ignored -> new ArrayList<>()).add(method);
            methods.add(method);
            nodes.add(method.node());
        }
        if (!file.unit.findAll(com.github.javaparser.ast.body.InitializerDeclaration.class).isEmpty())
            debt("INITIALIZER_EXECUTION_UNINDEXED:" + file.path);
        if (!file.unit.findAll(com.github.javaparser.ast.body.CompactConstructorDeclaration.class).isEmpty())
            debt("COMPACT_CONSTRUCTOR_UNINDEXED:" + file.path);
        if (!file.unit.findAll(LambdaExpr.class).isEmpty() || !file.unit.findAll(MethodReferenceExpr.class).isEmpty())
            debt("DEFERRED_CALLABLE_UNINDEXED:" + file.path);
        if (file.unit.getImports().stream().anyMatch(value -> value.isStatic()))
            debt("STATIC_IMPORT_DISPATCH_UNRESOLVED:" + file.path);
        for (FieldDeclaration field : file.unit.findAll(FieldDeclaration.class))
            if (!field.findAll(MethodCallExpr.class).isEmpty() || !field.findAll(ObjectCreationExpr.class).isEmpty())
                debt("FIELD_INITIALIZER_EXECUTION_UNINDEXED:" + file.path + ":" + line(field));
        if (!file.unit.findAll(com.github.javaparser.ast.body.RecordDeclaration.class).isEmpty()
                || !file.unit.findAll(com.github.javaparser.ast.body.EnumDeclaration.class).isEmpty())
            debt("IMPLICIT_TYPE_MEMBERS_UNINDEXED:" + file.path);
    }

    private void exportCalls(MethodInfo method, CancellationSignal signal) throws IOException {
        for (MethodCallExpr call : method.declaration.findAll(MethodCallExpr.class)) {
            checkCancelled(signal);
            if (!directCall(call, method.declaration)) continue;
            if (++callSites > MAX_EDGES) { debt("SOURCE_CALL_SITE_LIMIT"); return; }
            List<TypeInfo> receivers;
            boolean staticReceiver = false;
            if (!call.getScope().isPresent() || call.getScope().get().isThisExpr()) {
                if (call.getScope().isPresent() && call.getScope().get().asThisExpr().getTypeName().isPresent()) {
                    debt("QUALIFIED_THIS_UNRESOLVED:" + method.id + ":" + line(call)); continue;
                }
                receivers = Collections.singletonList(method.owner);
            } else {
                Expression scope = call.getScope().get();
                String variable = scope.isNameExpr() ? scope.asNameExpr().getNameAsString()
                        : scope.isFieldAccessExpr() && scope.asFieldAccessExpr().getScope().isThisExpr()
                        ? scope.asFieldAccessExpr().getNameAsString() : null;
                String variableType = variable == null ? null : variableType(method, call, variable,
                        scope.isFieldAccessExpr());
                if (variableType != null) {
                    receivers = resolveTypes(method, variableType);
                } else if (variable != null && shadowsType(method, call, variable)) {
                    receivers = Collections.emptyList();
                } else if (scope.isNameExpr() || scope.isFieldAccessExpr()) {
                    receivers = resolveTypes(method, scope.toString()); staticReceiver = true;
                } else if (scope.isObjectCreationExpr()) {
                    receivers = resolveTypes(method, scope.asObjectCreationExpr().getType().asString());
                } else {
                    receivers = Collections.emptyList();
                }
            }
            if (receivers.size() > 1) debt("RECEIVER_TYPE_AMBIGUOUS:" + method.id + ":" + line(call));
            List<MethodInfo> candidates = new ArrayList<>();
            for (TypeInfo receiver : receivers) {
                for (MethodInfo target : receiver.namedMethods.getOrDefault(call.getNameAsString(), Collections.emptyList())) {
                    if (++resolutionSteps > 1000000) { debt("SOURCE_CALL_RESOLUTION_LIMIT"); return; }
                    if (!(target.declaration instanceof MethodDeclaration)) continue;
                    MethodDeclaration declaration = (MethodDeclaration) target.declaration;
                    int count = declaration.getParameters().size();
                    boolean varargs = count > 0 && declaration.getParameter(count - 1).isVarArgs();
                    if (declaration.getNameAsString().equals(call.getNameAsString())
                            && (count == call.getArguments().size() || varargs && call.getArguments().size() >= count - 1)
                            && (!staticReceiver || declaration.isStatic())) candidates.add(target);
                }
            }
            candidates.sort(Comparator.comparing(target -> target.id));
            if (candidates.isEmpty()) {
                debt("CALL_TARGET_UNRESOLVED:" + method.id + ":" + line(call) + ":" + call.getNameAsString()); continue;
            }
            if (candidates.size() > 1) debt("CALL_TARGET_AMBIGUOUS:" + method.id + ":" + line(call));
            if (candidates.size() > MAX_CANDIDATES) {
                debt("CALL_CANDIDATE_LIMIT:" + method.id + ":" + line(call)); continue;
            }
            for (MethodInfo target : candidates) {
                if (edges.size() >= MAX_EDGES) { debt("SOURCE_EDGE_LIMIT"); return; }
                MethodDeclaration declaration = (MethodDeclaration) target.declaration;
                boolean virtual = !declaration.isStatic() && !declaration.isPrivate() && !declaration.isFinal()
                        && target.owner.declaration.getModifiers().stream()
                        .noneMatch(modifier -> modifier.getKeyword() == com.github.javaparser.ast.Modifier.Keyword.FINAL);
                if (virtual) debt("VIRTUAL_DISPATCH_OPEN_WORLD:" + method.id + ":" + line(call));
                Map<String, Object> edge = new LinkedHashMap<>();
                edge.put("callerId", method.id); edge.put("calleeId", target.id);
                edge.put("file", method.owner.file.path); edge.put("line", line(call));
                edge.put("dispatchType", virtual ? "VIRTUAL_SOURCE_CANDIDATE" : "DIRECT_SOURCE_CANDIDATE");
                edge.put("resolution", "SOURCE_CANDIDATE_NOT_EXECUTION_PROOF");
                edge.put("candidateCount", candidates.size());
                edges.add(edge);
            }
        }
        if (method.declaration.findAll(ObjectCreationExpr.class).stream().anyMatch(value -> directCall(value, method.declaration)))
            debt("CONSTRUCTOR_DISPATCH_UNRESOLVED:" + method.id);
        if (!method.declaration.findAll(com.github.javaparser.ast.stmt.ExplicitConstructorInvocationStmt.class).isEmpty())
            debt("CONSTRUCTOR_CHAIN_UNRESOLVED:" + method.id);
    }

    private List<TypeInfo> resolveTypes(MethodInfo method, String spelling) {
        StringBuilder erasedName = new StringBuilder();
        int genericDepth = 0;
        for (int index = 0; index < spelling.length(); index++) {
            char character = spelling.charAt(index);
            if (character == '<') genericDepth++;
            else if (character == '>') genericDepth--;
            else if (genericDepth == 0) erasedName.append(character);
        }
        String erased = erasedName.toString().trim();
        if (erased.endsWith("[]") || erased.contains("?") || erased.equals("var")) return Collections.emptyList();
        if (method.declaration.getTypeParameters().stream().anyMatch(value -> value.getNameAsString().equals(erased)))
            return Collections.emptyList();
        Node owner = method.owner.declaration;
        while (owner != null) {
            if (owner instanceof com.github.javaparser.ast.nodeTypes.NodeWithTypeParameters
                    && ((com.github.javaparser.ast.nodeTypes.NodeWithTypeParameters<?>) owner).getTypeParameters()
                    .stream().anyMatch(value -> value.getNameAsString().equals(erased))) return Collections.emptyList();
            owner = owner.getParentNode().orElse(null);
        }
        if (method.receiverTypes.containsKey(erased)) return method.receiverTypes.get(erased);
        TreeSet<String> names = new TreeSet<>();
        String packageName = method.owner.file.unit.getPackageDeclaration().map(value -> value.getNameAsString() + ".").orElse("");
        if (erased.contains(".")) names.add(erased);
        names.add(packageName + erased);
        String enclosing = method.owner.name;
        while (enclosing.contains(".")) {
            names.add(enclosing + "." + erased);
            enclosing = enclosing.substring(0, enclosing.lastIndexOf('.'));
        }
        method.owner.file.unit.getImports().forEach(imported -> {
            if (imported.isStatic()) return;
            String name = imported.getNameAsString();
            if (imported.isAsterisk()) names.add(name + "." + erased);
            else if (name.endsWith("." + erased)) names.add(name);
        });
        List<TypeInfo> result = new ArrayList<>();
        for (String name : names) result.addAll(types.getOrDefault(name, Collections.emptyList()));
        method.receiverTypes.put(erased, result);
        return result;
    }

    private String variableType(MethodInfo method, MethodCallExpr call, String name, boolean fieldOnly) {
        if (!fieldOnly) {
            List<VariableDeclarator> named = method.variables.getOrDefault(name, Collections.emptyList());
            if (named.size() > 128) {
                debt("LEXICAL_VARIABLE_CANDIDATE_LIMIT:" + method.id + ":" + line(call)); return "?";
            }
            List<VariableDeclarator> visible = named.stream()
                    .filter(value -> value.getEnd().isPresent() && value.getEnd().get().isBefore(call.getBegin().orElse(Position.HOME))
                            && lexicalScope(value).isAncestorOf(call))
                    .sorted(Comparator.comparingInt((VariableDeclarator value) -> depth(lexicalScope(value))).reversed())
                    .collect(Collectors.toList());
            if (!visible.isEmpty()) return visible.get(0).getType().asString();
            for (Parameter parameter : method.declaration.getParameters())
                if (parameter.getNameAsString().equals(name)) return parameter.getType().asString();
            if (method.parameterNames.contains(name))
                return "?";
        }
        List<VariableDeclarator> fields = new ArrayList<>();
        for (FieldDeclaration field : method.owner.declaration.getFields())
            for (VariableDeclarator variable : field.getVariables())
                if (variable.getNameAsString().equals(name)) fields.add(variable);
        return fields.size() == 1 ? fields.get(0).getType().asString() : null;
    }

    private boolean shadowsType(MethodInfo method, MethodCallExpr call, String name) {
        return method.variables.containsKey(name)
                || method.parameterNames.contains(name)
                || method.owner.declaration.getFields().stream().flatMap(value -> value.getVariables().stream())
                .anyMatch(value -> value.getNameAsString().equals(name));
    }

    private static Node lexicalScope(Node declaration) {
        Node scope = declaration.getParentNode().orElse(declaration);
        while (!(scope instanceof BlockStmt) && !(scope instanceof ForStmt) && !(scope instanceof ForEachStmt)
                && !(scope instanceof TryStmt) && !(scope instanceof CatchClause) && scope.getParentNode().isPresent())
            scope = scope.getParentNode().get();
        return scope;
    }

    private static int depth(Node node) {
        int result = 0;
        while (node.getParentNode().isPresent()) { result++; node = node.getParentNode().get(); }
        return result;
    }

    private static boolean directCall(Node node, CallableDeclaration<?> owner) {
        Node current = node.getParentNode().orElse(null);
        while (current != null && current != owner) {
            if (current instanceof CallableDeclaration || current instanceof TypeDeclaration || current instanceof LambdaExpr
                    || current instanceof ObjectCreationExpr && ((ObjectCreationExpr) current).getAnonymousClassBody().isPresent())
                return false;
            current = current.getParentNode().orElse(null);
        }
        return current == owner;
    }

    private void debt(String reason) {
        if (debts.contains(reason)) return;
        if (debts.size() < 499) debts.add(reason); else omittedDebts++;
    }

    private static void checkCancelled(CancellationSignal signal) throws IOException {
        if (signal != null && signal.isCancelled()) throw new AnalysisCancelledException();
    }

    private static int line(Node node) { return node.getBegin().map(position -> position.line).orElse(0); }

    private static String sha256(byte[] bytes) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
            StringBuilder result = new StringBuilder();
            for (byte value : digest) result.append(String.format("%02x", value & 255));
            return result.toString();
        } catch (NoSuchAlgorithmException impossible) { throw new IllegalStateException(impossible); }
    }

    private static final class SourceInfo {
        final String path;
        final String hash;
        final CompilationUnit unit;
        final int[] lineStarts;
        final int[] byteOffsets;

        SourceInfo(String path, String source, byte[] bytes, CompilationUnit unit) {
            this.path = path.replace('\\', '/'); this.hash = sha256(bytes); this.unit = unit;
            List<Integer> starts = new ArrayList<>(); starts.add(0);
            byteOffsets = new int[source.length() + 1];
            int offset = 0;
            for (int index = 0; index < source.length();) {
                int point = source.codePointAt(index);
                int chars = Character.charCount(point);
                byteOffsets[index] = offset;
                if (chars == 2) byteOffsets[index + 1] = -1;
                offset += new String(Character.toChars(point)).getBytes(StandardCharsets.UTF_8).length;
                index += chars; byteOffsets[index] = offset;
            }
            for (int index = 0; index < source.length(); index++) {
                char character = source.charAt(index);
                if (character == '\r') {
                    if (index + 1 < source.length() && source.charAt(index + 1) == '\n') index++;
                    starts.add(index + 1);
                } else if (character == '\n') starts.add(index + 1);
            }
            lineStarts = starts.stream().mapToInt(Integer::intValue).toArray();
        }

        int byteOffset(Position position, boolean exclusive) {
            int offset = lineStarts[position.line - 1] + position.column - 1 + (exclusive ? 1 : 0);
            if (offset < 0 || offset >= byteOffsets.length || byteOffsets[offset] < 0)
                throw new IllegalArgumentException("SOURCE_POSITION_INVALID");
            return byteOffsets[offset];
        }
    }

    private static final class TypeInfo {
        final SourceInfo file;
        final TypeDeclaration<?> declaration;
        final String name;
        final Map<String, List<MethodInfo>> namedMethods = new HashMap<>();
        TypeInfo(SourceInfo file, TypeDeclaration<?> declaration, String name) {
            this.file = file; this.declaration = declaration; this.name = name;
        }
    }

    private static final class MethodInfo {
        final TypeInfo owner;
        final CallableDeclaration<?> declaration;
        final String id;
        final Map<String, List<VariableDeclarator>> variables = new HashMap<>();
        final java.util.Set<String> parameterNames = new java.util.HashSet<>();
        final Map<String, List<TypeInfo>> receiverTypes = new HashMap<>();
        MethodInfo(TypeInfo owner, CallableDeclaration<?> declaration) {
            this.owner = owner; this.declaration = declaration;
            for (VariableDeclarator variable : declaration.findAll(VariableDeclarator.class))
                if (directCall(variable, declaration)) variables.computeIfAbsent(variable.getNameAsString(), ignored -> new ArrayList<>()).add(variable);
            for (Parameter parameter : declaration.findAll(Parameter.class)) parameterNames.add(parameter.getNameAsString());
            id = "java:" + sha256((owner.file.path + "\u0000" + owner.name + "\u0000"
                    + declaration.getSignature().asString() + "\u0000" + declaration.getBegin().orElse(Position.HOME))
                    .getBytes(StandardCharsets.UTF_8));
        }
        Map<String, Object> node() {
            Map<String, Object> node = new LinkedHashMap<>();
            node.put("id", id); node.put("logicalId", id); node.put("file", owner.file.path);
            node.put("language", "java"); node.put("className", owner.name);
            node.put("name", declaration.getNameAsString()); node.put("signature", declaration.getSignature().asString());
            node.put("startLine", line(declaration)); node.put("endLine", declaration.getEnd().get().line);
            Map<String, Object> boundary = new LinkedHashMap<>();
            boundary.put("contractVersion", 2); boundary.put("file", owner.file.path);
            boundary.put("methodName", declaration.getNameAsString());
            boundary.put("qualifiedName", owner.name + "#" + declaration.getSignature().asString());
            boundary.put("sourceSha256", owner.file.hash);
            boundary.put("byteStart", owner.file.byteOffset(declaration.getBegin().get(), false));
            boundary.put("byteEndExclusive", owner.file.byteOffset(declaration.getEnd().get(), true));
            boundary.put("parser", "javaparser"); boundary.put("parserVersion", "3.25.8");
            boundary.put("parseStatus", "PARSED");
            boundary.put("bodyState", declaration instanceof MethodDeclaration
                    && !((MethodDeclaration) declaration).getBody().isPresent() ? "BODY_ABSENT" : "BODY_PRESENT");
            node.put("sourceBoundary", boundary); return node;
        }
    }
}
