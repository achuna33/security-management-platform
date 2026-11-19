package com.codeaudit.javaanalysisworker.analysis;

import com.github.javaparser.JavaParser;
import com.github.javaparser.ParseResult;
import com.github.javaparser.ParserConfiguration;
import com.github.javaparser.Position;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.Node;
import com.github.javaparser.ast.body.*;
import com.github.javaparser.ast.expr.*;
import com.github.javaparser.ast.type.ClassOrInterfaceType;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

final class JavaBusinessRelationExporter {
    static final String VERSION = "java-business-relations/4";
    private static final int MAX_TYPES = 4096;
    private static final int MAX_OPERATIONS = 10000;
    private final Map<String, List<TypeInfo>> types = new TreeMap<>();
    private final Map<String, Map<String, Object>> resources = new TreeMap<>();
    private final Map<String, Repository> repositories = new TreeMap<>();
    private final List<Map<String, Object>> operations = new ArrayList<>();
    private final List<Map<String, Object>> values = new ArrayList<>();
    private final List<Map<String, Object>> keyBindings = new ArrayList<>();
    private final List<Map<String, Object>> predicates = new ArrayList<>();
    private final List<Map<String, Object>> controlBindings = new ArrayList<>();
    private final int[] remainingValues = {20000};
    private final Set<String> debts = new TreeSet<>();
    private int omittedDebts;

    Map<String, Object> export(ArtifactExtractionResult extraction, CancellationSignal signal) throws IOException {
        List<TextArtifact> artifacts = new ArrayList<>(extraction.getTextArtifacts());
        artifacts.sort(Comparator.comparing(TextArtifact::getPath));
        long byteCount = 0;
        int fileCount = 0;
        int typeCount = 0;
        JavaParser parser = new JavaParser(new ParserConfiguration()
                .setLanguageLevel(ParserConfiguration.LanguageLevel.JAVA_17).setTabSize(1));
        for (TextArtifact artifact : artifacts) {
            cancelled(signal);
            if (!artifact.getPath().endsWith(".java")) continue;
            if (artifact.getPath().length() > 1024) { debt("RELATION_SOURCE_PATH_LIMIT"); continue; }
            byte[] bytes = artifact.getSourceBytes();
            if (bytes == null || !artifact.isSourceComplete()) {
                debt("RELATION_SOURCE_UNAVAILABLE:" + artifact.getPath()); continue;
            }
            byteCount += bytes.length;
            if (++fileCount > 512 || byteCount > 32L * 1024 * 1024) {
                debt("RELATION_SOURCE_LIMIT"); break;
            }
            String source;
            try {
                source = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
            } catch (java.nio.charset.CharacterCodingException invalid) {
                debt("RELATION_ENCODING_INVALID:" + artifact.getPath()); continue;
            }
            if (source.contains("\\u")) { debt("RELATION_UNICODE_ESCAPE_UNSUPPORTED:" + artifact.getPath()); continue; }
            ParseResult<CompilationUnit> parsed = parser.parse(source.startsWith("\uFEFF") ? " " + source.substring(1) : source);
            if (!parsed.isSuccessful() || parsed.getResult().isEmpty()) {
                debt("RELATION_PARSE_FAILED:" + artifact.getPath()); continue;
            }
            SourceInfo file = new SourceInfo(artifact.getPath(), bytes, source, parsed.getResult().get());
            for (TypeDeclaration<?> declaration : file.unit.getTypes()) {
                cancelled(signal);
                if (++typeCount > MAX_TYPES) { debt("RELATION_TYPE_LIMIT"); break; }
                TypeInfo type = new TypeInfo(file, declaration);
                if (type.symbol.length() > 512) { debt("RELATION_TYPE_NAME_LIMIT"); continue; }
                types.computeIfAbsent(type.symbol, ignored -> new ArrayList<>()).add(type);
                if (declaration.getMembers().stream().anyMatch(member -> member instanceof TypeDeclaration))
                    debt("RELATION_NESTED_TYPE_UNINDEXED:" + type.symbol);
            }
            if (typeCount > MAX_TYPES) break;
        }
        for (List<TypeInfo> choices : types.values()) {
            cancelled(signal);
            if (choices.size() != 1) { debt("RELATION_TYPE_AMBIGUOUS:" + choices.get(0).symbol); continue; }
            resource(choices.get(0));
        }
        for (List<TypeInfo> choices : types.values()) {
            cancelled(signal);
            if (choices.size() == 1) repository(choices.get(0));
        }
        for (List<TypeInfo> choices : types.values()) {
            cancelled(signal);
            if (choices.size() == 1) operations(choices.get(0), signal);
        }
        if (extraction.isScanTruncated()) debt("RELATION_ARTIFACT_TRUNCATED");
        if (extraction.getNestedArchiveCount() > 0) debt("RELATION_NESTED_ARCHIVE_UNINDEXED");
        if (extraction.getClassFileCount() > 0) debt("RELATION_BYTECODE_UNINDEXED");
        if (!extraction.getWarnings().isEmpty()) debt("RELATION_ARTIFACT_WARNINGS_PRESENT");
        debt("RELATION_CONNECTION_AND_RUNTIME_BINDING_UNRESOLVED");
        debt("RELATION_OBJECT_SUBJECT_TENANT_POLICY_AND_EXECUTION_UNRESOLVED");
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("schemaVersion", "business-relation-graph/4"); result.put("adapterVersion", VERSION);
        result.put("completeness", "PARTIAL"); result.put("resources", new ArrayList<>(resources.values()));
        result.put("operations", operations);
        result.put("values", values); result.put("keyBindings", keyBindings);
        result.put("predicates", predicates); result.put("controlBindings", controlBindings);
        if (omittedDebts > 0) debts.add("RELATION_DEBT_LIMIT:" + omittedDebts);
        result.put("discoveryDebts", new ArrayList<>(debts));
        return result;
    }

    private void resource(TypeInfo type) {
        if (!annotation(type, type.declaration.getAnnotations(), "Entity").isPresent()) return;
        Map<String, Object> resource = new LinkedHashMap<>();
        String resourceId = "entity:" + hash((type.symbol + "\u0000" + type.file.path)
                .getBytes(StandardCharsets.UTF_8));
        resource.put("resourceId", resourceId); resource.put("entitySymbol", type.symbol);
        resource.put("source", type.file.anchor(type.declaration)); resource.put("connectionResolution", "UNRESOLVED");
        Optional<AnnotationExpr> table = annotation(type, type.declaration.getAnnotations(), "Table");
        if (table.isPresent()) for (String name : Arrays.asList("name", "schema", "catalog")) {
            String literal = literal(table.get(), name);
            if (literal != null) resource.put("name".equals(name) ? "table" : name, literal);
        }
        List<Map<String, Object>> keys = new ArrayList<>();
        for (FieldDeclaration field : type.declaration.getFields()) {
            String kind = annotation(type, field.getAnnotations(), "Id").isPresent() ? "ID"
                    : annotation(type, field.getAnnotations(), "EmbeddedId").isPresent() ? "EMBEDDED_ID" : null;
            if (kind == null) continue;
            for (VariableDeclarator variable : field.getVariables()) {
                if (keys.size() >= 32) { debt("RELATION_ENTITY_KEY_LIMIT:" + type.symbol); break; }
                if (variable.getNameAsString().length() > 256 || variable.getType().asString().length() > 512) {
                    debt("RELATION_KEY_METADATA_LIMIT:" + type.symbol); continue;
                }
                Map<String, Object> key = new LinkedHashMap<>(); key.put("field", variable.getNameAsString());
                key.put("declaredType", variable.getType().asString()); key.put("kind", kind);
                key.put("source", type.file.anchor(field)); keys.add(key);
                if ("EMBEDDED_ID".equals(kind)) debt("RELATION_EMBEDDED_KEY_MEMBERS_UNRESOLVED:" + type.symbol);
            }
        }
        if (keys.isEmpty()) debt("RELATION_ENTITY_KEYS_UNRESOLVED:" + type.symbol);
        if (annotation(type, type.declaration.getAnnotations(), "IdClass").isPresent())
            debt("RELATION_ID_CLASS_UNRESOLVED:" + type.symbol);
        if (type.declaration.getMethods().stream().anyMatch(method ->
                annotation(type, method.getAnnotations(), "Id").isPresent()
                        || annotation(type, method.getAnnotations(), "EmbeddedId").isPresent()))
            debt("RELATION_PROPERTY_ACCESS_KEYS_UNRESOLVED:" + type.symbol);
        boolean single = keys.size() == 1 && "ID".equals(keys.get(0).get("kind"))
                && !annotation(type, type.declaration.getAnnotations(), "IdClass").isPresent()
                && type.declaration instanceof ClassOrInterfaceDeclaration
                && ((ClassOrInterfaceDeclaration) type.declaration).getExtendedTypes().isEmpty()
                && type.declaration.getMethods().stream().noneMatch(method -> annotation(type, method.getAnnotations(), "Id").isPresent()
                || annotation(type, method.getAnnotations(), "EmbeddedId").isPresent());
        resource.put("keyResolution", single ? "DECLARED_SINGLE_FIELD" : "UNRESOLVED");
        resource.put("keys", keys); resources.put(type.symbol, resource);
    }

    private void repository(TypeInfo type) {
        if (!(type.declaration instanceof ClassOrInterfaceDeclaration)) return;
        ClassOrInterfaceDeclaration declaration = (ClassOrInterfaceDeclaration) type.declaration;
        for (ClassOrInterfaceType parent : declaration.getExtendedTypes()) {
            String resolved = resolve(type, parent.getNameWithScope());
            if (!Arrays.asList("org.springframework.data.jpa.repository.JpaRepository",
                    "org.springframework.data.repository.CrudRepository",
                    "org.springframework.data.repository.ListCrudRepository").contains(resolved)) continue;
            if (!declaration.isInterface() || declaration.getExtendedTypes().size() != 1
                    || parent.getTypeArguments().isEmpty() || parent.getTypeArguments().get().size() != 2
                    || !parent.getTypeArguments().get().get(0).isClassOrInterfaceType()) {
                debt("RELATION_REPOSITORY_GENERIC_UNRESOLVED:" + type.symbol); continue;
            }
            String entity = resolve(type, parent.getTypeArguments().get().get(0).asString());
            Map<String, Object> resource = entity == null ? null : resources.get(entity);
            if (resource == null) { debt("RELATION_REPOSITORY_ENTITY_UNRESOLVED:" + type.symbol); continue; }
            Repository repository = new Repository(type, resource);
            repositories.put(type.symbol, repository);
        }
    }

    private void operations(TypeInfo type, CancellationSignal signal) throws IOException {
        Map<String, Repository> receivers = new HashMap<>();
        for (FieldDeclaration field : type.declaration.getFields()) for (VariableDeclarator variable : field.getVariables()) {
            String resolved = resolve(type, variable.getType().asString());
            Repository repository = resolved == null ? null : repositories.get(resolved);
            if (repository != null) receivers.put(variable.getNameAsString(), repository);
        }
        for (MethodDeclaration method : type.declaration.getMethods()) {
            cancelled(signal);
            JavaLexicalValueFlow flow = null;
            JavaControlRelationExporter control = new JavaControlRelationExporter(method, type.file::anchor, this::debt, signal, predicates, controlBindings);
            if (method.getNameAsString().length() > 256) { debt("RELATION_METHOD_NAME_LIMIT:" + type.symbol); continue; }
            for (MethodCallExpr call : method.findAll(MethodCallExpr.class)) {
                cancelled(signal);
                if (operations.size() >= MAX_OPERATIONS) { debt("RELATION_OPERATION_LIMIT"); return; }
                if (call.findAncestor(MethodDeclaration.class).orElse(null) != method
                        || call.findAncestor(LambdaExpr.class).isPresent() || call.getScope().isEmpty()) continue;
                if (call.findAncestor(TypeDeclaration.class).orElse(null) != type.declaration
                        || call.findAncestor(ObjectCreationExpr.class).filter(value -> value.getAnonymousClassBody().isPresent()).isPresent()) {
                    debt("RELATION_DEFERRED_BODY_UNINDEXED:" + type.symbol); continue;
                }
                Expression scope = call.getScope().get();
                String receiver = scope.isNameExpr() ? scope.asNameExpr().getNameAsString()
                        : scope.isFieldAccessExpr() && scope.asFieldAccessExpr().getScope().isThisExpr()
                        && scope.asFieldAccessExpr().getScope().asThisExpr().getTypeName().isEmpty()
                        ? scope.asFieldAccessExpr().getNameAsString() : null;
                Repository repository = receivers.get(receiver);
                if (repository == null) continue;
                if (scope.isNameExpr() && (method.getParameters().stream().anyMatch(parameter -> parameter.getNameAsString().equals(receiver))
                        || method.findAll(VariableDeclarator.class).stream().anyMatch(variable -> variable.getNameAsString().equals(receiver)))) {
                    debt("RELATION_RECEIVER_SHADOWED:" + type.symbol + "#" + method.getNameAsString()); continue;
                }
                String name = call.getNameAsString();
                if (repository.type.declaration.getMethodsByName(name).size() > 0) {
                    debt("RELATION_REPOSITORY_OVERRIDE_UNRESOLVED:" + repository.type.symbol + "#" + name); continue;
                }
                String kind = operationKind(name);
                if (kind == null) { debt("RELATION_REPOSITORY_OPERATION_UNRESOLVED:" + repository.type.symbol + "#" + name); continue; }
                List<String> arguments = new ArrayList<>();
                for (Expression argument : call.getArguments()) arguments.add(argument.toString());
                if (arguments.size() > 16 || arguments.stream().anyMatch(argument -> argument.length() > 256)) {
                    debt("RELATION_ARGUMENT_LIMIT:" + type.symbol); continue;
                }
                Map<String, Object> source = type.file.anchor(call);
                if (flow == null) {
                    flow = new JavaLexicalValueFlow(method, type.file::anchor, this::debt, signal, remainingValues);
                    flow.analyze(); values.addAll(flow.values);
                }
                Map<String, Object> operation = new LinkedHashMap<>();
                operation.put("operationId", "operation:" + hash((type.file.hash + "\u0000" + type.file.path + "\u0000"
                        + source.get("byteStart")).getBytes(StandardCharsets.UTF_8)));
                operation.put("resourceId", repository.resource.get("resourceId"));
                operation.put("repositorySymbol", repository.type.symbol); operation.put("kind", kind);
                operation.put("methodName", method.getNameAsString()); operation.put("methodLine", method.getBegin().orElseThrow().line);
                operation.put("source", source); operation.put("repositorySource", repository.type.file.anchor(repository.type.declaration));
                operation.put("arguments", arguments); operation.put("relationship", "DECLARED_REPOSITORY_ENTITY_CANDIDATE");
                List<String> refs = flow.arguments.getOrDefault(call, Collections.emptyList());
                operation.put("argumentValueRefs", refs);
                operation.put("argumentBindingResolution", refs.size() == arguments.size() && flow.tracked(refs) ? "WORKER_REPORTED_LEXICAL" : "UNRESOLVED");
                if (refs.size() != arguments.size()) debt("RELATION_OPERATION_VALUES_UNRESOLVED:" + type.symbol + "#" + method.getNameAsString());
                if (refs.size() == 1 && call.getArguments().size() == 1) {
                    String role = Arrays.asList("findById", "existsById", "deleteById", "getReferenceById").contains(name) ? "PRIMARY_KEY_ARGUMENT"
                            : Arrays.asList("save", "saveAndFlush", "delete").contains(name) ? "ENTITY_ARGUMENT"
                            : Arrays.asList("findAllById", "deleteAllById", "deleteAllByIdInBatch").contains(name) ? "BATCH_KEY_ARGUMENT"
                            : Arrays.asList("saveAll", "saveAllAndFlush", "deleteAll", "deleteAllInBatch").contains(name) ? "BATCH_ENTITY_ARGUMENT" : "UNRESOLVED_ARGUMENT";
                    Map<String, Object> binding = new LinkedHashMap<>();
                    binding.put("bindingId", "binding:" + JavaLexicalValueFlow.hash(operation.get("operationId") + "\0" + 0));
                    binding.put("operationId", operation.get("operationId")); binding.put("resourceId", operation.get("resourceId"));
                    binding.put("argumentIndex", 0); binding.put("valueId", refs.get(0)); binding.put("role", role);
                    boolean primary = "PRIMARY_KEY_ARGUMENT".equals(role) && "DECLARED_SINGLE_FIELD".equals(repository.resource.get("keyResolution"));
                    if (primary) binding.put("keyField", ((List<Map<String, Object>>) repository.resource.get("keys")).get(0).get("field"));
                    binding.put("resolution", "ENTITY_ARGUMENT".equals(role) || primary ? "DECLARED_ARGUMENT_ROLE" : "UNRESOLVED");
                    binding.put("source", type.file.anchor(call.getArgument(0))); keyBindings.add(binding);
                }
                operations.add(operation);
                control.operation(call, (String) operation.get("operationId"), flow);
            }
        }
    }

    private String resolve(TypeInfo owner, String name) {
        if (name.contains("<") || name.contains("[") || name.contains("?")) return null;
        if (name.contains(".")) return name;
        List<String> imports = new ArrayList<>();
        owner.file.unit.getImports().stream().filter(value -> !value.isAsterisk() && !value.isStatic()
                && value.getName().getIdentifier().equals(name)).forEach(value -> imports.add(value.getNameAsString()));
        String local = owner.file.unit.getPackageDeclaration().map(value -> value.getNameAsString() + ".").orElse("") + name;
        if (!imports.isEmpty()) return imports.size() == 1 && !types.containsKey(local) ? imports.get(0) : null;
        List<TypeInfo> candidates = types.get(local);
        return candidates != null && candidates.size() == 1 ? local : null;
    }

    private Optional<AnnotationExpr> annotation(TypeInfo owner, List<AnnotationExpr> annotations, String simple) {
        return annotations.stream().filter(value -> Arrays.asList("jakarta.persistence." + simple, "javax.persistence." + simple)
                .contains(resolve(owner, value.getNameAsString()))).findFirst();
    }

    private String literal(AnnotationExpr annotation, String name) {
        if (annotation.isNormalAnnotationExpr()) for (MemberValuePair pair : annotation.asNormalAnnotationExpr().getPairs()) {
            if (name.equals(pair.getNameAsString()) && pair.getValue().isStringLiteralExpr()) {
                String value = pair.getValue().asStringLiteralExpr().asString();
                if (value.length() <= 256) return value;
            }
        }
        debt("RELATION_TABLE_ATTRIBUTE_UNRESOLVED:" + name); return null;
    }

    private static String operationKind(String method) {
        if (Arrays.asList("findById", "findAll", "findAllById", "existsById", "count", "getReferenceById").contains(method)) return "READ";
        if (Arrays.asList("save", "saveAll", "saveAndFlush", "saveAllAndFlush").contains(method)) return "WRITE";
        if (Arrays.asList("delete", "deleteById", "deleteAll", "deleteAllById", "deleteAllInBatch", "deleteAllByIdInBatch").contains(method)) return "DELETE";
        return null;
    }

    private void debt(String reason) {
        if (reason.length() > 1024) reason = "RELATION_DEBT_DETAIL_LIMIT:" + hash(reason.getBytes(StandardCharsets.UTF_8));
        if (debts.contains(reason)) return;
        if (debts.size() < 499) debts.add(reason); else omittedDebts++;
    }

    private static void cancelled(CancellationSignal signal) throws IOException {
        if (signal != null && signal.isCancelled()) throw new AnalysisCancelledException();
    }

    private static String hash(byte[] bytes) {
        try {
            StringBuilder value = new StringBuilder();
            for (byte item : MessageDigest.getInstance("SHA-256").digest(bytes)) value.append(String.format(Locale.ROOT, "%02x", item & 0xff));
            return value.toString();
        } catch (java.security.NoSuchAlgorithmException impossible) { throw new IllegalStateException(impossible); }
    }

    private static final class Repository {
        final TypeInfo type;
        final Map<String, Object> resource;
        Repository(TypeInfo type, Map<String, Object> resource) { this.type = type; this.resource = resource; }
    }

    private static final class TypeInfo {
        final SourceInfo file;
        final TypeDeclaration<?> declaration;
        final String symbol;
        TypeInfo(SourceInfo file, TypeDeclaration<?> declaration) {
            this.file = file; this.declaration = declaration;
            this.symbol = file.unit.getPackageDeclaration().map(value -> value.getNameAsString() + ".").orElse("") + declaration.getNameAsString();
        }
    }

    private static final class SourceInfo {
        final String path;
        final String hash;
        final String source;
        final CompilationUnit unit;
        final int[] starts;
        final int[] byteOffsets;
        SourceInfo(String path, byte[] bytes, String source, CompilationUnit unit) {
            this.path = path.replace('\\', '/'); this.hash = hash(bytes); this.source = source; this.unit = unit;
            List<Integer> lineStarts = new ArrayList<>(); lineStarts.add(0);
            for (int index = 0; index < source.length(); index++) {
                char character = source.charAt(index);
                if (character == '\r') {
                    if (index + 1 < source.length() && source.charAt(index + 1) == '\n') index++;
                    lineStarts.add(index + 1);
                } else if (character == '\n') lineStarts.add(index + 1);
            }
            starts = lineStarts.stream().mapToInt(Integer::intValue).toArray();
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
        }
        int offset(Position position, boolean exclusive) {
            int index = starts[position.line - 1] + position.column - 1 + (exclusive ? 1 : 0);
            if (index < 0 || index >= byteOffsets.length || byteOffsets[index] < 0) throw new IllegalArgumentException("RELATION_SOURCE_POSITION_INVALID");
            return byteOffsets[index];
        }
        Map<String, Object> anchor(Node node) {
            Position begin = node.getBegin().orElseThrow(); Position end = node.getEnd().orElseThrow();
            Map<String, Object> anchor = new LinkedHashMap<>(); anchor.put("file", path); anchor.put("sourceSha256", hash);
            anchor.put("byteStart", offset(begin, false)); anchor.put("byteEndExclusive", offset(end, true));
            anchor.put("line", begin.line); anchor.put("column", begin.column); anchor.put("endLine", end.line);
            anchor.put("endColumnExclusive", end.column + 1); anchor.put("nodeKind", node.getClass().getSimpleName());
            return anchor;
        }
    }
}
