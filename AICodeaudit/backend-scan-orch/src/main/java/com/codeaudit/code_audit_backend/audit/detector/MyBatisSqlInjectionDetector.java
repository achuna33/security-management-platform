package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.utils.XmlSqlScanDecider;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.ArrayDeque;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class MyBatisSqlInjectionDetector implements SecurityIssueDetector {
    private static final String TYPE = "SQL_INJECTION";
    private static final String SEVERITY = "high";
    private static final String DESCRIPTION = "可能的MyBatis SQL注入漏洞：`${}` 会将参数直接拼接进SQL文本。";
    private static final String RECOMMENDATION = "在MyBatis中优先使用 `#{}` 参数绑定；对排序字段、表名、列名等结构化输入必须做白名单校验。";

    /**
     * MBG（MyBatis Generator）Example 模板生成的 `${}` 占位符：值由 Java 端 Example/构造逻辑写入，
     * 并非直接拼接用户输入，属于确定性模板代码——按每文件一条聚合降级为 low，不再逐条淹没高危队列。
     * 刻意收窄枚举：`${column}`/`${order}`/`${value}` 等可能是真实用户参数的名字不在此列。
     */
    private static final Set<String> MBG_TEMPLATE_PLACEHOLDERS = Collections.unmodifiableSet(
            new LinkedHashSet<String>(java.util.Arrays.asList(
                    "criterion.condition", "criterion.value", "criterion.secondValue", "orderByClause", "distinct")));
    private static final String MBG_TEMPLATE_SEVERITY = "low";
    private static final String MBG_TEMPLATE_SLINK = "mybatis-sql-injection-mbg-template";
    /** public：ArtifactFindingCallGraphResolver 以此识别模板聚合 finding 并改走 statement 全集锚定。 */
    public static final String MBG_TEMPLATE_METHOD = "mbg-template";
    private static final String MBG_TEMPLATE_DESCRIPTION_PREFIX =
            "MBG 生成代码模板占位符（MyBatis Generator Example 模式）：`${}` 为生成器固定模板，"
                    + "参数值由 Java 端 Example/构造逻辑写入，非直接拼接用户输入。命中明细：";
    private static final String MBG_TEMPLATE_RECOMMENDATION =
            "MyBatis Generator 模板代码：请确认 Java 调用方是否将请求参数写入 Example 条件"
                    + "或 setOrderByClause 后再决定处置；业务代码仍应优先使用 `#{}` 参数绑定。";

    private static final Pattern DOLLAR_PLACEHOLDER_PATTERN = Pattern.compile("\\$\\{\\s*([^}]+?)\\s*\\}");
    private static final Pattern SQL_ANNOTATION_START_PATTERN = Pattern.compile(
            "@(Select|Update|Delete|Insert)\\s*\\("
    );
    private static final Pattern PROVIDER_ANNOTATION_START_PATTERN = Pattern.compile(
            "@(SelectProvider|UpdateProvider|DeleteProvider|InsertProvider)\\s*\\("
    );
    private static final Pattern METHOD_SIGNATURE_PATTERN = Pattern.compile(
            "(?:public|protected|private)?\\s*(?:static\\s+)?(?:final\\s+)?(?:synchronized\\s+)?[\\w$\\[\\]<>., ?]+\\s+([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\(([^)]*)\\)\\s*(?:throws[^{]+)?\\{"
    );
    private static final Pattern METHOD_CALL_PATTERN = Pattern.compile(
            "\\b(?:(?:[A-Za-z_$][A-Za-z0-9_$]*)\\s*\\.\\s*)*([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\((.*)\\)"
    );
    private static final Pattern ASSIGNMENT_FROM_MAP_PATTERN = Pattern.compile(
            "(?:[\\w$<>\\[\\], ?]+\\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\\s*=\\s*.*?\\.(?:get|getOrDefault)\\s*\\("
    );
    private static final Pattern LOCAL_ASSIGNMENT_PATTERN = Pattern.compile(
            "(?:[\\w$<>\\[\\], ?]+\\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\\s*=\\s*(.+?);\\s*$"
    );
    private static final Pattern SQL_BUILDER_STRUCTURAL_PATTERN = Pattern.compile(
            "\\b(ORDER_BY|GROUP_BY|FROM|JOIN|INNER_JOIN|LEFT_OUTER_JOIN|RIGHT_OUTER_JOIN|UPDATE|INTO_COLUMNS|INTO_VALUES)\\s*\\("
    );
    private static final Pattern STRUCTURAL_CLAUSE_PATTERN = Pattern.compile(
            "(?i)\\b(order\\s+by|group\\s+by|from|join|update|into|table|column|limit|offset)\\b"
    );
    private static final Pattern APPEND_EXPRESSION_PATTERN = Pattern.compile(
            "\\.append\\s*\\(\\s*([^)]*?)\\s*\\)"
    );
    private static final Pattern NAMED_ALLOWLIST_CONTAINS_PATTERN = Pattern.compile(
            "(?i)([A-Za-z_$][A-Za-z0-9_$]*(?:allow|white|valid|safe|sortable|sort|column|field|order)[A-Za-z0-9_$]*)\\s*\\.contains(?:Key)?\\s*\\(\\s*([^)]+?)\\s*\\)"
    );
    private static final Pattern INLINE_ALLOWLIST_PATTERN = Pattern.compile(
            "(?i)((?:[A-Za-z_$][A-Za-z0-9_$]*\\.)*(?:Arrays\\.asList|Collections\\.(?:singletonList|singleton)|List\\.of|Set\\.of))\\s*\\(([^\\n]*)\\)\\s*\\.contains\\s*\\(\\s*([^)]+?)\\s*\\)"
    );
    private static final Pattern SWITCH_ON_VARIABLE_PATTERN = Pattern.compile(
            "\\bswitch\\s*\\(\\s*([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\)"
    );
    private static final Pattern ENUM_VALUE_OF_PATTERN = Pattern.compile(
            "\\b[A-Z][A-Za-z0-9_$.]*\\s*\\.valueOf\\s*\\(\\s*([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\)"
    );
    private static final String STRING_LITERAL_REGEX =
            "(?:\\\"(?:\\\\.|[^\\\\\\\"])*\\\"|'(?:\\\\.|[^\\\\'])*')";
    private static final Pattern FIXED_LITERAL_CHOICE_PATTERN = Pattern.compile(
            "(?s)^.*\\?\\s*" + STRING_LITERAL_REGEX + "\\s*:\\s*"
                    + STRING_LITERAL_REGEX + "\\s*$"
    );
    /** public：与 {@link #MBG_TEMPLATE_METHOD} 同理，statement id 解析供锚定映射复用（同款正则单一事实来源）。 */
    public static final Pattern XML_STATEMENT_START_PATTERN = Pattern.compile(
            "<\\s*(select|insert|update|delete)\\b[^>]*\\bid\\s*=\\s*[\"']([^\"']+)[\"']",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern XML_STATEMENT_END_PATTERN = Pattern.compile(
            "</\\s*(select|insert|update|delete)\\s*>",
            Pattern.CASE_INSENSITIVE
    );

    @Override
    public List<VulnerabilityDTO> detect(String code, String language, String filePath) {
        List<VulnerabilityDTO> vulnerabilities = new ArrayList<VulnerabilityDTO>();
        if (code == null || code.trim().isEmpty()) {
            return vulnerabilities;
        }

        Set<String> fingerprints = new HashSet<String>();
        if (isMyBatisXml(language, filePath, code)) {
            scanXmlMapper(code, filePath, vulnerabilities, fingerprints);
        }
        if (isMyBatisAnnotationSource(language, filePath, code)) {
            scanMapperAnnotations(code, filePath, vulnerabilities, fingerprints);
            scanProviderAnnotations(code, filePath, vulnerabilities, fingerprints);
            scanProviderMethods(code, filePath, vulnerabilities, fingerprints);
        }
        return vulnerabilities;
    }

    private boolean isMyBatisXml(String language, String filePath, String code) {
        if (XmlSqlScanDecider.isConfigurationXml(filePath, code)) {
            return false;
        }
        return XmlSqlScanDecider.isLikelySqlMapperXml(filePath, code);
    }

    private boolean isMyBatisAnnotationSource(String language, String filePath, String code) {
        String normalizedLanguage = normalize(language);
        String normalizedPath = normalize(filePath);
        return "java".equals(normalizedLanguage)
                || normalizedPath.endsWith(".java")
                || code.contains("@Mapper")
                || SQL_ANNOTATION_START_PATTERN.matcher(code).find();
    }

    private void scanXmlMapper(String code, String filePath, List<VulnerabilityDTO> vulnerabilities, Set<String> fingerprints) {
        String[] lines = code.split("\\r?\\n", -1);
        boolean inComment = false;
        String currentStatementId = "";
        Map<String, List<Integer>> mbgTemplateHits = new java.util.TreeMap<String, List<Integer>>();
        for (int index = 0; index < lines.length; index++) {
            String line = lines[index];
            String effectiveLine = line;
            if (inComment) {
                int end = effectiveLine.indexOf("-->");
                if (end < 0) {
                    continue;
                }
                effectiveLine = effectiveLine.substring(end + 3);
                inComment = false;
            }
            int commentStart = effectiveLine.indexOf("<!--");
            if (commentStart >= 0) {
                int commentEnd = effectiveLine.indexOf("-->", commentStart + 4);
                if (commentEnd >= 0) {
                    effectiveLine = effectiveLine.substring(0, commentStart) + effectiveLine.substring(commentEnd + 3);
                } else {
                    effectiveLine = effectiveLine.substring(0, commentStart);
                    inComment = true;
                }
            }
            Matcher statementStartMatcher = XML_STATEMENT_START_PATTERN.matcher(effectiveLine);
            if (statementStartMatcher.find()) {
                currentStatementId = statementStartMatcher.group(2) != null ? statementStartMatcher.group(2).trim() : "";
            }
            collectDollarPlaceholders(effectiveLine, index + 1, filePath, currentStatementId,
                    "MyBatis Mapper XML 中使用 `${}` 直接拼接参数", vulnerabilities, fingerprints, mbgTemplateHits);
            if (XML_STATEMENT_END_PATTERN.matcher(effectiveLine).find()) {
                currentStatementId = "";
            }
        }
        flushMbgTemplateFinding(filePath, vulnerabilities, fingerprints, mbgTemplateHits);
    }

    private void scanMapperAnnotations(String code, String filePath, List<VulnerabilityDTO> vulnerabilities, Set<String> fingerprints) {
        scanAnnotationBlocks(code, filePath, vulnerabilities, fingerprints, SQL_ANNOTATION_START_PATTERN, false);
    }

    private void scanProviderAnnotations(String code, String filePath, List<VulnerabilityDTO> vulnerabilities, Set<String> fingerprints) {
        scanAnnotationBlocks(code, filePath, vulnerabilities, fingerprints, PROVIDER_ANNOTATION_START_PATTERN, true);
    }

    private void scanAnnotationBlocks(String code, String filePath, List<VulnerabilityDTO> vulnerabilities,
                                      Set<String> fingerprints, Pattern startPattern, boolean providerAnnotation) {
        String[] lines = code.split("\\r?\\n", -1);
        boolean inAnnotation = false;
        int annotationStartLine = -1;
        int parenDepth = 0;
        StringBuilder block = new StringBuilder();

        for (int index = 0; index < lines.length; index++) {
            String line = lines[index];
            if (!inAnnotation) {
                Matcher matcher = startPattern.matcher(line);
                if (!matcher.find()) {
                    continue;
                }
                inAnnotation = true;
                annotationStartLine = index + 1;
                block.setLength(0);
                block.append(line).append('\n');
                parenDepth = countParenDelta(line.substring(matcher.start()));
                if (parenDepth <= 0) {
                    processAnnotationBlock(block.toString(), annotationStartLine, filePath,
                            resolveFollowingMethodName(lines, index + 1),
                            vulnerabilities, fingerprints, providerAnnotation);
                    inAnnotation = false;
                }
                continue;
            }

            block.append(line).append('\n');
            parenDepth += countParenDelta(line);
            if (parenDepth <= 0) {
                processAnnotationBlock(block.toString(), annotationStartLine, filePath,
                        resolveFollowingMethodName(lines, index + 1),
                        vulnerabilities, fingerprints, providerAnnotation);
                inAnnotation = false;
            }
        }
    }

    private void processAnnotationBlock(String block, int startLine, String filePath, String methodName,
                                        List<VulnerabilityDTO> vulnerabilities, Set<String> fingerprints,
                                        boolean providerAnnotation) {
        Matcher matcher = DOLLAR_PLACEHOLDER_PATTERN.matcher(block);
        while (matcher.find()) {
            int lineNumber = startLine + countLines(block.substring(0, matcher.start()));
            String placeholder = matcher.group(1).trim();
            addFinding(vulnerabilities, fingerprints, lineNumber, filePath, methodName,
                    providerAnnotation
                            ? "MyBatis Provider 注解中使用 `${" + placeholder + "}` 直接拼接参数"
                            : "MyBatis 注解 SQL 中使用 `${" + placeholder + "}` 直接拼接参数");
        }
    }

    private void scanProviderMethods(String code, String filePath, List<VulnerabilityDTO> vulnerabilities, Set<String> fingerprints) {
        if (!shouldScanProviderMethods(code, filePath)) {
            return;
        }
        MyBatisJavaAstAnalyzer.Analysis astAnalysis = MyBatisJavaAstAnalyzer.analyze(code);
        List<MethodBlock> methodBlocks = parseMethodBlocks(code, astAnalysis, filePath);
        methodBlocks.addAll(loadRelatedMethodBlocks(filePath, astAnalysis));
        Map<String, List<MethodBlock>> methodIndex = indexMethodBlocks(methodBlocks);
        List<ProviderMethodBinding> providerBindings = buildProviderMethodBindings(astAnalysis);
        for (MethodBlock methodBlock : methodBlocks) {
            if (!shouldAnalyzeMethod(methodBlock, providerBindings)) {
                continue;
            }
            processProviderMethodBlock(methodBlock, methodIndex, vulnerabilities, fingerprints);
        }
    }

    private boolean shouldScanProviderMethods(String code, String filePath) {
        String normalizedPath = normalize(filePath);
        String lowerCode = code.toLowerCase(Locale.ROOT);
        return normalizedPath.contains("provider")
                || normalizedPath.contains("mapper")
                || normalizedPath.contains("sql")
                || lowerCode.contains("provider")
                || lowerCode.contains("@mapper")
                || lowerCode.contains("selectprovider")
                || lowerCode.contains("updateprovider")
                || lowerCode.contains("deleteprovider")
                || lowerCode.contains("insertprovider")
                || lowerCode.contains("org.apache.ibatis")
                || lowerCode.contains("new sql(")
                || lowerCode.contains("order_by(")
                || lowerCode.contains("group_by(")
                || lowerCode.contains("${")
                || containsSqlStringLiteralHint(lowerCode);
    }

    private boolean containsSqlStringLiteralHint(String lowerCode) {
        return lowerCode.contains("\"select ")
                || lowerCode.contains("\"update ")
                || lowerCode.contains("\"delete ")
                || lowerCode.contains("\"insert ")
                || lowerCode.contains("'select ")
                || lowerCode.contains("'update ")
                || lowerCode.contains("'delete ")
                || lowerCode.contains("'insert ");
    }

    private void processProviderMethodBlock(MethodBlock methodBlock, Map<String, List<MethodBlock>> methodIndex,
                                            List<VulnerabilityDTO> vulnerabilities, Set<String> fingerprints) {
        String lowerBlock = methodBlock.body.toLowerCase(Locale.ROOT);
        if (!looksLikeSqlProviderBlock(methodBlock.methodName, methodBlock.filePath, lowerBlock)) {
            return;
        }

        if (isMyBatisProviderPlaceholderContext(methodBlock, lowerBlock)) {
            Matcher placeholderMatcher = DOLLAR_PLACEHOLDER_PATTERN.matcher(methodBlock.body);
            while (placeholderMatcher.find()) {
                int lineNumber = methodBlock.startLine + countLines(methodBlock.body.substring(0, placeholderMatcher.start()));
                addFinding(vulnerabilities, fingerprints, lineNumber, methodBlock.filePath, methodBlock.methodName,
                        "MyBatis Provider 方法中使用 `${" + placeholderMatcher.group(1).trim() + "}` 直接拼接参数");
            }
        }

        Set<String> dynamicVariables = extractMethodParameterNames(methodBlock.parameters);
        Map<String, HelperSummary> helperSummaryCache = new HashMap<String, HelperSummary>();
        Map<String, String> variableSources = new HashMap<String, String>();
        for (String dynamicVariable : dynamicVariables) {
            variableSources.put(dynamicVariable, dynamicVariable);
        }
        String[] lines = methodBlock.body.split("\\r?\\n", -1);
        boolean pendingAppendStructuralClause = false;
        for (int index = 0; index < lines.length; index++) {
            String line = lines[index];
            int lineNumber = methodBlock.startLine + index;
            propagateDynamicAssignments(methodBlock, line, dynamicVariables, variableSources, methodIndex, helperSummaryCache);
            String concatenatedVariable = findDynamicVariableInConcatenation(line, dynamicVariables);
            if (containsStructuralClause(line) && concatenatedVariable != null
                    && !hasWhitelistEvidence(methodBlock, concatenatedVariable, methodIndex, helperSummaryCache)) {
                addFinding(vulnerabilities, fingerprints, lineNumber, methodBlock.filePath, methodBlock.methodName,
                        "MyBatis Provider 方法将结构化参数直接拼接到 SQL 片段");
            }

            Matcher builderMatcher = SQL_BUILDER_STRUCTURAL_PATTERN.matcher(line);
            while (builderMatcher.find()) {
                String expression = extractCallArgument(line, builderMatcher.end() - 1);
                String variableName = findDynamicVariableInExpression(expression, dynamicVariables, methodBlock, methodIndex, helperSummaryCache);
                if (variableName != null && !hasWhitelistEvidence(methodBlock, variableName, methodIndex, helperSummaryCache)) {
                    addFinding(vulnerabilities, fingerprints, lineNumber, methodBlock.filePath, methodBlock.methodName,
                            "MyBatis SQL Builder 使用动态参数调用 `" + builderMatcher.group(1) + "`");
                }
            }

            if (containsStructuralClause(line) && line.contains(".append(")) {
                pendingAppendStructuralClause = true;
            }
            Matcher appendMatcher = APPEND_EXPRESSION_PATTERN.matcher(line);
            while (appendMatcher.find()) {
                String expression = appendMatcher.group(1).trim();
                String variableName = findDynamicVariableInExpression(expression, dynamicVariables, methodBlock, methodIndex, helperSummaryCache);
                if (pendingAppendStructuralClause && variableName != null
                        && !hasWhitelistEvidence(methodBlock, variableName, methodIndex, helperSummaryCache)) {
                    addFinding(vulnerabilities, fingerprints, lineNumber, methodBlock.filePath, methodBlock.methodName,
                            "MyBatis Provider 方法将结构化参数直接追加到 SQL Builder");
                }
            }
            if (!line.contains(".append(") || containsStructuralClause(line)) {
                pendingAppendStructuralClause = containsStructuralClause(line) && line.contains(".append(");
            } else if (!line.trim().startsWith(".")) {
                pendingAppendStructuralClause = false;
            }
        }
    }

    private List<MethodBlock> loadRelatedMethodBlocks(String filePath, MyBatisJavaAstAnalyzer.Analysis rootAnalysis) {
        if (filePath == null || filePath.trim().isEmpty() || rootAnalysis == null) {
            return Collections.emptyList();
        }
        // 制品内虚拟路径（zip 条目）无法从磁盘加载关联源码，跳过以免无效 IO。
        if (filePath.contains("!") || !Files.exists(Paths.get(filePath))) {
            return Collections.emptyList();
        }
        Path sourceRoot = resolveJavaSourceRoot(filePath);
        if (sourceRoot == null || !Files.exists(sourceRoot)) {
            return Collections.emptyList();
        }

        List<MethodBlock> relatedBlocks = new ArrayList<MethodBlock>();
        Set<String> visitedFiles = new HashSet<String>();
        visitedFiles.add(normalizePath(filePath));

        Deque<PendingSource> pendingSources = new ArrayDeque<PendingSource>();
        enqueueRelatedSources(pendingSources, visitedFiles, sourceRoot, rootAnalysis);
        while (!pendingSources.isEmpty()) {
            PendingSource pendingSource = pendingSources.removeFirst();
            String relatedCode = readSourceQuietly(pendingSource.filePath);
            if (relatedCode == null) {
                continue;
            }
            MyBatisJavaAstAnalyzer.Analysis relatedAnalysis = MyBatisJavaAstAnalyzer.analyze(relatedCode);
            relatedBlocks.addAll(parseMethodBlocks(relatedCode, relatedAnalysis, pendingSource.filePath));
            enqueueRelatedSources(pendingSources, visitedFiles, sourceRoot, relatedAnalysis);
        }
        return relatedBlocks;
    }

    private void enqueueRelatedSources(Deque<PendingSource> pendingSources, Set<String> visitedFiles, Path sourceRoot,
                                       MyBatisJavaAstAnalyzer.Analysis analysis) {
        for (String filePath : resolveRelatedSourceFiles(sourceRoot, analysis)) {
            String normalizedFilePath = normalizePath(filePath);
            if (visitedFiles.add(normalizedFilePath)) {
                pendingSources.addLast(new PendingSource(filePath));
            }
        }
    }

    private List<String> resolveRelatedSourceFiles(Path sourceRoot, MyBatisJavaAstAnalyzer.Analysis analysis) {
        if (analysis == null) {
            return Collections.emptyList();
        }
        Set<String> typeNames = new LinkedHashSet<String>();
        typeNames.addAll(analysis.getProviderTypeNames());
        typeNames.addAll(analysis.getReferencedTypeNames());
        for (List<String> owners : analysis.getStaticImportedMethodOwners().values()) {
            typeNames.addAll(owners);
        }
        typeNames.addAll(analysis.getStaticWildcardImportOwners());

        List<String> files = new ArrayList<String>();
        for (String typeName : typeNames) {
            String resolvedFile = resolveSourceFileForType(sourceRoot, analysis, typeName);
            if (resolvedFile != null) {
                files.add(resolvedFile);
            }
        }
        return files;
    }

    private String resolveSourceFileForType(Path sourceRoot, MyBatisJavaAstAnalyzer.Analysis analysis, String typeName) {
        if (typeName == null || typeName.trim().isEmpty()) {
            return null;
        }
        String normalizedTypeName = typeName.trim();
        String topLevelSimpleName = extractTopLevelSimpleType(normalizedTypeName);

        List<String> candidateClassNames = new ArrayList<String>();
        if (analysis.getImportedTypes().containsKey(normalizedTypeName)) {
            candidateClassNames.add(analysis.getImportedTypes().get(normalizedTypeName));
        }
        if (analysis.getImportedTypes().containsKey(topLevelSimpleName)) {
            candidateClassNames.add(analysis.getImportedTypes().get(topLevelSimpleName));
        }
        for (String wildcardImportPackage : analysis.getWildcardImportPackages()) {
            candidateClassNames.add(wildcardImportPackage + "." + topLevelSimpleName);
        }
        if (normalizedTypeName.indexOf('.') >= 0 && Character.isLowerCase(normalizedTypeName.charAt(0))) {
            candidateClassNames.add(stripNestedTypeSuffix(normalizedTypeName));
        }
        if (analysis.getPackageName() != null && !analysis.getPackageName().isEmpty()) {
            candidateClassNames.add(analysis.getPackageName() + "." + topLevelSimpleName);
        } else {
            candidateClassNames.add(topLevelSimpleName);
        }

        for (String candidateClassName : candidateClassNames) {
            String candidateFile = sourceRoot.resolve(candidateClassName.replace('.', '/') + ".java").toString();
            if (Files.exists(Paths.get(candidateFile))) {
                return candidateFile;
            }
        }
        return null;
    }

    private List<ProviderMethodBinding> buildProviderMethodBindings(MyBatisJavaAstAnalyzer.Analysis analysis) {
        if (analysis == null || analysis.getProviderBindings().isEmpty()) {
            return Collections.emptyList();
        }
        List<ProviderMethodBinding> bindings = new ArrayList<ProviderMethodBinding>();
        for (MyBatisJavaAstAnalyzer.ProviderBinding binding : analysis.getProviderBindings()) {
            String ownerName = extractTopLevelSimpleType(binding.getTypeName());
            bindings.add(new ProviderMethodBinding(ownerName, binding.getMethodName()));
        }
        return bindings;
    }

    private boolean shouldAnalyzeMethod(MethodBlock methodBlock, List<ProviderMethodBinding> providerBindings) {
        if (providerBindings == null || providerBindings.isEmpty()) {
            return true;
        }
        for (ProviderMethodBinding binding : providerBindings) {
            if (binding.matches(methodBlock)) {
                return true;
            }
        }
        return false;
    }

    private String extractTopLevelSimpleType(String typeName) {
        String candidate = typeName;
        if (candidate.indexOf('.') >= 0 && Character.isLowerCase(candidate.charAt(0))) {
            int lastPackageSeparator = candidate.lastIndexOf('.');
            candidate = lastPackageSeparator >= 0 ? candidate.substring(lastPackageSeparator + 1) : candidate;
        }
        int nestedSeparator = candidate.indexOf('.');
        if (nestedSeparator >= 0) {
            candidate = candidate.substring(0, nestedSeparator);
        }
        return candidate;
    }

    private String stripNestedTypeSuffix(String fqcn) {
        String[] parts = fqcn.split("\\.");
        StringBuilder builder = new StringBuilder();
        for (int index = 0; index < parts.length; index++) {
            String part = parts[index];
            if (!part.isEmpty() && Character.isUpperCase(part.charAt(0))) {
                builder.append(part);
                break;
            }
            if (builder.length() > 0) {
                builder.append('.');
            }
            builder.append(part);
        }
        return builder.toString();
    }

    private Path resolveJavaSourceRoot(String filePath) {
        Path path = Paths.get(filePath);
        String normalizedPath = path.toString().replace('\\', '/');
        int mainJavaIndex = normalizedPath.indexOf("/src/main/java/");
        if (mainJavaIndex >= 0) {
            return Paths.get(normalizedPath.substring(0, mainJavaIndex + "/src/main/java".length()));
        }
        int testJavaIndex = normalizedPath.indexOf("/src/test/java/");
        if (testJavaIndex >= 0) {
            return Paths.get(normalizedPath.substring(0, testJavaIndex + "/src/test/java".length()));
        }
        return path.getParent();
    }

    private String readSourceQuietly(String filePath) {
        try {
            byte[] bytes = Files.readAllBytes(Paths.get(filePath));
            return new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
        } catch (IOException ex) {
            return null;
        }
    }

    private String normalizePath(String filePath) {
        return filePath == null ? "" : filePath.replace('\\', '/');
    }

    private void propagateDynamicAssignments(MethodBlock methodBlock, String line,
                                            Set<String> dynamicVariables, Map<String, String> variableSources,
                                            Map<String, List<MethodBlock>> methodIndex, Map<String, HelperSummary> helperSummaryCache) {
        Matcher directMapAssignmentMatcher = ASSIGNMENT_FROM_MAP_PATTERN.matcher(line);
        while (directMapAssignmentMatcher.find()) {
            String variableName = directMapAssignmentMatcher.group(1);
            dynamicVariables.add(variableName);
            variableSources.put(variableName, variableName);
        }

        Matcher assignmentMatcher = LOCAL_ASSIGNMENT_PATTERN.matcher(line);
        if (!assignmentMatcher.find()) {
            return;
        }
        String assignedVariable = assignmentMatcher.group(1);
        String expression = assignmentMatcher.group(2);
        if (FIXED_LITERAL_CHOICE_PATTERN.matcher(expression).matches()) {
            dynamicVariables.remove(assignedVariable);
            variableSources.remove(assignedVariable);
            return;
        }
        HelperCallAnalysis helperCallAnalysis = analyzeHelperCall(expression, dynamicVariables, methodBlock, methodIndex, helperSummaryCache);
        if (helperCallAnalysis.whitelistGuarded) {
            return;
        }
        String sourceVariable = helperCallAnalysis.taintedVariable;
        if (sourceVariable == null) {
            sourceVariable = findDirectDynamicVariableInExpression(expression, dynamicVariables);
        }
        if (sourceVariable != null) {
            dynamicVariables.add(assignedVariable);
            variableSources.put(assignedVariable, sourceVariable);
        }
    }

    private void collectDollarPlaceholders(String text, int lineNumber, String filePath, String methodName, String reason,
                                           List<VulnerabilityDTO> vulnerabilities, Set<String> fingerprints,
                                           Map<String, List<Integer>> mbgTemplateHits) {
        Matcher matcher = DOLLAR_PLACEHOLDER_PATTERN.matcher(text);
        while (matcher.find()) {
            String placeholder = matcher.group(1).trim();
            if (MBG_TEMPLATE_PLACEHOLDERS.contains(placeholder)) {
                List<Integer> lineHits = mbgTemplateHits.get(placeholder);
                if (lineHits == null) {
                    lineHits = new ArrayList<Integer>();
                    mbgTemplateHits.put(placeholder, lineHits);
                }
                lineHits.add(lineNumber);
                continue;
            }
            addFinding(vulnerabilities, fingerprints, lineNumber, filePath, methodName,
                    reason + "：`${" + placeholder + "}`");
        }
    }

    /**
     * MBG 模板占位符按每文件一条聚合降级：severity=low、hit=false、独立 slink 规则锚，
     * 描述中列出占位符种类、命中次数与行号，保留可追溯性。
     */
    private void flushMbgTemplateFinding(String filePath, List<VulnerabilityDTO> vulnerabilities,
                                         Set<String> fingerprints, Map<String, List<Integer>> mbgTemplateHits) {
        if (mbgTemplateHits.isEmpty()) {
            return;
        }
        String file = filePath == null ? "" : filePath;
        String fingerprint = file + ":mbg-template";
        if (!fingerprints.add(fingerprint)) {
            return;
        }
        int firstLine = Integer.MAX_VALUE;
        StringBuilder summary = new StringBuilder();
        for (Map.Entry<String, List<Integer>> entry : mbgTemplateHits.entrySet()) {
            List<Integer> lineHits = entry.getValue();
            if (!lineHits.isEmpty() && lineHits.get(0) < firstLine) {
                firstLine = lineHits.get(0);
            }
            if (summary.length() > 0) {
                summary.append("；");
            }
            summary.append("${").append(entry.getKey()).append("}×").append(lineHits.size())
                    .append("@").append(compactLines(lineHits));
        }
        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setType(TYPE);
        vulnerability.setSeverity(MBG_TEMPLATE_SEVERITY);
        vulnerability.setLine(String.valueOf(firstLine));
        vulnerability.setFile(filePath);
        vulnerability.setMethodName(MBG_TEMPLATE_METHOD);
        // 模板占位符未经污点确认，按未证实处理
        vulnerability.setHit(Boolean.FALSE);
        // 独立规则锚：台账可按此分组，且与逐条发现的指纹天然区分
        vulnerability.setSlink(MBG_TEMPLATE_SLINK);
        vulnerability.setDescription(MBG_TEMPLATE_DESCRIPTION_PREFIX + summary);
        vulnerability.setRecommendation(MBG_TEMPLATE_RECOMMENDATION);
        vulnerability.setStatus("open");
        vulnerability.setDetectedTime(LocalDateTime.now());
        vulnerabilities.add(vulnerability);
    }

    /** 行号列表压缩展示：最多列 8 个，超出以 … 截断 */
    private static String compactLines(List<Integer> lineHits) {
        StringBuilder builder = new StringBuilder("L");
        int limit = Math.min(lineHits.size(), 8);
        for (int index = 0; index < limit; index++) {
            if (index > 0) {
                builder.append(",");
            }
            builder.append(lineHits.get(index));
        }
        if (lineHits.size() > limit) {
            builder.append("…");
        }
        return builder.toString();
    }

    private void addFinding(List<VulnerabilityDTO> vulnerabilities, Set<String> fingerprints,
                            int lineNumber, String filePath, String methodName, String reason) {
        String file = filePath == null ? "" : filePath;
        String method = methodName == null ? "" : methodName;
        String fingerprint = file + ":" + method + ":" + lineNumber + ":" + reason;
        if (!fingerprints.add(fingerprint)) {
            return;
        }
        VulnerabilityDTO vulnerability = new VulnerabilityDTO();
        vulnerability.setType(TYPE);
        vulnerability.setSeverity(SEVERITY);
        vulnerability.setLine(String.valueOf(lineNumber));
        vulnerability.setFile(filePath);
        vulnerability.setMethodName(method);
        // 检测器已完成 Provider/XML 侧污点确认；跨方法结果由流水线覆盖
        vulnerability.setHit(Boolean.TRUE);
        // 与 ConfigHardcodedCredentialDetector 同口径：slink 是台账规则锚并参与指纹 v3，
        // 缺失会导致同检测器漏洞无法按规则分组（任务500实测 63 行 slink 为空）
        vulnerability.setSlink("mybatis-sql-injection");
        vulnerability.setDescription(DESCRIPTION + "（" + reason + "）");
        vulnerability.setRecommendation(RECOMMENDATION);
        vulnerability.setStatus("open");
        vulnerability.setDetectedTime(LocalDateTime.now());
        vulnerabilities.add(vulnerability);
    }

    private String resolveFollowingMethodName(String[] lines, int startIndex) {
        if (lines == null || startIndex < 0) {
            return "";
        }
        int max = Math.min(lines.length, startIndex + 8);
        for (int index = startIndex; index < max; index++) {
            Matcher matcher = METHOD_SIGNATURE_PATTERN.matcher(lines[index]);
            if (matcher.find() && !isControlStatement(lines[index])) {
                return matcher.group(1) != null ? matcher.group(1).trim() : "";
            }
        }
        return "";
    }

    private Set<String> extractMethodParameterNames(String parameters) {
        Set<String> names = new HashSet<String>();
        if (parameters == null || parameters.trim().isEmpty()) {
            return names;
        }
        String[] parts = splitParameters(parameters);
        for (String part : parts) {
            String trimmed = part.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            String[] tokens = trimmed.split("\\s+");
            if (tokens.length == 0) {
                continue;
            }
            String candidate = tokens[tokens.length - 1];
            candidate = candidate.replace("...", "").trim();
            if (candidate.startsWith("@")) {
                continue;
            }
            int annotationEnd = candidate.lastIndexOf(')');
            if (annotationEnd >= 0 && annotationEnd + 1 < candidate.length()) {
                candidate = candidate.substring(annotationEnd + 1);
            }
            if (candidate.matches("[A-Za-z_$][A-Za-z0-9_$]*")) {
                names.add(candidate);
            }
        }
        return names;
    }

    private boolean looksLikeSqlProviderBlock(String methodName, String filePath, String lowerBlock) {
        String normalizedPath = normalize(filePath);
        String lowerMethodName = methodName == null ? "" : methodName.toLowerCase(Locale.ROOT);
        return normalizedPath.contains("provider")
                || lowerMethodName.contains("sql")
                || lowerMethodName.contains("select")
                || lowerMethodName.contains("query")
                || lowerBlock.contains(" order by ")
                || lowerBlock.contains(" group by ")
                || lowerBlock.contains(" select ")
                || lowerBlock.contains(" update ")
                || lowerBlock.contains(" new sql()");
    }

    private boolean isMyBatisProviderPlaceholderContext(MethodBlock methodBlock, String lowerBlock) {
        String normalizedPath = normalize(methodBlock.filePath);
        return normalizedPath.contains("mybatis")
                || normalizedPath.contains("mapper")
                || normalizedPath.contains("provider")
                || lowerBlock.contains("@mapper")
                || lowerBlock.contains("@select")
                || lowerBlock.contains("@update")
                || lowerBlock.contains("@delete")
                || lowerBlock.contains("@insert")
                || lowerBlock.contains("org.apache.ibatis")
                || lowerBlock.contains("selectprovider")
                || lowerBlock.contains("updateprovider")
                || lowerBlock.contains("deleteprovider")
                || lowerBlock.contains("insertprovider");
    }

    private boolean containsStructuralClause(String text) {
        return STRUCTURAL_CLAUSE_PATTERN.matcher(text).find();
    }

    private String findDynamicVariableInConcatenation(String line, Set<String> variableNames) {
        if (variableNames.isEmpty() || line.indexOf('+') < 0) {
            return null;
        }
        String normalizedLine = removeStringLiterals(line);
        for (String variableName : variableNames) {
            if (containsIdentifier(normalizedLine, variableName)) {
                return variableName;
            }
        }
        return null;
    }

    private String findDynamicVariableInExpression(String expression, Set<String> variableNames,
                                                   Map<String, List<MethodBlock>> methodIndex,
                                                   Map<String, HelperSummary> helperSummaryCache) {
        return findDynamicVariableInExpression(expression, variableNames, null, methodIndex, helperSummaryCache);
    }

    private String findDynamicVariableInExpression(String expression, Set<String> variableNames,
                                                   MethodBlock callerMethod,
                                                   Map<String, List<MethodBlock>> methodIndex,
                                                   Map<String, HelperSummary> helperSummaryCache) {
        if (expression == null || expression.trim().isEmpty()) {
            return null;
        }
        HelperCallAnalysis helperCallAnalysis = analyzeHelperCall(
                expression, variableNames, callerMethod, methodIndex, helperSummaryCache
        );
        if (helperCallAnalysis.whitelistGuarded) {
            return null;
        }
        if (helperCallAnalysis.taintedVariable != null) {
            return helperCallAnalysis.taintedVariable;
        }
        return findDirectDynamicVariableInExpression(expression, variableNames);
    }

    private boolean hasWhitelistEvidence(MethodBlock methodBlock, String variableName,
                                         Map<String, List<MethodBlock>> methodIndex,
                                         Map<String, HelperSummary> helperSummaryCache) {
        if (variableName == null || variableName.isEmpty()) {
            return false;
        }
        String block = methodBlock.body;
        String normalizedBlock = removeStringLiterals(block);
        if (containsNamedAllowlistCheck(normalizedBlock, variableName)) {
            return true;
        }
        if (containsInlineAllowlistCheck(normalizedBlock, variableName)) {
            return true;
        }
        if (containsEnumValidation(normalizedBlock, variableName)) {
            return true;
        }
        return containsSwitchValidation(normalizedBlock, variableName)
                || helperProvidesWhitelist(methodBlock, variableName, methodIndex, helperSummaryCache);
    }

    private String findDirectDynamicVariableInExpression(String expression, Set<String> variableNames) {
        String normalizedExpression = removeStringLiterals(expression);
        for (String variableName : variableNames) {
            if (containsIdentifier(normalizedExpression, variableName)) {
                return variableName;
            }
        }
        return null;
    }

    private boolean containsNamedAllowlistCheck(String block, String variableName) {
        Matcher matcher = NAMED_ALLOWLIST_CONTAINS_PATTERN.matcher(block);
        while (matcher.find()) {
            String argument = matcher.group(2);
            if (containsIdentifier(argument, variableName)) {
                return true;
            }
        }
        return false;
    }

    private boolean containsInlineAllowlistCheck(String block, String variableName) {
        Matcher matcher = INLINE_ALLOWLIST_PATTERN.matcher(block);
        while (matcher.find()) {
            String argument = matcher.group(3);
            if (containsIdentifier(argument, variableName)) {
                return true;
            }
        }
        return false;
    }

    private boolean containsEnumValidation(String block, String variableName) {
        return ENUM_VALUE_OF_PATTERN.matcher(block).find()
                && containsIdentifier(block, variableName);
    }

    private boolean containsSwitchValidation(String block, String variableName) {
        Matcher matcher = SWITCH_ON_VARIABLE_PATTERN.matcher(block);
        while (matcher.find()) {
            if (variableName.equals(matcher.group(1))) {
                return true;
            }
        }
        return false;
    }

    private boolean containsIdentifier(String text, String identifier) {
        return Pattern.compile("(?<![A-Za-z0-9_$])" + Pattern.quote(identifier) + "(?![A-Za-z0-9_$])")
                .matcher(text)
                .find();
    }

    private String extractCallArgument(String line, int openParenIndex) {
        if (line == null || openParenIndex < 0 || openParenIndex >= line.length() || line.charAt(openParenIndex) != '(') {
            return "";
        }
        int depth = 0;
        boolean inSingleQuote = false;
        boolean inDoubleQuote = false;
        for (int index = openParenIndex; index < line.length(); index++) {
            char current = line.charAt(index);
            if (current == '\\' && index + 1 < line.length()) {
                index++;
                continue;
            }
            if (current == '\'' && !inDoubleQuote) {
                inSingleQuote = !inSingleQuote;
                continue;
            }
            if (current == '"' && !inSingleQuote) {
                inDoubleQuote = !inDoubleQuote;
                continue;
            }
            if (inSingleQuote || inDoubleQuote) {
                continue;
            }
            if (current == '(') {
                depth++;
            } else if (current == ')') {
                depth--;
                if (depth == 0) {
                    return line.substring(openParenIndex + 1, index).trim();
                }
            }
        }
        return line.substring(openParenIndex + 1).trim();
    }

    private String resolveHelperReturnedVariable(String expression, Set<String> variableNames,
                                                 MethodBlock callerMethod,
                                                 Map<String, List<MethodBlock>> methodIndex,
                                                 Map<String, HelperSummary> helperSummaryCache) {
        List<MyBatisJavaAstAnalyzer.Invocation> invocations = MyBatisJavaAstAnalyzer.extractInvocations(expression);
        for (MyBatisJavaAstAnalyzer.Invocation invocation : invocations) {
            for (MethodBlock helperMethod : getMethodCandidates(callerMethod, invocation, methodIndex)) {
                HelperSummary summary = summarizeHelperMethod(helperMethod, methodIndex, helperSummaryCache);
                if (!summary.taintPreserving) {
                    continue;
                }
                if (summary.taintedParameterIndex < 0 || summary.taintedParameterIndex >= invocation.getArguments().size()) {
                    continue;
                }
                String sourceVariable = findDynamicVariableInExpression(
                        invocation.getArguments().get(summary.taintedParameterIndex),
                        variableNames,
                        callerMethod,
                        methodIndex,
                        helperSummaryCache
                );
                if (sourceVariable != null) {
                    return sourceVariable;
                }
            }
        }
        return null;
    }

    private HelperCallAnalysis analyzeHelperCall(String expression, Set<String> variableNames,
                                                 MethodBlock callerMethod,
                                                 Map<String, List<MethodBlock>> methodIndex,
                                                 Map<String, HelperSummary> helperSummaryCache) {
        HelperCallAnalysis analysis = new HelperCallAnalysis();
        List<MyBatisJavaAstAnalyzer.Invocation> invocations = MyBatisJavaAstAnalyzer.extractInvocations(expression);
        for (MyBatisJavaAstAnalyzer.Invocation invocation : invocations) {
            for (MethodBlock helperMethod : getMethodCandidates(callerMethod, invocation, methodIndex)) {
                HelperSummary summary = summarizeHelperMethod(helperMethod, methodIndex, helperSummaryCache);
                if (summary.taintedParameterIndex < 0 || summary.taintedParameterIndex >= invocation.getArguments().size()) {
                    continue;
                }
                String sourceVariable = findDirectDynamicVariableInExpression(invocation.getArguments().get(summary.taintedParameterIndex), variableNames);
                if (sourceVariable == null) {
                    sourceVariable = findDynamicVariableInExpression(
                            invocation.getArguments().get(summary.taintedParameterIndex),
                            variableNames,
                            callerMethod,
                            methodIndex,
                            helperSummaryCache
                    );
                }
                if (sourceVariable == null) {
                    continue;
                }
                if (summary.whitelistGuarded) {
                    analysis.whitelistGuarded = true;
                    return analysis;
                }
                if (summary.taintPreserving) {
                    analysis.taintedVariable = sourceVariable;
                    return analysis;
                }
            }
        }
        return analysis;
    }

    private boolean helperProvidesWhitelist(MethodBlock methodBlock, String variableName,
                                            Map<String, List<MethodBlock>> methodIndex,
                                            Map<String, HelperSummary> helperSummaryCache) {
        for (MyBatisJavaAstAnalyzer.Invocation invocation : methodBlock.invocations) {
            for (MethodBlock helperMethod : getMethodCandidates(methodBlock, invocation, methodIndex)) {
                HelperSummary summary = summarizeHelperMethod(helperMethod, methodIndex, helperSummaryCache);
                if (!summary.whitelistGuarded || summary.taintedParameterIndex < 0 || summary.taintedParameterIndex >= invocation.getArguments().size()) {
                    continue;
                }
                if (containsIdentifier(invocation.getArguments().get(summary.taintedParameterIndex), variableName)) {
                    return true;
                }
            }
        }
        return false;
    }

    private HelperSummary summarizeHelperMethod(MethodBlock methodBlock, Map<String, List<MethodBlock>> methodIndex,
                                                Map<String, HelperSummary> helperSummaryCache) {
        String cacheKey = normalizePath(methodBlock.filePath)
                + "#" + methodBlock.ownerName
                + "#" + methodBlock.methodName
                + "#" + methodBlock.parameters;
        HelperSummary cached = helperSummaryCache.get(cacheKey);
        if (cached != null) {
            return cached;
        }
        if (methodBlock.astSummary != null) {
            HelperSummary summary = new HelperSummary();
            summary.taintPreserving = methodBlock.astSummary.isTaintPreserving();
            summary.whitelistGuarded = methodBlock.astSummary.isWhitelistGuarded();
            summary.taintedParameterIndex = methodBlock.astSummary.getTaintedParameterIndex();
            helperSummaryCache.put(cacheKey, summary);
            return summary;
        }
        HelperSummary summary = new HelperSummary();
        List<String> parameterNames = extractMethodParameterNameList(methodBlock.parameters);
        for (int i = 0; i < parameterNames.size(); i++) {
            String parameter = parameterNames.get(i);
            if (containsIdentifier(methodBlock.body, parameter)) {
                if (containsNamedAllowlistCheck(removeStringLiterals(methodBlock.body), parameter)
                        || containsInlineAllowlistCheck(removeStringLiterals(methodBlock.body), parameter)
                        || containsEnumValidation(removeStringLiterals(methodBlock.body), parameter)
                        || containsSwitchValidation(removeStringLiterals(methodBlock.body), parameter)) {
                    summary.whitelistGuarded = true;
                    summary.taintedParameterIndex = i;
                }
                if (Pattern.compile("\\breturn\\b[\\s\\S]*\\b" + Pattern.quote(parameter) + "\\b").matcher(removeStringLiterals(methodBlock.body)).find()
                        || Pattern.compile("\\bget[A-Z][A-Za-z0-9_$]*\\s*\\(").matcher(methodBlock.body).find()) {
                    summary.taintPreserving = true;
                    if (summary.taintedParameterIndex < 0) {
                        summary.taintedParameterIndex = i;
                    }
                }
            }
        }
        helperSummaryCache.put(cacheKey, summary);
        return summary;
    }

    private List<MethodBlock> parseMethodBlocks(String code, MyBatisJavaAstAnalyzer.Analysis astAnalysis, String filePath) {
        if (astAnalysis != null && !astAnalysis.getMethods().isEmpty()) {
            List<MethodBlock> methods = new ArrayList<MethodBlock>();
            for (MyBatisJavaAstAnalyzer.AnalyzedMethod analyzedMethod : astAnalysis.getMethods()) {
                methods.add(new MethodBlock(
                        analyzedMethod.getOwnerName(),
                        analyzedMethod.getMethodName(),
                        joinParameters(analyzedMethod.getParameterNames()),
                        analyzedMethod.getParameterTypeNames(),
                        analyzedMethod.getSource(),
                        analyzedMethod.getStartLine(),
                        filePath,
                        astAnalysis.getStaticImportedMethodOwners(),
                        astAnalysis.getStaticWildcardImportOwners(),
                        analyzedMethod.getInvocations(),
                        analyzedMethod.getHelperSummary()
                ));
            }
            return methods;
        }
        List<MethodBlock> methods = new ArrayList<MethodBlock>();
        String[] lines = code.split("\\r?\\n", -1);
        int index = 0;
        while (index < lines.length) {
            Matcher matcher = METHOD_SIGNATURE_PATTERN.matcher(lines[index]);
            if (!matcher.find() || isControlStatement(lines[index])) {
                index++;
                continue;
            }
            int startLine = index + 1;
            String methodName = matcher.group(1);
            String parameters = matcher.group(2);
            StringBuilder block = new StringBuilder();
            int braceDepth = countBraceDelta(lines[index]);
            block.append(lines[index]).append('\n');
            index++;
            while (index < lines.length && braceDepth > 0) {
                block.append(lines[index]).append('\n');
                braceDepth += countBraceDelta(lines[index]);
                index++;
            }
            methods.add(new MethodBlock("", methodName, parameters, extractMethodParameterTypeList(parameters),
                    block.toString(), startLine, filePath,
                    Collections.<String, List<String>>emptyMap(),
                    Collections.<String>emptyList(),
                    new ArrayList<MyBatisJavaAstAnalyzer.Invocation>(), null));
        }
        return methods;
    }

    private String joinParameters(List<String> parameterNames) {
        if (parameterNames == null || parameterNames.isEmpty()) {
            return "";
        }
        StringBuilder builder = new StringBuilder();
        for (int index = 0; index < parameterNames.size(); index++) {
            if (index > 0) {
                builder.append(", ");
            }
            builder.append("Object ").append(parameterNames.get(index));
        }
        return builder.toString();
    }

    private Map<String, List<MethodBlock>> indexMethodBlocks(List<MethodBlock> methods) {
        Map<String, List<MethodBlock>> index = new HashMap<String, List<MethodBlock>>();
        for (MethodBlock method : methods) {
            List<MethodBlock> candidates = index.get(method.methodName);
            if (candidates == null) {
                candidates = new ArrayList<MethodBlock>();
                index.put(method.methodName, candidates);
            }
            candidates.add(method);
        }
        return index;
    }

    private List<MethodBlock> getMethodCandidates(MethodBlock callerMethod,
                                                  MyBatisJavaAstAnalyzer.Invocation invocation,
                                                  Map<String, List<MethodBlock>> methodIndex) {
        List<MethodBlock> candidates = methodIndex.get(invocation.getMethodName());
        List<MethodBlock> matches = new ArrayList<MethodBlock>();
        if (candidates == null) {
            return matches;
        }

        for (MethodBlock candidate : candidates) {
            if (candidate.parameterTypeNames.size() == invocation.getArguments().size()) {
                matches.add(candidate);
            }
        }
        if (matches.isEmpty()) {
            return matches;
        }

        List<MethodBlock> ownerMatched = filterByOwner(callerMethod, invocation, matches);
        if (!ownerMatched.isEmpty()) {
            matches = ownerMatched;
        }

        List<String> argumentTypeHints = inferArgumentTypeHints(invocation.getArguments());
        if (!hasUsableTypeHint(argumentTypeHints)) {
            return matches;
        }

        List<MethodBlock> typedMatches = new ArrayList<MethodBlock>();
        for (MethodBlock candidate : matches) {
            if (matchesArgumentTypes(candidate.parameterTypeNames, argumentTypeHints)) {
                typedMatches.add(candidate);
            }
        }
        return typedMatches.isEmpty() ? matches : typedMatches;
    }

    private List<String> extractMethodParameterNameList(String parameters) {
        List<String> names = new ArrayList<String>();
        String[] parts = splitParameters(parameters);
        for (String part : parts) {
            String trimmed = part.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            String[] tokens = trimmed.split("\\s+");
            if (tokens.length == 0) {
                continue;
            }
            String candidate = tokens[tokens.length - 1].replace("...", "").trim();
            int annotationEnd = candidate.lastIndexOf(')');
            if (annotationEnd >= 0 && annotationEnd + 1 < candidate.length()) {
                candidate = candidate.substring(annotationEnd + 1);
            }
            if (candidate.matches("[A-Za-z_$][A-Za-z0-9_$]*")) {
                names.add(candidate);
            }
        }
        return names;
    }

    private List<String> extractMethodParameterTypeList(String parameters) {
        List<String> typeNames = new ArrayList<String>();
        String[] parts = splitParameters(parameters);
        for (String part : parts) {
            String trimmed = removeParameterAnnotations(part).trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            String[] tokens = trimmed.split("\\s+");
            if (tokens.length < 2) {
                continue;
            }
            StringBuilder typeBuilder = new StringBuilder();
            for (int index = 0; index < tokens.length - 1; index++) {
                String token = tokens[index];
                if ("final".equals(token)) {
                    continue;
                }
                if (typeBuilder.length() > 0) {
                    typeBuilder.append(' ');
                }
                typeBuilder.append(token);
            }
            typeNames.add(typeBuilder.toString().trim());
        }
        return typeNames;
    }

    private List<MethodBlock> filterByOwner(MethodBlock callerMethod,
                                            MyBatisJavaAstAnalyzer.Invocation invocation,
                                            List<MethodBlock> candidates) {
        Set<String> inferredOwners = inferCandidateOwners(callerMethod, invocation);
        if (inferredOwners.isEmpty()) {
            return Collections.emptyList();
        }
        List<MethodBlock> matches = new ArrayList<MethodBlock>();
        for (MethodBlock candidate : candidates) {
            String candidateOwner = simplifyOwnerName(candidate.ownerName);
            if (!candidateOwner.isEmpty() && inferredOwners.contains(candidateOwner)) {
                matches.add(candidate);
            }
        }
        return matches;
    }

    private Set<String> inferCandidateOwners(MethodBlock callerMethod, MyBatisJavaAstAnalyzer.Invocation invocation) {
        Set<String> owners = new LinkedHashSet<String>();
        if (invocation.getScope() != null && !invocation.getScope().trim().isEmpty()) {
            String scopedOwner = extractScopedOwnerName(invocation.getScope());
            if (!scopedOwner.isEmpty()) {
                owners.add(scopedOwner);
            }
        } else if (callerMethod != null) {
            boolean hasStaticImportOwner = false;
            List<String> staticImportedOwners = callerMethod.staticImportedMethodOwners.get(invocation.getMethodName());
            if (staticImportedOwners != null) {
                for (String owner : staticImportedOwners) {
                    String simplified = simplifyOwnerName(owner);
                    if (!simplified.isEmpty()) {
                        owners.add(simplified);
                        hasStaticImportOwner = true;
                    }
                }
            }
            for (String owner : callerMethod.staticWildcardImportOwners) {
                String simplified = simplifyOwnerName(owner);
                if (!simplified.isEmpty()) {
                    owners.add(simplified);
                    hasStaticImportOwner = true;
                }
            }
            if (!hasStaticImportOwner && callerMethod.ownerName != null && !callerMethod.ownerName.isEmpty()) {
                owners.add(simplifyOwnerName(callerMethod.ownerName));
            }
        }
        return owners;
    }

    private String extractScopedOwnerName(String scope) {
        if (scope == null) {
            return "";
        }
        String trimmed = scope.trim();
        if (trimmed.isEmpty() || trimmed.indexOf('(') >= 0) {
            return "";
        }
        String[] segments = trimmed.split("\\.");
        for (int index = segments.length - 1; index >= 0; index--) {
            String segment = segments[index].trim();
            if (!segment.isEmpty() && Character.isUpperCase(segment.charAt(0))) {
                return simplifyOwnerName(segment);
            }
        }
        return "";
    }

    private String simplifyOwnerName(String ownerName) {
        if (ownerName == null || ownerName.trim().isEmpty()) {
            return "";
        }
        String normalized = ownerName.trim();
        int nestedSeparator = normalized.lastIndexOf('.');
        if (nestedSeparator >= 0) {
            normalized = normalized.substring(nestedSeparator + 1);
        }
        return normalized;
    }

    private List<String> inferArgumentTypeHints(List<String> arguments) {
        List<String> hints = new ArrayList<String>();
        for (String argument : arguments) {
            hints.add(inferArgumentTypeHint(argument));
        }
        return hints;
    }

    private String inferArgumentTypeHint(String argument) {
        if (argument == null) {
            return "";
        }
        String trimmed = argument.trim();
        if (trimmed.isEmpty()) {
            return "";
        }
        Matcher castMatcher = Pattern.compile("^\\(([^)]+)\\)\\s*(.+)$").matcher(trimmed);
        if (castMatcher.find()) {
            return normalizeTypeName(castMatcher.group(1));
        }
        if (trimmed.startsWith("\"") && trimmed.endsWith("\"") && trimmed.length() >= 2) {
            return "String";
        }
        if (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length() >= 3) {
            return "char";
        }
        if ("true".equals(trimmed) || "false".equals(trimmed)) {
            return "boolean";
        }
        if (trimmed.matches("-?\\d+[lL]")) {
            return "long";
        }
        if (trimmed.matches("-?\\d+")) {
            return "int";
        }
        if (trimmed.matches("-?\\d+\\.\\d+[dDfF]?")) {
            return "double";
        }
        Matcher newMatcher = Pattern.compile("^new\\s+([A-Za-z_$][A-Za-z0-9_$.<>]*)\\s*\\(").matcher(trimmed);
        if (newMatcher.find()) {
            return normalizeTypeName(newMatcher.group(1));
        }
        return "";
    }

    private boolean hasUsableTypeHint(List<String> argumentTypeHints) {
        for (String hint : argumentTypeHints) {
            if (hint != null && !hint.isEmpty()) {
                return true;
            }
        }
        return false;
    }

    private boolean matchesArgumentTypes(List<String> parameterTypeNames, List<String> argumentTypeHints) {
        if (parameterTypeNames.size() != argumentTypeHints.size()) {
            return false;
        }
        for (int index = 0; index < parameterTypeNames.size(); index++) {
            String argumentHint = argumentTypeHints.get(index);
            if (argumentHint == null || argumentHint.isEmpty()) {
                continue;
            }
            if (!isCompatibleType(parameterTypeNames.get(index), argumentHint)) {
                return false;
            }
        }
        return true;
    }

    private boolean isCompatibleType(String parameterTypeName, String argumentTypeHint) {
        String parameterCanonical = canonicalTypeName(parameterTypeName);
        String argumentCanonical = canonicalTypeName(argumentTypeHint);
        return !parameterCanonical.isEmpty() && parameterCanonical.equals(argumentCanonical);
    }

    private String canonicalTypeName(String typeName) {
        String normalized = normalizeTypeName(typeName);
        if (normalized.isEmpty()) {
            return normalized;
        }
        if ("Integer".equals(normalized)) {
            return "int";
        }
        if ("Long".equals(normalized)) {
            return "long";
        }
        if ("Double".equals(normalized) || "Float".equals(normalized)) {
            return "double";
        }
        if ("Boolean".equals(normalized)) {
            return "boolean";
        }
        if ("Character".equals(normalized)) {
            return "char";
        }
        return normalized;
    }

    private String normalizeTypeName(String typeName) {
        if (typeName == null) {
            return "";
        }
        String normalized = removeParameterAnnotations(typeName)
                .replace("final ", "")
                .replace("...", "")
                .trim();
        int genericStart = normalized.indexOf('<');
        if (genericStart >= 0) {
            normalized = normalized.substring(0, genericStart);
        }
        while (normalized.endsWith("[]")) {
            normalized = normalized.substring(0, normalized.length() - 2);
        }
        int lastDot = normalized.lastIndexOf('.');
        if (lastDot >= 0 && lastDot + 1 < normalized.length()) {
            normalized = normalized.substring(lastDot + 1);
        }
        return normalized.trim();
    }

    private String removeParameterAnnotations(String value) {
        return value == null ? "" : value.replaceAll("@[A-Za-z_$][A-Za-z0-9_$.]*(?:\\([^)]*\\))?\\s*", " ");
    }

    private List<String> splitArguments(String arguments) {
        List<String> values = new ArrayList<String>();
        String[] split = splitParameters(arguments);
        for (String item : split) {
            String trimmed = item.trim();
            if (!trimmed.isEmpty()) {
                values.add(trimmed);
            }
        }
        return values;
    }

    private String[] splitParameters(String parameters) {
        List<String> parts = new ArrayList<String>();
        StringBuilder current = new StringBuilder();
        int angleDepth = 0;
        int parenDepth = 0;
        int bracketDepth = 0;
        for (int i = 0; i < parameters.length(); i++) {
            char currentChar = parameters.charAt(i);
            if (currentChar == '<') {
                angleDepth++;
            } else if (currentChar == '>') {
                angleDepth = Math.max(0, angleDepth - 1);
            } else if (currentChar == '(') {
                parenDepth++;
            } else if (currentChar == ')') {
                parenDepth = Math.max(0, parenDepth - 1);
            } else if (currentChar == '[') {
                bracketDepth++;
            } else if (currentChar == ']') {
                bracketDepth = Math.max(0, bracketDepth - 1);
            }

            if (currentChar == ',' && angleDepth == 0 && parenDepth == 0 && bracketDepth == 0) {
                parts.add(current.toString());
                current.setLength(0);
                continue;
            }
            current.append(currentChar);
        }
        if (current.length() > 0) {
            parts.add(current.toString());
        }
        return parts.toArray(new String[0]);
    }

    private String removeStringLiterals(String text) {
        return text.replaceAll("\"(?:\\\\.|[^\"\\\\])*\"", " ")
                .replaceAll("'(?:\\\\.|[^'\\\\])*'", " ");
    }

    private boolean isControlStatement(String line) {
        String trimmed = line.trim();
        return trimmed.startsWith("if ")
                || trimmed.startsWith("if(")
                || trimmed.startsWith("for ")
                || trimmed.startsWith("for(")
                || trimmed.startsWith("while ")
                || trimmed.startsWith("while(")
                || trimmed.startsWith("switch ")
                || trimmed.startsWith("switch(")
                || trimmed.startsWith("catch ")
                || trimmed.startsWith("catch(");
    }

    private int countBraceDelta(String text) {
        int delta = 0;
        boolean inSingleQuote = false;
        boolean inDoubleQuote = false;
        for (int i = 0; i < text.length(); i++) {
            char current = text.charAt(i);
            if (current == '\\' && i + 1 < text.length()) {
                i++;
                continue;
            }
            if (current == '\'' && !inDoubleQuote) {
                inSingleQuote = !inSingleQuote;
                continue;
            }
            if (current == '"' && !inSingleQuote) {
                inDoubleQuote = !inDoubleQuote;
                continue;
            }
            if (inSingleQuote || inDoubleQuote) {
                continue;
            }
            if (current == '{') {
                delta++;
            } else if (current == '}') {
                delta--;
            }
        }
        return delta;
    }

    private int countParenDelta(String text) {
        int delta = 0;
        boolean inSingleQuote = false;
        boolean inDoubleQuote = false;
        for (int i = 0; i < text.length(); i++) {
            char current = text.charAt(i);
            if (current == '\\' && i + 1 < text.length()) {
                i++;
                continue;
            }
            if (current == '\'' && !inDoubleQuote) {
                inSingleQuote = !inSingleQuote;
                continue;
            }
            if (current == '"' && !inSingleQuote) {
                inDoubleQuote = !inDoubleQuote;
                continue;
            }
            if (inSingleQuote || inDoubleQuote) {
                continue;
            }
            if (current == '(') {
                delta++;
            } else if (current == ')') {
                delta--;
            }
        }
        return delta;
    }

    private int countLines(String text) {
        int lines = 0;
        for (int i = 0; i < text.length(); i++) {
            if (text.charAt(i) == '\n') {
                lines++;
            }
        }
        return lines;
    }

    private String normalize(String value) {
        return value == null ? "" : value.toLowerCase(Locale.ROOT);
    }

    private static final class MethodBlock {
        private final String ownerName;
        private final String methodName;
        private final String parameters;
        private final List<String> parameterTypeNames;
        private final String body;
        private final int startLine;
        private final String filePath;
        private final Map<String, List<String>> staticImportedMethodOwners;
        private final List<String> staticWildcardImportOwners;
        private final List<MyBatisJavaAstAnalyzer.Invocation> invocations;
        private final MyBatisJavaAstAnalyzer.AstHelperSummary astSummary;

        private MethodBlock(String ownerName, String methodName, String parameters,
                            List<String> parameterTypeNames,
                            String body, int startLine,
                            String filePath,
                            Map<String, List<String>> staticImportedMethodOwners,
                            List<String> staticWildcardImportOwners,
                            List<MyBatisJavaAstAnalyzer.Invocation> invocations,
                            MyBatisJavaAstAnalyzer.AstHelperSummary astSummary) {
            this.ownerName = ownerName;
            this.methodName = methodName;
            this.parameters = parameters;
            this.parameterTypeNames = parameterTypeNames;
            this.body = body;
            this.startLine = startLine;
            this.filePath = filePath;
            this.staticImportedMethodOwners = staticImportedMethodOwners;
            this.staticWildcardImportOwners = staticWildcardImportOwners;
            this.invocations = invocations;
            this.astSummary = astSummary;
        }
    }

    private static final class PendingSource {
        private final String filePath;

        private PendingSource(String filePath) {
            this.filePath = filePath;
        }
    }

    private static final class ProviderMethodBinding {
        private final String ownerName;
        private final String methodName;

        private ProviderMethodBinding(String ownerName, String methodName) {
            this.ownerName = ownerName == null ? "" : ownerName;
            this.methodName = methodName;
        }

        private boolean matches(MethodBlock methodBlock) {
            if (methodBlock == null) {
                return false;
            }
            if (!ownerName.isEmpty() && !ownerName.equals(methodBlock.ownerName)) {
                return false;
            }
            return methodName == null || methodName.isEmpty() || methodName.equals(methodBlock.methodName);
        }
    }

    private static final class HelperSummary {
        private boolean taintPreserving;
        private boolean whitelistGuarded;
        private int taintedParameterIndex = -1;
    }

    private static final class HelperCallAnalysis {
        private boolean whitelistGuarded;
        private String taintedVariable;
    }
}
