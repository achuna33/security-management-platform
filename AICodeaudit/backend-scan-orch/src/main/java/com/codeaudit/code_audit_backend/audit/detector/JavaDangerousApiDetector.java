package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Lightweight Java source detector for dangerous APIs that the default artifact
 * scanner can run without a full call graph.
 */
public class JavaDangerousApiDetector implements SecurityIssueDetector {

    private static final Pattern REQUEST_SOURCE_PATTERN = Pattern.compile(
            "(?i)\\b(?:request|req)\\s*\\.\\s*(?:getParameter|getParameterValues|getParameterMap|getHeader|getCookies|getInputStream|getReader)\\s*\\("
                    // J04-1：JFinal getPara 系（无接收者调用）与 Vert.x getParam/getFormAttribute（任意接收者）
                    + "|\\bgetPara(?:Map|Values)?\\s*\\("
                    + "|\\.\\s*getParam\\s*\\("
                    + "|\\.\\s*getFormAttribute\\s*\\("
    );
    private static final Pattern FRAMEWORK_SOURCE_PARAMETER_PATTERN = Pattern.compile(
            "(?i)@(?:[A-Za-z_$][A-Za-z0-9_$]*\\.)*(?:RequestParam|PathVariable|RequestHeader|CookieValue|RequestBody|ModelAttribute|MatrixVariable|RequestPart"
                    + "|QueryParam|FormParam|HeaderParam|CookieParam|PathParam|BeanParam)\\b"
    );
    /** Solon @Param（org.noear.solon.annotation.Param；与 MyBatis @Param 同名，文件级 FQN 防护）。 */
    private static final Pattern SOLON_PARAM_PATTERN = Pattern.compile(
            "(?i)@(?:[A-Za-z_$][A-Za-z0-9_$]*\\.)*Param\\b"
    );
    private static final Pattern CLASS_PATTERN = Pattern.compile(
            "\\bclass\\s+([A-Za-z_$][A-Za-z0-9_$]*)(?:\\s+extends\\s+([A-Za-z_$][A-Za-z0-9_$.]*))?"
    );
    private static final Pattern ASSIGNMENT_PATTERN = Pattern.compile("(?s)^\\s*(.+?)\\s*=\\s*(.+?)\\s*;?\\s*$");
    private static final Pattern LOCAL_CALL_PATTERN = Pattern.compile(
            "\\b(?:[A-Za-z_$][A-Za-z0-9_$]*\\s*\\.\\s*)?([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\((.*)\\)"
    );
    private static final Pattern COLLECTION_ADD_PATTERN = Pattern.compile(
            "\\b([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\.\\s*add\\s*\\((.*)\\)"
    );

    // ---- L4 深化（2026-11 链横评）：跨行对象污点（builder 链 / Map.put / setter 注入）----

    /** Map.put 污点值 → 容器对象污点（bizContent.put(k, tainted) 后 bizContent.toString() 携带污点）。 */
    private static final Pattern MAP_PUT_PATTERN = Pattern.compile(
            "\\b([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\.\\s*put\\s*\\((.*)\\)"
    );

    /**
     * setter/with 族独立语句注入污点 → receiver 污点（request.setBizContent(tainted)、
     * builder.withQuery(tainted)）。仅行首 receiver 形态（无赋值），链式点开头行由 builder 状态机处理。
     */
    private static final Pattern SETTER_STATEMENT_PATTERN = Pattern.compile(
            "^\\s*\\b([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\.\\s*(?:set|with|add|put|object|bucket|stream|query)\\w*\\s*\\((.*)\\)\\s*;?\\s*$"
    );

    /** builder 构造起点：{@code X = A.builder()} / {@code X = new ABuilder(...)}。 */
    private static final Pattern BUILDER_START_PATTERN = Pattern.compile(
            "\\b([A-Za-z_$][A-Za-z0-9_$]*)\\s*=\\s*(?:[\\w.$]+\\s*\\.\\s*builder\\s*\\(\\s*\\)|new\\s+[\\w.$]*Builder\\b)"
    );
    private static final Pattern COMMAND_SINK_PATTERN = Pattern.compile(
            "(?:Runtime\\s*\\.\\s*getRuntime\\s*\\(\\s*\\)\\s*\\.\\s*exec"
                    + "|[A-Za-z_$][A-Za-z0-9_$]*\\s*\\.\\s*exec"
                    + "|new\\s+ProcessBuilder)\\s*\\("
    );
    private static final Pattern PATH_READ_SINK_PATTERN = Pattern.compile(
            "(?:Files\\s*\\.\\s*(?:readAllBytes|readAllLines|lines|newInputStream)"
                    + "|new\\s+(?:[A-Za-z_$][A-Za-z0-9_$]*\\.)*(?:FileInputStream|FileReader|RandomAccessFile))\\s*\\("
    );
    private static final Pattern FILE_WRITE_SINK_PATTERN = Pattern.compile(
            "(?:Files\\s*\\.\\s*(?:write|writeString|newOutputStream)"
                    + "|new\\s+(?:[A-Za-z_$][A-Za-z0-9_$]*\\.)*(?:FileOutputStream|FileWriter|PrintWriter))\\s*\\("
    );
    private static final Pattern OBJECT_INPUT_STREAM_PATTERN = Pattern.compile(
            "new\\s+java\\.io\\.ObjectInputStream\\s*\\(|new\\s+ObjectInputStream\\s*\\("
    );
    private static final Pattern OBJECT_INPUT_STREAM_DECLARATION_PATTERN = Pattern.compile(
            "\\b(?:[A-Za-z_$][A-Za-z0-9_$]*\\.)*ObjectInputStream\\s+([A-Za-z_$][A-Za-z0-9_$]*)\\s*="
    );
    private static final Pattern READ_OBJECT_PATTERN = Pattern.compile(
            "\\b([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\.\\s*readObject\\s*\\("
    );
    private static final Pattern ANY_READ_OBJECT_PATTERN = Pattern.compile("\\.\\s*readObject\\s*\\(");
    private static final Pattern STRING_LITERAL_PATTERN = Pattern.compile(
            "\"(?:\\\\.|[^\\\\\"])*\"|'(?:\\\\.|[^\\\\'])*'"
    );
    private static final Pattern IDENTIFIER_PATTERN = Pattern.compile("[A-Za-z_$][A-Za-z0-9_$]*");
    /** 弱算法字面量：getInstance("MD5"/"SHA-1"/"DES"/"RC4"…) 形态，捕获算法名。 */
    private static final Pattern WEAK_DIGEST_LITERAL_PATTERN = Pattern.compile(
            "(?:MessageDigest|Cipher|Mac)\\s*\\.\\s*getInstance\\s*\\(\\s*\"(MD5|SHA-1|SHA1|MD2|MD4|DES|DESede|3DES|RC4|ARCFOUR|Blowfish|HmacMD5|HmacSHA1)\""
    );

    // ---- L4 非 SQL sink（2026-11 链横评补充：mall 真实 miss 中的 ES/SSRF/上传面）----

    /** 出站 HTTP：RestTemplate/WebClient/OkHttp/Hutool/第三方 SDK client（alipayClient.execute 等）。 */
    private static final Pattern HTTP_OUTBOUND_SINK_PATTERN = Pattern.compile(
            "\\.(?:getForEntity|postForEntity|getForObject|postForObject|exchange|newCall|execute)\\s*\\("
                    + "|\\bHttpUtil\\s*\\.\\s*(?:get|post)\\s*\\("
                    + "|\\bWebClient\\s*\\.");

    /** 对象存储/本地落盘上传：MultipartFile.transferTo / minioClient.putObject / ossClient.putObject。 */
    private static final Pattern FILE_UPLOAD_SINK_PATTERN = Pattern.compile(
            "\\.(?:transferTo|putObject|uploadFile|upload)\\s*\\(");

    /** Elasticsearch 查询构造：elasticsearchTemplate.search / QueryBuilders.* / NativeSearchQueryBuilder。 */
    private static final Pattern ES_QUERY_SINK_PATTERN = Pattern.compile(
            "\\belasticsearchTemplate\\s*\\.\\s*(?:search|save)\\s*\\("
                    + "|\\bQueryBuilders\\s*\\.\\s*\\w+\\s*\\("
                    + "|\\bNativeSearchQueryBuilder\\b");

    /** 检测产物：findings + 本文件内"被污点实参调用的方法名"（跨文件摘要聚合用）。 */
    private static final class DetectionOutcome {
        final List<VulnerabilityDTO> findings;
        final Set<String> taintedMethodNames;

        DetectionOutcome(List<VulnerabilityDTO> findings, Set<String> taintedMethodNames) {
            this.findings = findings;
            this.taintedMethodNames = taintedMethodNames;
        }
    }

    @Override
    public List<VulnerabilityDTO> detect(String code, String language, String filePath) {
        return detectInternal(code, language, filePath, java.util.Collections.<String>emptySet()).findings;
    }

    /**
     * L4 深化：跨文件污点摘要入口——{@code externallyTaintedMethods}（其它文件的
     * 污点实参调用名聚合）并入本文件的 pendingTaintedMethods 初值，使分文件实现的
     * Service 方法（Controller 调用点在另一文件）形参获得污点。
     */
    @Override
    public List<VulnerabilityDTO> detect(String code, String language, String filePath,
                                         Set<String> externallyTaintedMethods) {
        return detectInternal(code, language, filePath,
                externallyTaintedMethods == null
                        ? java.util.Collections.<String>emptySet() : externallyTaintedMethods).findings;
    }

    /** 摘要收集：本文件内被污点实参调用的方法名（供调用方跨文件聚合）。 */
    @Override
    public Set<String> collectTaintedMethodNames(String code, String language, String filePath) {
        return detectInternal(code, language, filePath, java.util.Collections.<String>emptySet())
                .taintedMethodNames;
    }

    private DetectionOutcome detectInternal(String code, String language, String filePath,
                                            Set<String> externallyTaintedMethods) {
        List<VulnerabilityDTO> findings = new ArrayList<VulnerabilityDTO>();
        Set<String> allTaintedMethods = new HashSet<String>();
        if (!isJava(language, filePath) || code == null || code.trim().isEmpty()) {
            return new DetectionOutcome(findings, allTaintedMethods);
        }

        String[] lines = code.split("\\r?\\n", -1);
        Set<String> pendingTaintedMethods = new HashSet<String>(externallyTaintedMethods);
        Set<String> fingerprints = new HashSet<String>();
        // J04-1：文件级 Solon 探测——@Param 与 MyBatis 同名，仅在 Solon 文件内按绑定注解处理
        boolean solonFile = code.contains("org.noear.solon");

        for (int pass = 0; pass < 3; pass++) {
            int before = findings.size() + pendingTaintedMethods.size();
            scanPass(lines, findings, fingerprints, pendingTaintedMethods, filePath, solonFile);
            if (findings.size() + pendingTaintedMethods.size() == before) {
                break;
            }
        }
        // 摘要口径：本文件"新增"的污点调用名（外部传入的不回传，避免自增放大）
        for (String name : pendingTaintedMethods) {
            if (!externallyTaintedMethods.contains(name)) {
                allTaintedMethods.add(name);
            }
        }
        return new DetectionOutcome(findings, allTaintedMethods);
    }

    private void scanPass(String[] lines,
                          List<VulnerabilityDTO> findings,
                          Set<String> fingerprints,
                          Set<String> pendingTaintedMethods,
                          String filePath,
                          boolean solonFile) {
        Set<String> taintedVariables = new HashSet<String>();
        Set<String> taintedFields = new HashSet<String>();
        Set<String> deserializerVariables = new HashSet<String>();
        String currentMethod = "";
        String methodDeclarationBuffer = "";
        String pendingDeserializerAssignmentVariable = null;
        String pendingBuilderVar = null;
        boolean frameworkActionClass = false;

        for (int i = 0; i < lines.length; i++) {
            String line = stripLineComment(lines[i]);
            Matcher classMatcher = CLASS_PATTERN.matcher(line);
            if (classMatcher.find()) {
                String className = classMatcher.group(1);
                String parentName = classMatcher.group(2);
                frameworkActionClass = className.endsWith("Action")
                        || className.endsWith("Controller")
                        || (parentName != null && (parentName.endsWith("ActionSupport")
                        || parentName.endsWith("BaseController")
                        // Spring XML 表单控制器：onSubmit(form) 形参即远端输入载体
                        || parentName.endsWith("SimpleFormController")));
            }
            MethodDeclaration method = null;
            if (!methodDeclarationBuffer.isEmpty()) {
                methodDeclarationBuffer = methodDeclarationBuffer + " " + line.trim();
                if (hasBalancedParentheses(methodDeclarationBuffer)) {
                    method = methodDeclaration(methodDeclarationBuffer, frameworkActionClass, solonFile);
                    methodDeclarationBuffer = "";
                }
            } else if (looksLikeMethodDeclarationStart(line)) {
                if (hasBalancedParentheses(line)) {
                    method = methodDeclaration(line, frameworkActionClass, solonFile);
                } else {
                    methodDeclarationBuffer = line.trim();
                }
            }
            if (method != null) {
                currentMethod = method.name;
                taintedVariables.clear();
                deserializerVariables.clear();
                pendingBuilderVar = null;
                taintedVariables.addAll(method.taintedParameters);
                if (pendingTaintedMethods.contains(method.name)) {
                    taintedVariables.addAll(method.parameters);
                }
            }

            // L4 深化：builder 链跨行污点——X = A.builder()/new XBuilder() 起，链式续行
            // （点开头）行内含污点变量 → X 污点（PutObjectArgs.builder().object(tainted)...build() 形态）；
            // .build() 或语句终结（分号）后结束跟踪。
            Matcher builderStart = BUILDER_START_PATTERN.matcher(line);
            if (builderStart.find()) {
                pendingBuilderVar = builderStart.group(1);
            } else if (pendingBuilderVar != null) {
                String trimmed = line.trim();
                if (trimmed.startsWith(".")) {
                    if (!isSanitizedExpression(line)
                            && isTaintedExpression(line, taintedVariables, taintedFields)) {
                        taintedVariables.add(pendingBuilderVar);
                    }
                }
                if (line.contains(".build(") || trimmed.endsWith(";")) {
                    pendingBuilderVar = null;
                }
            }

            // L4 深化：setter/with 独立语句注入污点 → receiver 污点
            Matcher setterStatement = SETTER_STATEMENT_PATTERN.matcher(line);
            if (setterStatement.matches()
                    && isTaintedExpression(setterStatement.group(2), taintedVariables, taintedFields)) {
                taintedVariables.add(setterStatement.group(1));
                taintedFields.add(setterStatement.group(1));
            }

            clearTaintAfterRejectionGuard(lines, i, taintedVariables, taintedFields);
            detectSinks(findings, fingerprints, filePath, i + 1, currentMethod,
                    line, taintedVariables, taintedFields, deserializerVariables);
            detectWeakCryptoLiteral(findings, fingerprints, filePath, i + 1, currentMethod, line);
            if (pendingDeserializerAssignmentVariable != null
                    && OBJECT_INPUT_STREAM_PATTERN.matcher(line).find()
                    && isTaintedExpression(line, taintedVariables, taintedFields)) {
                deserializerVariables.add(pendingDeserializerAssignmentVariable);
                pendingDeserializerAssignmentVariable = null;
            }
            Matcher deserializerDeclaration = OBJECT_INPUT_STREAM_DECLARATION_PATTERN.matcher(line);
            if (deserializerDeclaration.find()) {
                pendingDeserializerAssignmentVariable = deserializerDeclaration.group(1);
            }
            updateTaintState(line, taintedVariables, taintedFields, deserializerVariables);
            collectTaintedCalls(line, taintedVariables, taintedFields, pendingTaintedMethods);
        }
    }

    /**
     * 弱加密算法字面量检测：只有当弱算法名以字符串字面量出现时才告警。
     * 取代调用图版弱加密规则（该方法签名粒度无法区分 SHA-256/MD5 参数值，
     * 曾把所有 MessageDigest/Cipher 使用一律报为弱加密）。
     */
    private void detectWeakCryptoLiteral(List<VulnerabilityDTO> findings,
                                         Set<String> fingerprints,
                                         String filePath,
                                         int lineNumber,
                                         String methodName,
                                         String line) {
        if (line == null) {
            return;
        }
        Matcher weakDigest = WEAK_DIGEST_LITERAL_PATTERN.matcher(line);
        if (weakDigest.find()) {
            addFinding(findings, fingerprints, "INSECURE_ENCRYPTION", "medium",
                    "使用弱哈希/加密算法 " + weakDigest.group(1) + "（存在碰撞/破解风险）",
                    "改用 SHA-256/SHA-3 哈希或 AES-GCM/ChaCha20-Poly1305 加密",
                    "java-weak-crypto-literal", filePath, lineNumber, methodName);
        }
    }

    private void detectSinks(List<VulnerabilityDTO> findings,
                             Set<String> fingerprints,
                             String filePath,
                             int lineNumber,
                             String methodName,
                             String line,
                             Set<String> taintedVariables,
                             Set<String> taintedFields,
                             Set<String> deserializerVariables) {
        if (isTaintedSink(line, COMMAND_SINK_PATTERN, taintedVariables, taintedFields)) {
            addFinding(findings, fingerprints, "COMMAND_INJECTION", "high",
                    "可能的命令注入漏洞：用户可控数据进入系统命令执行 API。",
                    "固定可执行文件和参数模板；对允许的参数做白名单映射，避免拼接 shell 命令。",
                    "java-command-injection", filePath, lineNumber, methodName);
        }
        if (isTaintedSink(line, PATH_READ_SINK_PATTERN, taintedVariables, taintedFields)) {
            addFinding(findings, fingerprints, "PATH_TRAVERSAL", "high",
                    "可能的路径遍历漏洞：用户可控路径进入文件读取 API。",
                    "将外部文件标识映射到服务端白名单路径，并校验规范化后的路径仍位于允许目录内。",
                    "java-path-traversal", filePath, lineNumber, methodName);
        }
        if (isTaintedSink(line, FILE_WRITE_SINK_PATTERN, taintedVariables, taintedFields)) {
            addFinding(findings, fingerprints, "ARBITRARY_FILE_WRITE", "high",
                    "可能的任意文件写入漏洞：用户可控路径进入文件写入 API。",
                    "使用白名单文件名或服务端生成路径，禁止外部输入直接决定写入目标。",
                    "java-arbitrary-file-write", filePath, lineNumber, methodName);
        }

        if (OBJECT_INPUT_STREAM_PATTERN.matcher(line).find()
                && ANY_READ_OBJECT_PATTERN.matcher(line).find()
                && isTaintedExpression(line, taintedVariables, taintedFields)) {
            addFinding(findings, fingerprints, "UNSAFE_DESERIALIZATION", "critical",
                    "可能的不安全反序列化漏洞：用户可控输入进入 ObjectInputStream.readObject。",
                    "避免反序列化不可信数据；必须使用 ObjectInputFilter 或类型白名单限制可反序列化类型。",
                    "java-unsafe-deserialization", filePath, lineNumber, methodName);
        }

        Matcher readObject = READ_OBJECT_PATTERN.matcher(line);
        while (readObject.find()) {
            if (deserializerVariables.contains(readObject.group(1))) {
                addFinding(findings, fingerprints, "UNSAFE_DESERIALIZATION", "critical",
                        "可能的不安全反序列化漏洞：用户可控输入进入 ObjectInputStream.readObject。",
                        "避免反序列化不可信数据；必须使用 ObjectInputFilter 或类型白名单限制可反序列化类型。",
                        "java-unsafe-deserialization", filePath, lineNumber, methodName);
            }
        }

        // L4 非 SQL sink：出站 HTTP（SSRF 面）
        if (isTaintedSink(line, HTTP_OUTBOUND_SINK_PATTERN, taintedVariables, taintedFields)) {
            addFinding(findings, fingerprints, "SSRF", "high",
                    "可能的服务端请求伪造（SSRF）漏洞：用户可控数据进入出站 HTTP 请求。",
                    "不要直接请求用户输入的 URL/参数；使用域名白名单，禁止内网、环回、云元数据地址。",
                    "java-ssrf", filePath, lineNumber, methodName);
        }
        // L4 非 SQL sink：对象存储上传（原始文件名/路径污点）
        if (isTaintedSink(line, FILE_UPLOAD_SINK_PATTERN, taintedVariables, taintedFields)) {
            addFinding(findings, fingerprints, "ARBITRARY_FILE_UPLOAD", "high",
                    "可能的任意文件上传漏洞：用户可控文件名/路径进入对象存储或本地落盘。",
                    "服务端重命名（UUID/哈希）落盘；校验扩展名与内容类型白名单，禁止保留原始文件名。",
                    "java-arbitrary-file-upload", filePath, lineNumber, methodName);
        }
        // L4 非 SQL sink：Elasticsearch 查询构造（DSL 注入面）
        if (isTaintedSink(line, ES_QUERY_SINK_PATTERN, taintedVariables, taintedFields)) {
            addFinding(findings, fingerprints, "NOSQL_INJECTION", "medium",
                    "可能的 Elasticsearch 查询注入：用户可控输入进入 ES 查询 DSL 构造。",
                    "对搜索词仅做 term/match 参数化传递，禁止拼接 query DSL；对聚合字段名做白名单。",
                    "java-es-injection", filePath, lineNumber, methodName);
        }
    }

    private void updateTaintState(String line,
                                  Set<String> taintedVariables,
                                  Set<String> taintedFields,
                                  Set<String> deserializerVariables) {
        Matcher collectionAdd = COLLECTION_ADD_PATTERN.matcher(line);
        while (collectionAdd.find()) {
            if (isTaintedExpression(collectionAdd.group(2), taintedVariables, taintedFields)) {
                taintedVariables.add(collectionAdd.group(1));
            }
        }

        // L4 深化：Map.put 污点值 → 容器对象污点（与 collection.add 同口径）
        Matcher mapPut = MAP_PUT_PATTERN.matcher(line);
        while (mapPut.find()) {
            if (isTaintedExpression(mapPut.group(2), taintedVariables, taintedFields)) {
                taintedVariables.add(mapPut.group(1));
                taintedFields.add(mapPut.group(1));
            }
        }

        Assignment assignment = parseAssignment(line);
        if (assignment == null) {
            return;
        }

        boolean taintedExpression = !isSanitizedExpression(assignment.expression)
                && isTaintedExpression(assignment.expression, taintedVariables, taintedFields);
        taintedVariables.remove(assignment.variableName);
        deserializerVariables.remove(assignment.variableName);
        if (taintedExpression) {
            taintedVariables.add(assignment.variableName);
            if (isFieldAssignment(assignment.leftHandSide) || !isDeclaredLocal(assignment.leftHandSide)) {
                taintedFields.add(assignment.variableName);
            }
        }
        if (OBJECT_INPUT_STREAM_PATTERN.matcher(assignment.expression).find()
                && isTaintedExpression(assignment.expression, taintedVariables, taintedFields)) {
            deserializerVariables.add(assignment.variableName);
        }
    }

    private void collectTaintedCalls(String line,
                                     Set<String> taintedVariables,
                                     Set<String> taintedFields,
                                     Set<String> pendingTaintedMethods) {
        if (line == null || line.contains("new ") || line.contains("if ")
                || COMMAND_SINK_PATTERN.matcher(line).find()
                || PATH_READ_SINK_PATTERN.matcher(line).find()
                || FILE_WRITE_SINK_PATTERN.matcher(line).find()
                || OBJECT_INPUT_STREAM_PATTERN.matcher(line).find()) {
            return;
        }
        Matcher matcher = LOCAL_CALL_PATTERN.matcher(line);
        while (matcher.find()) {
            String name = matcher.group(1);
            if (isControlKeyword(name) || "getParameter".equals(name) || "getHeader".equals(name)
                    || "getInputStream".equals(name) || "get".equals(name) || "add".equals(name)) {
                continue;
            }
            if (isTaintedExpression(matcher.group(2), taintedVariables, taintedFields)) {
                pendingTaintedMethods.add(name);
            }
        }
    }

    /** Spring XML 表单生命周期方法（SimpleFormController 系）：表单对象形参承载远端输入。 */
    private static final Set<String> SPRING_FORM_LIFECYCLE_METHODS = new HashSet<String>(Arrays.asList(
            "onSubmit", "handleRequestInternal", "doSubmitAction", "formBackingObject",
            "onBindAndValidate", "doExecute"));

    /** 拒绝式校验守卫：if (x.contains(..)|matches|startsWith|endsWith(...)) 块内 return/throw。 */
    private static final Pattern REJECTION_GUARD_PATTERN = Pattern.compile(
            "if\\s*\\([^)]*?\\b([A-Za-z_$][A-Za-z0-9_$]*)\\s*\\.\\s*"
                    + "(?:contains|matches|startsWith|endsWith|equalsIgnoreCase)\\s*\\("
    );

    /**
     * 若第 guardIndex 行是「拒绝式校验守卫」（对某变量做包含/匹配断言，块体提前 return/throw），
     * 则该变量通过校验后的代码不再视为污点（Netty channelRead 消息经白名单校验即净）。
     */
    private void clearTaintAfterRejectionGuard(String[] lines, int guardIndex,
                                               Set<String> taintedVariables, Set<String> taintedFields) {
        String line = lines[guardIndex];
        Matcher guard = REJECTION_GUARD_PATTERN.matcher(line);
        if (!guard.find()) {
            return;
        }
        String variable = guard.group(1);
        // 前向看守卫块体（到花括号闭合）：含 return/throw 才是拒绝式守卫
        int depth = 0;
        boolean opened = false;
        for (int j = guardIndex; j < Math.min(lines.length, guardIndex + 12); j++) {
            String text = lines[j];
            for (int k = 0; k < text.length(); k++) {
                char c = text.charAt(k);
                if (c == '{') {
                    depth++;
                    opened = true;
                } else if (c == '}') {
                    depth--;
                }
            }
            String code = stripLineComment(text);
            if (j > guardIndex && (code.contains("return") || code.contains("throw"))) {
                taintedVariables.remove(variable);
                taintedFields.remove(variable);
                return;
            }
            if (opened && depth <= 0) {
                return;
            }
        }
    }

    private boolean isTaintedSink(String line,
                                  Pattern sinkPattern,
                                  Set<String> taintedVariables,
                                  Set<String> taintedFields) {
        Matcher matcher = sinkPattern.matcher(line);
        if (!matcher.find()) {
            return false;
        }
        String arguments = argumentsAfter(line, matcher.end());
        return !isSanitizedExpression(arguments) && isTaintedExpression(arguments, taintedVariables, taintedFields);
    }

    private boolean isTaintedExpression(String expression, Set<String> taintedVariables, Set<String> taintedFields) {
        String text = expression != null ? expression : "";
        if (REQUEST_SOURCE_PATTERN.matcher(text).find()) {
            return true;
        }
        String literalFree = removeStringLiterals(text);
        if (containsAnyIdentifier(literalFree, taintedVariables)
                || containsAnyIdentifier(literalFree, taintedFields)
                || containsAnyGetterForField(literalFree, taintedFields)) {
            return true;
        }
        // 表单绑定 getter：污染载体（形参/字段）上的 getxxx() 即远端输入（Spring XML onSubmit(form).getHost()）
        return containsGetterCallOnAny(literalFree, taintedVariables)
                || containsGetterCallOnAny(literalFree, taintedFields);
    }

    private boolean containsGetterCallOnAny(String text, Set<String> identifiers) {
        if (text == null || identifiers == null || identifiers.isEmpty()) {
            return false;
        }
        for (String identifier : identifiers) {
            if (identifier == null || identifier.isEmpty()) {
                continue;
            }
            int index = text.indexOf(identifier + ".");
            while (index >= 0) {
                int after = index + identifier.length() + 1;
                if (after + 3 < text.length()
                        && text.regionMatches(after, "get", 0, 3)
                        && Character.isUpperCase(text.charAt(after + 3))) {
                    return true;
                }
                index = text.indexOf(identifier + ".", index + 1);
            }
        }
        return false;
    }

    private boolean isSanitizedExpression(String expression) {
        String text = expression != null ? expression : "";
        return text.contains(".getFileName()")
                || text.contains(".normalize()")
                || text.contains("ObjectInputFilter")
                || text.contains("setObjectInputFilter");
    }

    private Assignment parseAssignment(String line) {
        Matcher matcher = ASSIGNMENT_PATTERN.matcher(line != null ? line : "");
        if (!matcher.matches()) {
            return null;
        }
        String variableName = lastIdentifier(matcher.group(1));
        if (variableName == null || "return".equals(variableName)) {
            return null;
        }
        return new Assignment(matcher.group(1), variableName, matcher.group(2));
    }

    private String lastIdentifier(String text) {
        Matcher matcher = IDENTIFIER_PATTERN.matcher(text != null ? text : "");
        String last = null;
        while (matcher.find()) {
            last = matcher.group();
        }
        return last;
    }

    private MethodDeclaration methodDeclaration(String line, boolean frameworkActionClass, boolean solonFile) {
        String text = line != null ? line.trim() : "";
        int open = text.indexOf('(');
        int close = matchingCloseParen(text, open);
        if (open <= 0 || close <= open) {
            return null;
        }
        String name = lastIdentifier(text.substring(0, open));
        if (isControlKeyword(name)) {
            return null;
        }
        String parametersText = text.substring(open + 1, close);
        List<String> parameters = parameterNames(parametersText);
        List<String> taintedParameters = taintedParameterNames(parametersText, solonFile);
        if (frameworkActionClass && name.startsWith("set") && parameters.size() == 1) {
            taintedParameters.add(parameters.get(0));
        }
        // J04-1：Netty 入站入口 channelRead/messageReceived——首参 ctx 为载体，消息形参按远端输入标污
        if (("channelRead".equals(name) || "messageReceived".equals(name))
                && parametersText.contains("ChannelHandlerContext") && parameters.size() >= 2) {
            for (int i = 1; i < parameters.size(); i++) {
                taintedParameters.add(parameters.get(i));
            }
        }
        // Spring XML 表单生命周期：onSubmit(DiagForm form) 等——非 JDK 前缀的 POJO 形参即表单绑定载体
        if (frameworkActionClass && SPRING_FORM_LIFECYCLE_METHODS.contains(name)) {
            taintedParameters.addAll(formObjectParameterNames(parametersText));
        }
        // L4 深化（2026-11 链横评）：Controller/Action 方法形参的框架默认绑定语义——
        // 裸 String/原始类型形参（无注解即默认请求绑定，AlipayController.query(String,String) 形态）
        // 与非 JDK POJO 形参（MultipartFile 等绑定载体）均为远端输入。注入类框架形参
        // （HttpServletRequest/Response 等）为 JDK 前缀或白名单，不在此列。
        if (frameworkActionClass) {
            taintedParameters.addAll(boundValueParameterNames(parametersText));
            taintedParameters.addAll(formObjectParameterNames(parametersText));
        }
        return new MethodDeclaration(name, parameters, taintedParameters);
    }

    /**
     * L4 深化：Controller/Action 裸 String/原始类型（含包装类）形参——框架默认绑定即输入。
     * 排除注入型参数（HttpServletRequest/Response、Model/ModelMap、BindingResult、Principal、
     * Locale/TimeZone、MultipartFile 已由 POJO 路径覆盖）。
     */
    private List<String> boundValueParameterNames(String parameters) {
        List<String> names = new ArrayList<String>();
        if (parameters == null || parameters.trim().isEmpty()) {
            return names;
        }
        for (String part : parameters.split(",")) {
            String trimmed = part.trim();
            String name = lastIdentifier(trimmed);
            if (name == null || name.isEmpty()) {
                continue;
            }
            String type = trimmed.substring(0, trimmed.length() - name.length()).trim();
            if (type.isEmpty()) {
                continue;
            }
            String baseType = type.replaceAll("\\[\\]$", "").split("<")[0].trim();
            if (isBoundValueType(baseType) && !INJECTED_PARAM_TYPES.contains(baseType)) {
                names.add(name);
            }
        }
        return names;
    }

    private static boolean isBoundValueType(String baseType) {
        if (baseType.startsWith("java.") || baseType.startsWith("javax.") || baseType.startsWith("jakarta.")) {
            // 仅认 String/原始/包装；其余 JDK 类型（Locale/BigInteger 等）不标
            return "String".equals(baseType) || "java.lang.String".equals(baseType)
                    || PRIMITIVE_WRAPPERS.contains(baseType);
        }
        return PRIMITIVES.contains(baseType);
    }

    private static final Set<String> PRIMITIVES = new HashSet<String>(Arrays.asList(
            "int", "long", "short", "byte", "float", "double", "boolean", "char"));

    private static final Set<String> PRIMITIVE_WRAPPERS = new HashSet<String>(Arrays.asList(
            "Integer", "Long", "Short", "Byte", "Float", "Double", "Boolean", "Character",
            "java.lang.Integer", "java.lang.Long", "java.lang.Short", "java.lang.Byte",
            "java.lang.Float", "java.lang.Double", "java.lang.Boolean", "java.lang.Character"));

    /** 框架注入型形参（非用户输入），boundValue 判定时排除。 */
    private static final Set<String> INJECTED_PARAM_TYPES = new HashSet<String>(Arrays.asList(
            "HttpServletRequest", "HttpServletResponse", "javax.servlet.http.HttpServletRequest",
            "javax.servlet.http.HttpServletResponse", "jakarta.servlet.http.HttpServletRequest",
            "jakarta.servlet.http.HttpServletResponse", "Model", "ModelMap", "BindingResult",
            "Errors", "Principal", "java.security.Principal", "Locale", "java.util.Locale",
            "SessionStatus", "RedirectAttributes"));

    private int matchingCloseParen(String text, int open) {
        if (text == null || open < 0 || open >= text.length() || text.charAt(open) != '(') {
            return -1;
        }
        int depth = 0;
        char quote = 0;
        boolean escaped = false;
        for (int i = open; i < text.length(); i++) {
            char c = text.charAt(i);
            if (quote != 0) {
                if (escaped) {
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == quote) {
                    quote = 0;
                }
                continue;
            }
            if (c == '"' || c == '\'') {
                quote = c;
            } else if (c == '(') {
                depth++;
            } else if (c == ')') {
                depth--;
                if (depth == 0) {
                    return i;
                }
            }
        }
        return -1;
    }

    private List<String> taintedParameterNames(String parameters, boolean solonFile) {
        List<String> names = new ArrayList<String>();
        if (parameters == null || parameters.trim().isEmpty()) {
            return names;
        }
        for (String part : parameters.split(",")) {
            boolean webBinding = FRAMEWORK_SOURCE_PARAMETER_PATTERN.matcher(part).find()
                    // Solon @Param（MyBatis 同名，仅在 import org.noear.solon 的文件内生效）
                    || (solonFile && SOLON_PARAM_PATTERN.matcher(part).find());
            if (!webBinding) {
                continue;
            }
            String name = lastIdentifier(part);
            if (name != null) {
                names.add(name);
            }
        }
        return names;
    }

    /** 表单对象形参：类型为自定义 POJO（非 java./javax./原始类型/数组元素原始）时整参标污。 */
    private List<String> formObjectParameterNames(String parameters) {
        List<String> names = new ArrayList<String>();
        if (parameters == null || parameters.trim().isEmpty()) {
            return names;
        }
        for (String part : parameters.split(",")) {
            String trimmed = part.trim();
            String name = lastIdentifier(trimmed);
            String type = trimmed.isEmpty() || name == null ? "" : trimmed.substring(0, trimmed.length() - name.length()).trim();
            if (name == null || type.isEmpty()) {
                continue;
            }
            String baseType = type.replaceAll("\\[\\]$", "").split("<")[0].trim();
            boolean jdkType = baseType.startsWith("java.") || baseType.startsWith("javax.")
                    || baseType.startsWith("jakarta.") || baseType.startsWith("io.");
            if (!jdkType) {
                names.add(name);
            }
        }
        return names;
    }

    private boolean looksLikeMethodDeclarationStart(String line) {
        String text = line != null ? line.trim() : "";
        if (text.isEmpty() || text.startsWith("@") || text.startsWith("new ")) {
            return false;
        }
        if (text.startsWith("return ") || text.startsWith("throw ")) {
            return false;
        }
        int assignment = text.indexOf('=');
        int openParen = text.indexOf('(');
        if (assignment >= 0 && openParen >= 0 && assignment < openParen) {
            return false;
        }
        return text.matches("^(?:(?:public|protected|private|static|final|synchronized|abstract|default)\\s+)+.*\\(")
                || text.matches("^[A-Za-z_$][A-Za-z0-9_$<>\\[\\]., ?]*\\s+[A-Za-z_$][A-Za-z0-9_$]*\\s*\\(.*");
    }

    private boolean hasBalancedParentheses(String text) {
        int depth = 0;
        char quote = 0;
        boolean escaped = false;
        for (int i = 0; i < (text != null ? text.length() : 0); i++) {
            char c = text.charAt(i);
            if (quote != 0) {
                if (escaped) {
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == quote) {
                    quote = 0;
                }
                continue;
            }
            if (c == '"' || c == '\'') {
                quote = c;
            } else if (c == '(') {
                depth++;
            } else if (c == ')' && depth > 0) {
                depth--;
            }
        }
        return depth == 0 && text != null && text.indexOf('(') >= 0;
    }

    private boolean isControlKeyword(String name) {
        return "if".equals(name) || "for".equals(name) || "while".equals(name)
                || "switch".equals(name) || "catch".equals(name);
    }

    private List<String> parameterNames(String parameters) {
        List<String> names = new ArrayList<String>();
        if (parameters == null || parameters.trim().isEmpty()) {
            return names;
        }
        String[] parts = parameters.split(",");
        for (String part : parts) {
            String name = lastIdentifier(part);
            if (name != null) {
                names.add(name);
            }
        }
        return names;
    }

    private boolean isDeclaredLocal(String leftHandSide) {
        String text = leftHandSide != null ? leftHandSide.trim() : "";
        return text.contains(" ") || text.contains(".") || text.contains("[");
    }

    private boolean isFieldAssignment(String leftHandSide) {
        String text = leftHandSide != null ? leftHandSide.trim() : "";
        return text.startsWith("this.") || text.matches("[A-Za-z_$][A-Za-z0-9_$]*\\s*\\.\\s*[A-Za-z_$][A-Za-z0-9_$]*");
    }

    private String argumentsAfter(String line, int start) {
        StringBuilder argument = new StringBuilder();
        int depth = 0;
        char quote = 0;
        boolean escaped = false;
        for (int i = start; i < line.length(); i++) {
            char c = line.charAt(i);
            if (quote != 0) {
                argument.append(c);
                if (escaped) {
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == quote) {
                    quote = 0;
                }
                continue;
            }
            if (c == '"' || c == '\'') {
                quote = c;
                argument.append(c);
            } else if (c == '(') {
                depth++;
                argument.append(c);
            } else if (c == ')') {
                if (depth == 0) {
                    return argument.toString();
                }
                depth--;
                argument.append(c);
            } else {
                argument.append(c);
            }
        }
        return argument.toString();
    }

    private String stripLineComment(String line) {
        if (line == null) {
            return "";
        }
        char quote = 0;
        boolean escaped = false;
        for (int i = 0; i + 1 < line.length(); i++) {
            char c = line.charAt(i);
            if (quote != 0) {
                if (escaped) {
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == quote) {
                    quote = 0;
                }
            } else if (c == '"' || c == '\'') {
                quote = c;
            } else if (c == '/' && line.charAt(i + 1) == '/') {
                return line.substring(0, i);
            }
        }
        return line;
    }

    private String removeStringLiterals(String text) {
        return STRING_LITERAL_PATTERN.matcher(text != null ? text : "").replaceAll("\"\"");
    }

    private boolean containsAnyIdentifier(String text, Set<String> identifiers) {
        if (text == null || identifiers == null || identifiers.isEmpty()) {
            return false;
        }
        for (String identifier : identifiers) {
            if (Pattern.compile("\\b" + Pattern.quote(identifier) + "\\b").matcher(text).find()) {
                return true;
            }
        }
        return false;
    }

    private boolean containsAnyGetterForField(String text, Set<String> fields) {
        if (text == null || fields == null || fields.isEmpty()) {
            return false;
        }
        for (String field : fields) {
            if (field == null || field.isEmpty()) {
                continue;
            }
            String suffix = Character.toUpperCase(field.charAt(0)) + field.substring(1);
            if (Pattern.compile("\\b(?:get|is)" + Pattern.quote(suffix) + "\\s*\\(").matcher(text).find()) {
                return true;
            }
        }
        return false;
    }

    private boolean isJava(String language, String filePath) {
        String normalizedLanguage = language != null ? language.trim().toLowerCase(Locale.ROOT) : "";
        String normalizedPath = filePath != null ? filePath.trim().toLowerCase(Locale.ROOT) : "";
        // TODO-178：JSP 脚本段按 Java 行级语义检测（request 内建对象污点）
        return "java".equals(normalizedLanguage) || normalizedPath.endsWith(".java")
                || normalizedPath.endsWith(".jsp");
    }

    private void addFinding(List<VulnerabilityDTO> findings,
                            Set<String> fingerprints,
                            String type,
                            String severity,
                            String description,
                            String recommendation,
                            String slink,
                            String filePath,
                            int lineNumber,
                            String methodName) {
        String fingerprint = type + "|" + (filePath != null ? filePath : "") + "|" + lineNumber;
        if (!fingerprints.add(fingerprint)) {
            return;
        }
        VulnerabilityDTO finding = new VulnerabilityDTO();
        finding.setType(type);
        finding.setSeverity(severity);
        finding.setDescription(description);
        finding.setRecommendation(recommendation);
        finding.setStatus("open");
        finding.setDetectedTime(LocalDateTime.now());
        finding.setFile(filePath);
        finding.setLine(String.valueOf(lineNumber));
        finding.setMethodName(methodName != null ? methodName : "");
        finding.setHit(Boolean.TRUE);
        finding.setProofStatus("PROVEN");
        finding.setConfidenceScore(0.9D);
        finding.setSlink(slink);
        findings.add(finding);
    }

    private static final class Assignment {
        private final String leftHandSide;
        private final String variableName;
        private final String expression;

        private Assignment(String leftHandSide, String variableName, String expression) {
            this.leftHandSide = leftHandSide;
            this.variableName = variableName;
            this.expression = expression;
        }
    }

    private static final class MethodDeclaration {
        private final String name;
        private final List<String> parameters;
        private final List<String> taintedParameters;

        private MethodDeclaration(String name, List<String> parameters, List<String> taintedParameters) {
            this.name = name;
            this.parameters = parameters;
            this.taintedParameters = taintedParameters;
        }
    }
}
