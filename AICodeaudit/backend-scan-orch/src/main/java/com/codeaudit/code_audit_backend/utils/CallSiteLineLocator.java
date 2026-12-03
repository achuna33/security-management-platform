package com.codeaudit.code_audit_backend.utils;

import com.codeaudit.code_audit_backend.audit.ai.CallChainSignatureUtils;
import com.github.javaparser.ParseResult;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.body.ClassOrInterfaceDeclaration;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.Parameter;
import com.github.javaparser.ast.body.VariableDeclarator;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.FieldAccessExpr;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.NameExpr;
import com.github.javaparser.ast.expr.ObjectCreationExpr;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import com.github.javaparser.ast.stmt.BlockStmt;
import com.github.javaparser.ast.visitor.VoidVisitorAdapter;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 在展示用源码上按 callee logicalId 定位调用表达式行号（表达式级，非 CPG 语句级）。
 *
 * <p>匹配分级（高分优先；同级多个候选且 primaryLine 无法消歧时返回 0 并标记 ambiguous，同时给出候选行号）：
 * <ul>
 *   <li>4 = 接收者类型匹配，且实参类型推出的 JVM 键与 callee 一致；</li>
 *   <li>3 = 接收者类型匹配，且能推断的实参类型与描述符形参逐位吻合；</li>
 *   <li>2 = 接收者类型匹配（含 JDK 类之间的可赋值关系，如 OutputStreamWriter → Writer）；</li>
 *   <li>1 = 仅方法名 + 实参个数一致、接收者类型未证实（{@link MatchLevel#NAME_ONLY}）——
 *       链式调用的接收者（Runtime.getRuntime().exec）、字段声明为接口而被调方是实现类、
 *       应用内的子类型接收者。只有没有更强候选时才采用，调用方须如实标注。</li>
 * </ul>
 */
public final class CallSiteLineLocator {

    private static final Set<String> JAVA_LANG_CLASSES = new HashSet<>(Arrays.asList(
            "String", "Integer", "Long", "Boolean", "Object", "Class", "Exception"
    ));

    private static final int SCORE_NAME_ONLY = 1;
    private static final int SCORE_TYPE = 2;
    private static final int SCORE_ARGS = 3;
    private static final int SCORE_JVM_KEY = 4;
    private static final int MAX_NEAR_MISSES = 5;

    /** 调用点匹配级别。 */
    public enum MatchLevel {
        EXACT,
        NAME_ONLY
    }

    /** 同名但实参个数与调用图记录不一致的调用（调用点未定位时的提示依据）。 */
    public static final class NearMiss {
        private final int line;
        private final int argCount;

        NearMiss(int line, int argCount) {
            this.line = line;
            this.argCount = argCount;
        }

        public int getLine() {
            return line;
        }

        public int getArgCount() {
            return argCount;
        }
    }

    /** 定位结果：line 为 0 表示未定位（此时 nearMisses / candidateLines / callerMethodUnparsed 说明原因）。 */
    public static final class Location {
        public static final Location NONE =
                new Location(0, null, false, Collections.<NearMiss>emptyList(), Collections.<Integer>emptyList(), false);

        private final int line;
        private final MatchLevel matchLevel;
        private final boolean ambiguous;
        private final List<NearMiss> nearMisses;
        /** 同分候选有多处（歧义）时的候选行号，升序 */
        private final List<Integer> candidateLines;
        private final boolean callerMethodUnparsed;

        Location(int line, MatchLevel matchLevel, boolean ambiguous, List<NearMiss> nearMisses) {
            this(line, matchLevel, ambiguous, nearMisses, Collections.<Integer>emptyList(), false);
        }

        Location(int line, MatchLevel matchLevel, boolean ambiguous, List<NearMiss> nearMisses,
                 List<Integer> candidateLines, boolean callerMethodUnparsed) {
            this.line = line;
            this.matchLevel = matchLevel;
            this.ambiguous = ambiguous;
            this.nearMisses = nearMisses;
            this.candidateLines = candidateLines;
            this.callerMethodUnparsed = callerMethodUnparsed;
        }

        public int getLine() {
            return line;
        }

        public MatchLevel getMatchLevel() {
            return matchLevel;
        }

        /** true = 存在多个同分候选且 primaryLine 无法消歧 */
        public boolean isAmbiguous() {
            return ambiguous;
        }

        public List<NearMiss> getNearMisses() {
            return nearMisses;
        }

        /** 歧义时的候选行号（升序）；非歧义为空 */
        public List<Integer> getCandidateLines() {
            return candidateLines;
        }

        /** true = 调用方方法自身的文本不是合法 Java（反编译产物），无法解析出调用表达式 */
        public boolean isCallerMethodUnparsed() {
            return callerMethodUnparsed;
        }
    }

    private CallSiteLineLocator() {
    }

    /**
     * @param sourceCode       jar-file-content 返回的同一份源码
     * @param callerMethodName 缩小到 caller 方法体；为空则全类搜索
     * @param calleeLogicalId  callGraph 节点 logicalId
     * @param primaryLine      主高亮行，多候选时优先取其后最近的调用
     * @return 调用表达式起始行；无法唯一定位时返回 0
     */
    public static int locate(String sourceCode, String callerMethodName,
                             String calleeLogicalId, int primaryLine) {
        return locateDetailed(sourceCode, callerMethodName, null, calleeLogicalId, primaryLine).getLine();
    }

    /**
     * 带匹配级别与未定位原因的位置定位。
     *
     * @param callerLogicalId 调用方方法的 logicalId（可选）：混淆类里同名重载多时，
     *                        按描述符的形参个数与简单类型名把搜索限定到对应的重载；没有吻合的则不限定
     */
    public static Location locateDetailed(String sourceCode, String callerMethodName,
                                          String callerLogicalId, String calleeLogicalId,
                                          int primaryLine) {
        if (sourceCode == null || sourceCode.isEmpty()
                || calleeLogicalId == null || calleeLogicalId.isEmpty()) {
            return Location.NONE;
        }

        CalleeSignature callee = CalleeSignature.parse(calleeLogicalId);
        if (callee == null) {
            return Location.NONE;
        }

        String source = normalizeDecompilerArtifacts(sourceCode);
        ParseResult<CompilationUnit> whole = tryParse(source);
        Map<String, String> importMap = extractImportMap(source);
        String packageName = packageNameOf(source);
        CalleeSignature caller =
                callerLogicalId == null || callerLogicalId.trim().isEmpty()
                        ? null
                        : CalleeSignature.parse(callerLogicalId.trim());
        List<Candidate> candidates = new ArrayList<>();
        List<NearMiss> nearMisses = new ArrayList<>();
        boolean callerMethodUnparsed = false;
        if (whole != null && whole.isSuccessful() && whole.getResult().isPresent()) {
            collectCandidates(whole.getResult().get(), callerMethodName, caller, callee,
                    importMap, packageName, null, 0, candidates, nearMisses);
        } else {
            // 整类不是合法 Java（反编译产物常见：缺失匿名类的占位、return 之后的游离 catch）时，
            // 整类解析失败会连 AST 都残缺到没有方法——改为把调用方方法各自包进壳类单独解析，坏方法只影响它自己
            int parsed = 0;
            for (MethodText methodText : extractMethodTexts(source, callerMethodName)) {
                ParseResult<CompilationUnit> shell = tryParse(methodText.shell);
                if (shell == null || !shell.isSuccessful() || !shell.getResult().isPresent()) {
                    continue;
                }
                collectCandidates(shell.getResult().get(), callerMethodName, null, callee,
                        importMap, packageName, primaryClassNameOf(source, packageName),
                        methodText.declLine - 2, candidates, nearMisses);
                parsed++;
            }
            callerMethodUnparsed = parsed == 0;
        }

        Location location = pickBest(candidates, nearMisses, primaryLine);
        if (callerMethodUnparsed && location.getLine() == 0) {
            return new Location(0, null, false, location.getNearMisses(), location.getCandidateLines(), true);
        }
        return location;
    }

    /** 遍历编译单元里的顶层类型，收集调用点候选与近似命中。 */
    private static void collectCandidates(CompilationUnit cu, String callerMethodName, CalleeSignature caller,
                                          CalleeSignature callee, Map<String, String> importMap, String packageName,
                                          String enclosingClassFqnOverride, int lineOffset,
                                          List<Candidate> candidates, List<NearMiss> nearMisses) {
        for (ClassOrInterfaceDeclaration typeDecl : cu.findAll(ClassOrInterfaceDeclaration.class)) {
            if (!typeDecl.isTopLevelType()) {
                continue;
            }
            String enclosingClassFqn = enclosingClassFqnOverride != null
                    ? enclosingClassFqnOverride
                    : typeDecl.getFullyQualifiedName()
                    .orElse(packageName.isEmpty()
                            ? typeDecl.getNameAsString()
                            : packageName + "." + typeDecl.getNameAsString());
            List<MethodDeclaration> methods = new ArrayList<>();
            if (callerMethodName != null && !callerMethodName.isEmpty()) {
                for (MethodDeclaration md : typeDecl.getMethods()) {
                    if (callerMethodName.equals(md.getNameAsString())) {
                        methods.add(md);
                    }
                }
                if (caller != null) {
                    // 调用方 logicalId 带描述符：混淆类里同名重载多，先按形参个数、再按形参简单类型名
                    // 逐位比对限定到对应的重载（某一层没有吻合的就不往下收窄）
                    List<MethodDeclaration> sameArity = new ArrayList<>();
                    for (MethodDeclaration md : methods) {
                        if (md.getParameters().size() == caller.paramCount) {
                            sameArity.add(md);
                        }
                    }
                    if (!sameArity.isEmpty()) {
                        List<MethodDeclaration> sameTypes = new ArrayList<>();
                        for (MethodDeclaration md : sameArity) {
                            if (paramTypesMatch(md, caller.paramSimpleTypes)) {
                                sameTypes.add(md);
                            }
                        }
                        methods = sameTypes.isEmpty() ? sameArity : sameTypes;
                    }
                }
            } else {
                methods.addAll(typeDecl.getMethods());
            }

            for (MethodDeclaration md : methods) {
                Map<String, String> variableTypes = buildVariableTypes(md, importMap, packageName);
                mergeFieldTypes(typeDecl, variableTypes, importMap, packageName);
                md.accept(new VoidVisitorAdapter<Void>() {
                    @Override
                    public void visit(MethodCallExpr call, Void arg) {
                        super.visit(call, arg);
                        Candidate candidate = matchMethodCall(call, callee, importMap, packageName,
                                variableTypes, enclosingClassFqn, nearMisses, lineOffset);
                        if (candidate != null) {
                            candidates.add(candidate);
                        }
                    }

                    @Override
                    public void visit(ObjectCreationExpr creation, Void arg) {
                        super.visit(creation, arg);
                        if (!callee.constructor) {
                            return;
                        }
                        Candidate candidate = matchConstructor(creation, callee, importMap, packageName,
                                variableTypes, lineOffset);
                        if (candidate != null) {
                            candidates.add(candidate);
                        }
                    }
                }, null);
            }
        }
    }

    private static final Pattern UNAVAILABLE_ANONYMOUS_CLASS =
            Pattern.compile("new\\s+/\\*\\s*Unavailable Anonymous Inner Class!!\\s*\\*/");
    private static final Pattern IMPORT_LINE =
            Pattern.compile("(?m)^\\s*import\\s+(?:static\\s+)?([\\w$]+(?:\\.[\\w$]+)+)\\s*;");
    private static final Pattern PACKAGE_LINE = Pattern.compile("(?m)^\\s*package\\s+([\\w$.]+)\\s*;");
    private static final Pattern PRIMARY_TYPE_LINE = Pattern.compile(
            "(?:^|\\n)\\s*(?:(?:public|protected|private|abstract|final|static)\\s+)*(?:class|interface|enum)\\s+([A-Za-z_$][\\w$]*)");

    // 反编译产物的已知占位归一化（不改变行数与行内其它内容）：
    // CFR 对缺失的匿名类输出「new /* Unavailable Anonymous Inner Class!! */;」，不是合法 Java。
    // （此处用行注释说明，避免注释定界符被占位文本提前结束）
    static String normalizeDecompilerArtifacts(String source) {
        return UNAVAILABLE_ANONYMOUS_CLASS.matcher(source).replaceAll("new Object()");
    }

    private static ParseResult<CompilationUnit> tryParse(String source) {
        try {
            return JavaParsers.light().parse(source);
        } catch (Exception ignored) {
            return null;
        }
    }

    /** 包名 / import 简单名映射 / 首个顶层类型名：按文本正则提取，整类解析失败时同样可用。 */
    private static Map<String, String> extractImportMap(String source) {
        Map<String, String> importMap = new HashMap<>();
        Matcher matcher = IMPORT_LINE.matcher(source);
        while (matcher.find()) {
            String name = matcher.group(1);
            importMap.put(simpleName(name), name);
        }
        return importMap;
    }

    private static String packageNameOf(String source) {
        Matcher matcher = PACKAGE_LINE.matcher(source);
        return matcher.find() ? matcher.group(1) : "";
    }

    private static String primaryClassNameOf(String source, String packageName) {
        Matcher matcher = PRIMARY_TYPE_LINE.matcher(source);
        if (!matcher.find()) {
            return "";
        }
        return packageName.isEmpty() ? matcher.group(1) : packageName + "." + matcher.group(1);
    }

    /** 目标方法声明所在行（1 基）与包进壳类后的源码：整类解析失败时按方法单独解析用。 */
    private static final class MethodText {
        final int declLine;
        final String shell;

        MethodText(int declLine, String shell) {
            this.declLine = declLine;
            this.shell = shell;
        }
    }

    /** 壳类首行占一行：壳内第 2 行对应源码的声明行。 */
    private static final String SHELL_HEADER = "class __LocateShell__ {\n";

    /**
     * 截取所有名为 methodName 的方法声明文本（声明行到方法体闭合行），各自包进壳类。
     * 只认定义形态：参数列表闭合后紧跟方法体 `{`；调用点、抽象声明不产出。
     */
    private static List<MethodText> extractMethodTexts(String source, String methodName) {
        List<MethodText> result = new ArrayList<>();
        if (methodName == null || methodName.isEmpty()) {
            return result;
        }
        String[] lines = source.split("\n", -1);
        String needle = methodName + "(";
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            int from = 0;
            int endLine = -1;
            while (true) {
                int idx = line.indexOf(needle, from);
                if (idx < 0) {
                    break;
                }
                from = idx + 1;
                char prev = idx > 0 ? line.charAt(idx - 1) : ' ';
                if (prev == '.' || Character.isLetterOrDigit(prev) || prev == '_' || prev == '$') {
                    continue;
                }
                endLine = methodBodyEndLine(lines, i, idx + needle.length() - 1);
                if (endLine > i) {
                    break;
                }
                endLine = -1;
            }
            if (endLine < 0) {
                continue;
            }
            StringBuilder shell = new StringBuilder(SHELL_HEADER);
            for (int l = i; l <= endLine; l++) {
                shell.append(lines[l]).append('\n');
            }
            shell.append("}\n");
            result.add(new MethodText(i + 1, shell.toString()));
            i = endLine;
        }
        return result;
    }

    /**
     * 从 (startLine, openCol) 处的 `(` 起读完参数列表，其后的第一个代码字符决定结果：
     * `{` → 方法体闭合 `}` 所在行（0 基）；`;` → 抽象/接口声明，没有方法体，返回 -1；其它 → 不是声明，返回 -1。
     */
    private static int methodBodyEndLine(String[] lines, int startLine, int openCol) {
        Cursor cursor = new Cursor(lines, startLine, openCol);
        int depth = 0;
        for (Integer code = cursor.next(); code != null; code = cursor.next()) {
            char ch = (char) code.intValue();
            if (ch == '(') {
                depth++;
            } else if (ch == ')') {
                depth--;
            } else if (depth == 0) {
                if (ch == '{') {
                    return closingBraceLine(cursor);
                }
                if (ch == ';') {
                    return -1;
                }
            }
        }
        return -1;
    }

    /** 花括号配对（调用方已消费 `{`），返回闭合 `}` 所在行（0 基）；未闭合返回 -1。 */
    private static int closingBraceLine(Cursor cursor) {
        int depth = 1;
        for (Integer code = cursor.next(); code != null; code = cursor.next()) {
            char ch = (char) code.intValue();
            if (ch == '{') {
                depth++;
            } else if (ch == '}') {
                depth--;
                if (depth == 0) {
                    return cursor.line;
                }
            }
        }
        return -1;
    }

    /** 逐字符读取代码部分（跳过字符串/字符字面量与注释）；行内状态，跨行只保留块注释状态。 */
    private static final class Cursor {
        private final String[] lines;
        private int col;
        private boolean inBlockComment;
        int line;

        Cursor(String[] lines, int line, int col) {
            this.lines = lines;
            this.line = line;
            this.col = col;
        }

        Integer next() {
            while (line < lines.length) {
                String text = lines[line];
                while (col < text.length()) {
                    char ch = text.charAt(col);
                    char next = col + 1 < text.length() ? text.charAt(col + 1) : '\0';
                    if (inBlockComment) {
                        if (ch == '*' && next == '/') {
                            inBlockComment = false;
                            col += 2;
                            continue;
                        }
                        col++;
                        continue;
                    }
                    if (ch == '/' && next == '/') {
                        break;
                    }
                    if (ch == '/' && next == '*') {
                        inBlockComment = true;
                        col += 2;
                        continue;
                    }
                    if (ch == '"' || ch == '\'') {
                        skipLiteral(text, ch);
                        continue;
                    }
                    col++;
                    return (int) ch;
                }
                line++;
                col = 0;
            }
            return null;
        }

        private void skipLiteral(String text, char quote) {
            col++;
            while (col < text.length()) {
                if (text.charAt(col) == '\\') {
                    col += 2;
                    continue;
                }
                if (text.charAt(col) == quote) {
                    col++;
                    return;
                }
                col++;
            }
        }
    }

    /** 方法声明的形参简单类型名是否与调用方描述符逐位一致（个数已保证相同）。 */
    private static boolean paramTypesMatch(MethodDeclaration md, List<String> descriptorTypes) {
        if (descriptorTypes.isEmpty()) {
            return md.getParameters().isEmpty();
        }
        int index = 0;
        for (Parameter parameter : md.getParameters()) {
            if (index >= descriptorTypes.size()
                    || !descriptorTypes.get(index).equals(simpleParamTypeOf(parameter.getTypeAsString()))) {
                return false;
            }
            index++;
        }
        return index == descriptorTypes.size();
    }

    /** 形参类型文本 → 简单类型名：去泛型、数组维数与可变参数记号，取末段（Map<String, Object> → Map）。 */
    private static String simpleParamTypeOf(String typeText) {
        String base = typeText == null ? "" : typeText.trim();
        int lt = base.indexOf('<');
        if (lt >= 0) {
            base = base.substring(0, lt).trim();
        }
        while (base.endsWith("...")) {
            base = base.substring(0, base.length() - 3).trim();
        }
        while (base.endsWith("[]")) {
            base = base.substring(0, base.length() - 2).trim();
        }
        return simpleName(base);
    }

    private static Map<String, String> buildVariableTypes(MethodDeclaration md,
                                                          Map<String, String> importMap,
                                                          String packageName) {
        Map<String, String> variableTypes = new HashMap<>();
        for (Parameter param : md.getParameters()) {
            variableTypes.put(param.getNameAsString(), resolveTypeName(param.getTypeAsString(), importMap, packageName));
        }
        BlockStmt body = md.getBody().orElse(null);
        if (body != null) {
            body.findAll(VariableDeclarator.class).forEach(varDecl -> {
                String type = varDecl.getTypeAsString();
                variableTypes.put(varDecl.getNameAsString(), resolveTypeName(type, importMap, packageName));
            });
        }
        return variableTypes;
    }

    /**
     * 补充类级字段（含 static 字段，如 private static final Logger log）的类型映射，
     * 否则 log.error(...) 的 receiver 类型解析失败导致调用点行号定位恒为 0。
     * 局部变量/参数已存在的键不覆盖（就近优先）。
     */
    private static void mergeFieldTypes(ClassOrInterfaceDeclaration typeDecl,
                                        Map<String, String> variableTypes,
                                        Map<String, String> importMap,
                                        String packageName) {
        typeDecl.getFields().forEach(field ->
                field.getVariables().forEach(varDecl ->
                        variableTypes.putIfAbsent(
                                varDecl.getNameAsString(),
                                resolveTypeName(varDecl.getTypeAsString(), importMap, packageName))));
    }

    private static Candidate matchMethodCall(MethodCallExpr call,
                                             CalleeSignature callee,
                                             Map<String, String> importMap,
                                             String packageName,
                                             Map<String, String> variableTypes,
                                             String enclosingClassFqn,
                                             List<NearMiss> nearMisses,
                                             int lineOffset) {
        if (callee.constructor) {
            return null;
        }
        if (!callee.methodName.equals(call.getNameAsString())) {
            return null;
        }

        int line = call.getBegin().map(p -> p.line).orElse(0) + lineOffset;
        if (line <= 0) {
            return null;
        }

        int argCount = call.getArguments().size();
        if (argCount != callee.paramCount) {
            // 同名但实参个数不同：记为「近似命中」，供调用点未定位时如实提示
            if (nearMisses.size() < MAX_NEAR_MISSES) {
                nearMisses.add(new NearMiss(line, argCount));
            }
            return null;
        }

        String resolvedCalleeType = resolveCallTargetType(call, importMap, packageName, variableTypes);
        if (resolvedCalleeType.isEmpty() && typeMatches(callee.classFqn, enclosingClassFqn)) {
            resolvedCalleeType = enclosingClassFqn;
        }
        boolean typeProven = typeMatches(callee.classFqn, resolvedCalleeType)
                || isJdkAssignable(callee.classFqn, resolvedCalleeType);
        if (!typeProven && !receiverTypeUnproven(call, callee.classFqn, resolvedCalleeType)) {
            return null;
        }

        int score = SCORE_NAME_ONLY;
        if (typeProven) {
            score = SCORE_TYPE;
            if (argsMatchDescriptor(call, callee, importMap, packageName, variableTypes)) {
                score = SCORE_ARGS;
            }
            String inferredKey = buildInferredJvmKey(resolvedCalleeType, callee.methodName, call, importMap, packageName, variableTypes);
            if (inferredKey != null && jniKeysMatch(inferredKey, callee.logicalId)) {
                score = SCORE_JVM_KEY;
            }
        }
        return new Candidate(line, score);
    }

    /**
     * 接收者类型未证实时，是否允许按「方法名 + 实参个数」给低分候选：
     * <ul>
     *   <li>接收者解析不出类型（链式调用 Runtime.getRuntime().exec、数组访问、强转等复合表达式）→ 允许；</li>
     *   <li>接收者类型可解析但与被调方不一致 → 仅当两者都是应用类（非 JDK）时允许
     *       （字段声明为接口而调用图记录的是实现类、应用内的子类型）；JDK 类之间不相容说明确实是别的方法，不放行。</li>
     * </ul>
     * 没有接收者的同类调用已由 enclosingClassFqn 兜底，到这里说明被调方不是本类，不匹配。
     */
    private static boolean receiverTypeUnproven(MethodCallExpr call,
                                                String calleeClassFqn,
                                                String resolvedType) {
        if (!call.getScope().isPresent()) {
            return false;
        }
        // this.m(…) 与不带接收者的 m(…) 同义：调用的是本类方法，被调方不是本类就不匹配
        if (call.getScope().get().isThisExpr()) {
            return false;
        }
        if (resolvedType == null || resolvedType.isEmpty()) {
            return true;
        }
        return !isJdkClass(calleeClassFqn) && !isJdkClass(resolvedType);
    }

    /** 实参类型（能推断出来的那些位）与被调方描述符的形参简单类型名逐位不冲突，且至少有一位吻合。 */
    private static boolean argsMatchDescriptor(MethodCallExpr call,
                                               CalleeSignature callee,
                                               Map<String, String> importMap,
                                               String packageName,
                                               Map<String, String> variableTypes) {
        List<Expression> arguments = call.getArguments();
        if (arguments.size() != callee.paramSimpleTypes.size()) {
            return false;
        }
        int matched = 0;
        for (int i = 0; i < arguments.size(); i++) {
            String actual = inferableSimpleType(arguments.get(i), importMap, packageName, variableTypes);
            if (actual == null) {
                continue;
            }
            if (!compatibleParamTypes(callee.paramSimpleTypes.get(i), actual)) {
                return false;
            }
            matched++;
        }
        return matched > 0;
    }

    /**
     * 实参 → 可靠推断的简单类型名；推断不出（方法调用、字段读取、运算表达式、null、强转）返回 null。
     * 整数字面量按 int 记（整型字面量可赋给 int/long 等整型形参）。
     */
    private static String inferableSimpleType(Expression expr,
                                              Map<String, String> importMap,
                                              String packageName,
                                              Map<String, String> variableTypes) {
        if (expr.isNameExpr()) {
            String name = expr.asNameExpr().getNameAsString();
            return variableTypes.containsKey(name) ? simpleParamTypeOf(variableTypes.get(name)) : null;
        }
        if (expr.isStringLiteralExpr()) {
            return "String";
        }
        if (expr.isIntegerLiteralExpr() || expr.isLongLiteralExpr()) {
            return "int";
        }
        if (expr.isBooleanLiteralExpr()) {
            return "boolean";
        }
        if (expr.isCharLiteralExpr()) {
            return "char";
        }
        if (expr.isObjectCreationExpr()) {
            return simpleParamTypeOf(expr.asObjectCreationExpr().getTypeAsString());
        }
        if (expr.isCastExpr()) {
            return simpleParamTypeOf(expr.asCastExpr().getTypeAsString());
        }
        return null;
    }

    /** 基本类型与包装类型互相兼容；整数字面量可赋给各整型形参。 */
    private static boolean compatibleParamTypes(String expected, String actual) {
        if (expected.equals(actual)) {
            return true;
        }
        if (INTEGRAL_TYPES.contains(expected) && "int".equals(actual)) {
            return true;
        }
        return unboxed(expected).equals(unboxed(actual));
    }

    private static final Set<String> INTEGRAL_TYPES = new HashSet<>(Arrays.asList(
            "int", "Integer", "long", "Long", "short", "Short", "byte", "Byte"));

    private static String unboxed(String type) {
        String primitive = BOXED_TO_PRIMITIVE.get(type);
        return primitive != null ? primitive : type;
    }

    private static final Map<String, String> BOXED_TO_PRIMITIVE = new HashMap<>();

    static {
        BOXED_TO_PRIMITIVE.put("Integer", "int");
        BOXED_TO_PRIMITIVE.put("Long", "long");
        BOXED_TO_PRIMITIVE.put("Boolean", "boolean");
        BOXED_TO_PRIMITIVE.put("Double", "double");
        BOXED_TO_PRIMITIVE.put("Float", "float");
        BOXED_TO_PRIMITIVE.put("Short", "short");
        BOXED_TO_PRIMITIVE.put("Byte", "byte");
        BOXED_TO_PRIMITIVE.put("Character", "char");
    }

    /** 两端都是 JDK 类时按可赋值关系判断（只加载 java、javax、jakarta 包下的类，不触发类初始化）。 */
    private static boolean isJdkAssignable(String calleeFqn, String receiverType) {
        if (!isJdkClass(calleeFqn) || !isJdkClass(receiverType)) {
            return false;
        }
        try {
            ClassLoader loader = CallSiteLineLocator.class.getClassLoader();
            Class<?> calleeClass = Class.forName(calleeFqn, false, loader);
            Class<?> receiverClass = Class.forName(receiverType, false, loader);
            return calleeClass.isAssignableFrom(receiverClass);
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean isJdkClass(String fqn) {
        return fqn != null && (fqn.startsWith("java.") || fqn.startsWith("javax.") || fqn.startsWith("jakarta."));
    }

    private static Candidate matchConstructor(ObjectCreationExpr creation,
                                              CalleeSignature callee,
                                              Map<String, String> importMap,
                                              String packageName,
                                              Map<String, String> variableTypes,
                                              int lineOffset) {
        String createdType = resolveTypeName(creation.getTypeAsString(), importMap, packageName);
        if (!typeMatches(callee.classFqn, createdType)) {
            return null;
        }
        if (creation.getArguments().size() != callee.paramCount) {
            return null;
        }
        int line = creation.getBegin().map(p -> p.line).orElse(0) + lineOffset;
        if (line <= 0) {
            return null;
        }
        int score = SCORE_TYPE;
        String inferredKey = buildInferredJvmKey(createdType, "", creation.getArguments(), importMap, packageName, variableTypes);
        if (inferredKey != null && jniKeysMatch(inferredKey, callee.logicalId)) {
            score = SCORE_JVM_KEY;
        }
        return new Candidate(line, score);
    }

    private static String resolveCallTargetType(MethodCallExpr call,
                                                Map<String, String> importMap,
                                                String packageName,
                                                Map<String, String> variableTypes) {
        if (!call.getScope().isPresent()) {
            return "";
        }
        Expression scope = call.getScope().get();
        if (scope.isNameExpr()) {
            String name = scope.asNameExpr().getNameAsString();
            if (variableTypes.containsKey(name)) {
                return variableTypes.get(name);
            }
            return resolveTypeName(name, importMap, packageName);
        }
        if (scope.isFieldAccessExpr()) {
            FieldAccessExpr fieldAccess = scope.asFieldAccessExpr();
            String fieldName = fieldAccess.getNameAsString();
            if (variableTypes.containsKey(fieldName)) {
                return variableTypes.get(fieldName);
            }
            return resolveTypeName(fieldName, importMap, packageName);
        }
        // new X().m(…)：接收者是新建对象，静态类型就是 X
        if (scope.isObjectCreationExpr()) {
            return resolveTypeName(scope.asObjectCreationExpr().getTypeAsString(), importMap, packageName);
        }
        // ((T) x).m(…)：接收者的静态类型就是强转目标类型
        if (scope.isCastExpr()) {
            return resolveTypeName(scope.asCastExpr().getTypeAsString(), importMap, packageName);
        }
        // (x).m(…)：去掉括号再看
        if (scope.isEnclosedExpr()) {
            return resolveCallTargetTypeScope(scope.asEnclosedExpr().getInner(), importMap, packageName, variableTypes);
        }
        // 链式调用（x.a().b()）、数组访问等复合表达式：静态上解析不出接收者类型
        return "";
    }

    private static String resolveCallTargetTypeScope(Expression scope,
                                                     Map<String, String> importMap,
                                                     String packageName,
                                                     Map<String, String> variableTypes) {
        if (scope.isNameExpr()) {
            String name = scope.asNameExpr().getNameAsString();
            if (variableTypes.containsKey(name)) {
                return variableTypes.get(name);
            }
            return resolveTypeName(name, importMap, packageName);
        }
        if (scope.isFieldAccessExpr()) {
            String fieldName = scope.asFieldAccessExpr().getNameAsString();
            if (variableTypes.containsKey(fieldName)) {
                return variableTypes.get(fieldName);
            }
            return resolveTypeName(fieldName, importMap, packageName);
        }
        if (scope.isCastExpr()) {
            return resolveTypeName(scope.asCastExpr().getTypeAsString(), importMap, packageName);
        }
        if (scope.isEnclosedExpr()) {
            return resolveCallTargetTypeScope(scope.asEnclosedExpr().getInner(), importMap, packageName, variableTypes);
        }
        return "";
    }

    private static String buildInferredJvmKey(String classFqn,
                                              String methodName,
                                              MethodCallExpr call,
                                              Map<String, String> importMap,
                                              String packageName,
                                              Map<String, String> variableTypes) {
        return buildInferredJvmKey(classFqn, methodName, call.getArguments(), importMap, packageName, variableTypes);
    }

    private static String buildInferredJvmKey(String classFqn,
                                              String methodName,
                                              List<Expression> args,
                                              Map<String, String> importMap,
                                              String packageName,
                                              Map<String, String> variableTypes) {
        if (classFqn == null || classFqn.isEmpty()) {
            return null;
        }
        List<String> paramTypes = new ArrayList<>();
        for (Expression arg : args) {
            String type = inferExpressionType(arg, importMap, packageName, variableTypes);
            if (type == null) {
                return null;
            }
            paramTypes.add(type);
        }
        return CallChainSignatureUtils.generateFullJvmKey(classFqn, methodName, paramTypes, "void");
    }

    private static String inferExpressionType(Expression expr,
                                              Map<String, String> importMap,
                                              String packageName,
                                              Map<String, String> variableTypes) {
        if (expr.isNameExpr()) {
            String name = expr.asNameExpr().getNameAsString();
            if (variableTypes.containsKey(name)) {
                return variableTypes.get(name);
            }
            return resolveTypeName(name, importMap, packageName);
        }
        if (expr.isStringLiteralExpr()) {
            return "java.lang.String";
        }
        if (expr.isIntegerLiteralExpr() || expr.isLongLiteralExpr()) {
            return "long";
        }
        if (expr.isBooleanLiteralExpr()) {
            return "boolean";
        }
        if (expr.isNullLiteralExpr()) {
            return "java.lang.Object";
        }
        if (expr.isMethodCallExpr()) {
            return "java.lang.Object";
        }
        if (expr.isFieldAccessExpr()) {
            return "java.lang.Object";
        }
        if (expr.isObjectCreationExpr()) {
            return resolveTypeName(expr.asObjectCreationExpr().getTypeAsString(), importMap, packageName);
        }
        return null;
    }

    private static boolean jniKeysMatch(String inferredKey, String calleeLogicalId) {
        String strippedInferred = CallChainSignatureUtils.stripReturnDescriptor(inferredKey);
        for (String key : CallChainSignatureUtils.allLookupKeys(calleeLogicalId)) {
            String strippedKey = CallChainSignatureUtils.stripReturnDescriptor(key);
            if (inferredKey.equals(key) || inferredKey.equals(strippedKey)
                    || strippedInferred.equals(key) || strippedInferred.equals(strippedKey)) {
                return true;
            }
        }
        return false;
    }

    private static boolean typeMatches(String expectedFqn, String resolvedType) {
        if (expectedFqn == null || expectedFqn.isEmpty() || resolvedType == null || resolvedType.isEmpty()) {
            return false;
        }
        if (expectedFqn.equals(resolvedType)) {
            return true;
        }
        String expectedSimple = simpleName(expectedFqn);
        String resolvedSimple = simpleName(resolvedType);
        return !expectedSimple.isEmpty() && expectedSimple.equals(resolvedSimple);
    }

    private static String simpleName(String fqn) {
        int dot = fqn.lastIndexOf('.');
        return dot >= 0 ? fqn.substring(dot + 1) : fqn;
    }

    private static String resolveTypeName(String typeName, Map<String, String> importMap, String packageName) {
        if (typeName == null || typeName.isEmpty()) {
            return typeName;
        }
        String base = typeName;
        int lt = base.indexOf('<');
        if (lt >= 0) {
            base = base.substring(0, lt).trim();
        }
        while (base.endsWith("[]")) {
            base = base.substring(0, base.length() - 2).trim();
        }
        if (base.contains(".")) {
            return typeName;
        }
        if (importMap.containsKey(base)) {
            return importMap.get(base);
        }
        if (JAVA_LANG_CLASSES.contains(base)) {
            return "java.lang." + base;
        }
        if (packageName != null && !packageName.isEmpty()) {
            return packageName + "." + base;
        }
        return base;
    }

    private static MatchLevel levelOf(int score) {
        return score == SCORE_NAME_ONLY ? MatchLevel.NAME_ONLY : MatchLevel.EXACT;
    }

    private static Location pickBest(List<Candidate> candidates, List<NearMiss> nearMisses, int primaryLine) {
        if (candidates.isEmpty()) {
            return new Location(0, null, false, new ArrayList<>(nearMisses));
        }
        int maxScore = 0;
        for (Candidate c : candidates) {
            if (c.score > maxScore) {
                maxScore = c.score;
            }
        }
        List<Candidate> top = new ArrayList<>();
        for (Candidate c : candidates) {
            if (c.score == maxScore) {
                top.add(c);
            }
        }
        if (top.size() == 1) {
            return new Location(top.get(0).line, levelOf(maxScore), false, Collections.<NearMiss>emptyList());
        }
        if (primaryLine > 0) {
            Candidate bestAfter = null;
            for (Candidate c : top) {
                if (c.line > primaryLine && (bestAfter == null || c.line < bestAfter.line)) {
                    bestAfter = c;
                }
            }
            if (bestAfter != null) {
                return new Location(bestAfter.line, levelOf(maxScore), false, Collections.<NearMiss>emptyList());
            }
        }
        List<Integer> candidateLines = new ArrayList<>();
        for (Candidate c : top) {
            candidateLines.add(c.line);
        }
        Collections.sort(candidateLines);
        return new Location(0, null, true, Collections.<NearMiss>emptyList(), candidateLines, false);
    }

    private static final class Candidate {
        final int line;
        final int score;

        Candidate(int line, int score) {
            this.line = line;
            this.score = score;
        }
    }

    static final class CalleeSignature {
        final String logicalId;
        final String classFqn;
        final String methodName;
        final boolean constructor;
        final int paramCount;
        /** 描述符里的形参简单类型名（去数组维数；Lx/y/Z; → y、int） */
        final List<String> paramSimpleTypes;

        private CalleeSignature(String logicalId, String classFqn, String methodName,
                                boolean constructor, int paramCount, List<String> paramSimpleTypes) {
            this.logicalId = logicalId;
            this.classFqn = classFqn;
            this.methodName = methodName;
            this.constructor = constructor;
            this.paramCount = paramCount;
            this.paramSimpleTypes = paramSimpleTypes;
        }

        static CalleeSignature parse(String logicalId) {
            int open = logicalId.indexOf('(');
            if (open < 0) {
                return null;
            }
            int lastDot = logicalId.lastIndexOf('.', open);
            if (lastDot < 0) {
                return null;
            }
            String classFqn = logicalId.substring(0, lastDot);
            String methodPart = logicalId.substring(lastDot + 1, open);
            boolean constructor = methodPart.isEmpty() || "<init>".equals(methodPart);
            String methodName = constructor ? "<init>" : methodPart;

            int close = findMatchingCloseParen(logicalId, open);
            if (close < 0) {
                return null;
            }
            String jniParams = logicalId.substring(open + 1, close);
            List<String> paramSimpleTypes = jvmParamSimpleTypes(jniParams);
            return new CalleeSignature(logicalId, classFqn, methodName, constructor,
                    paramSimpleTypes.size(), paramSimpleTypes);
        }

        private static final Map<String, String> PRIMITIVE_NAMES = new HashMap<>();

        static {
            PRIMITIVE_NAMES.put("Z", "boolean");
            PRIMITIVE_NAMES.put("B", "byte");
            PRIMITIVE_NAMES.put("C", "char");
            PRIMITIVE_NAMES.put("D", "double");
            PRIMITIVE_NAMES.put("F", "float");
            PRIMITIVE_NAMES.put("I", "int");
            PRIMITIVE_NAMES.put("J", "long");
            PRIMITIVE_NAMES.put("S", "short");
        }

        /** JNI 参数描述符 → 形参简单类型名序列；描述符不合法时已解析出的前缀照常返回。 */
        private static List<String> jvmParamSimpleTypes(String jniParams) {
            List<String> types = new ArrayList<>();
            if (jniParams == null || jniParams.isEmpty()) {
                return types;
            }
            int i = 0;
            while (i < jniParams.length()) {
                int end = skipOneJvmDescriptor(jniParams, i);
                if (end < 0) {
                    break;
                }
                int start = i;
                while (jniParams.charAt(start) == '[') {
                    start++;
                }
                char c = jniParams.charAt(start);
                if (c == 'L') {
                    int semi = jniParams.indexOf(';', start);
                    String fqn = jniParams.substring(start + 1, semi);
                    int slash = fqn.lastIndexOf('/');
                    types.add(slash >= 0 ? fqn.substring(slash + 1) : fqn);
                } else {
                    String primitive = PRIMITIVE_NAMES.get(String.valueOf(c));
                    if (primitive == null) {
                        break;
                    }
                    types.add(primitive);
                }
                i = end;
            }
            return types;
        }

        private static int skipOneJvmDescriptor(String s, int start) {
            if (start >= s.length()) {
                return -1;
            }
            int i = start;
            while (i < s.length() && s.charAt(i) == '[') {
                i++;
            }
            if (i >= s.length()) {
                return -1;
            }
            char c = s.charAt(i);
            if (c == 'L') {
                int semi = s.indexOf(';', i);
                return semi < 0 ? -1 : semi + 1;
            }
            return i + 1;
        }

        private static int findMatchingCloseParen(String s, int open) {
            int depth = 0;
            for (int i = open; i < s.length(); i++) {
                char c = s.charAt(i);
                if (c == '(') {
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
    }
}
