package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.SourceClassifier;
import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;

import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import java.util.regex.Matcher;

/** Performs a conservative Source -> local Sink check for a zero-edge path. */
public final class SingleMethodTaintAnalyzer {

    private SingleMethodTaintAnalyzer() {
    }

    public static Result analyze(CodeParser.ParseResult parseResult,
                                 String fullCode,
                                 String methodEntry,
                                 TaintSinkSpec sinkSpec) {
        return analyze(parseResult, fullCode, methodEntry, sinkSpec, null);
    }

    public static Result analyze(CodeParser.ParseResult parseResult,
                                 String fullCode,
                                 String methodEntry,
                                 TaintSinkSpec sinkSpec,
                                 List<com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry> frameworkSourceEntries) {
        if (parseResult == null || sinkSpec == null || !sinkSpec.hasSinkPattern()) {
            return Result.inconclusive("缺少单方法 Sink 规则或方法解析结果");
        }
        CodeParser.MethodInfo method = findMethod(parseResult, methodEntry);
        if (method == null) {
            return Result.inconclusive("零边 Sink 对应的方法体未解析: " + methodEntry);
        }

        DefaultCodeParser parser = new DefaultCodeParser();
        Map<String, String> tainted = new HashMap<String, String>();
        Map<String, String> webSources = fullCode != null
                ? parser.collectWebInputTaintSources(method, fullCode)
                : Collections.<String, String>emptyMap();
        tainted.putAll(webSources);
        boolean assumedSource = false;
        if (tainted.isEmpty() && method.getParameters() != null && !method.getParameters().isEmpty()) {
            for (CodeParser.ParameterInfo parameter : method.getParameters()) {
                if (SourceClassifier.isProvenSourceParameterType(parameter.getType())) {
                    tainted.put(parameter.getName(), parameter.getType());
                }
            }
        }
        if (tainted.isEmpty() && method.getParameters() != null && !method.getParameters().isEmpty()) {
            SourceClassifier.SourceKind identified = SourceClassifier.classify(
                    webSources, method.getParameters(), fullCode, false, frameworkSourceEntries);
            for (CodeParser.ParameterInfo parameter : method.getParameters()) {
                tainted.put(parameter.getName(), parameter.getType());
            }
            assumedSource = !SourceClassifier.allowsAllParameterTaint(identified);
        }
        if (tainted.isEmpty()) {
            return withEntryKind(Result.notReachable("方法内未发现可识别的 Source"), method, fullCode, webSources, false,
                    frameworkSourceEntries);
        }
        // 入口层（2026-09-05 整改）：单方法链与多跳链首同口径做 taxonomy 分类，
        // 供置信度多档基础分使用（此前单方法链恒走两档回退，同一入口两种分数）
        final String entryKind = SourceClassifier.classify(
                webSources, method.getParameters(), fullCode, assumedSource, frameworkSourceEntries).name();
        // TODO-138：Web 源细档类别（header/cookie/param/body/...），与多跳链首同口径
        final java.util.Set<String> entryCategories = webSources.isEmpty()
                ? java.util.Collections.<String>emptySet()
                : parser.collectWebInputTaintSourceCategories(method, fullCode);

        List<CodeParser.DataFlowRelation> relations = fullCode != null
                ? parser.analyzeDataFlow(method, fullCode)
                : parser.analyzeDataFlow(method);
        Set<String> taintedMethods = new HashSet<String>();
        Set<String> cleanValues = new HashSet<String>();
        Set<Integer> sinkIndices = new LinkedHashSet<Integer>();
        Set<Integer> dangerous = sinkSpec.dangerousArgumentIndices(sinkSpec.getSinkLogicalId());
        Map<String, String> receiverTypes = collectReceiverTypes(method);
        boolean sinkFound = false;
        boolean incomplete = false;
        Integer sinkLine = null;
        Integer earliestSinkLine = null;
        Integer earliestSanitizerLine = null;
        Pattern sanitizer = compile(sinkSpec.getSanitizerPattern());
        // L1：isTainted 的 key 正则缓存（随 analyze 调用生命周期，键只增不改）
        Map<String, Pattern> taintedKeyPatternCache = new HashMap<String, Pattern>();

        for (int pass = 0; pass < Math.max(2, relations.size() + 1); pass++) {
            boolean changed = false;
            for (CodeParser.DataFlowRelation relation : relations) {
                String source = clean(relation.getSourceVariable());
                String target = clean(relation.getTargetVariable());
                boolean sourceTainted = isTainted(source, tainted, taintedMethods, taintedKeyPatternCache)
                        && !cleanValues.contains(source);
                boolean targetIsMethod = relation.getTargetVariable() != null
                        && relation.getTargetVariable().contains("[method]");
                boolean targetIsSink = targetIsMethod
                        && matchesSink(target, sinkSpec.getSinkPattern(), receiverTypes);
                if (targetIsSink) {
                    sinkFound = true;
                    int relationLine = relation.getLine();
                    if (relationLine > 0 && (earliestSinkLine == null || relationLine < earliestSinkLine.intValue())) {
                        earliestSinkLine = Integer.valueOf(relationLine);
                    }
                    if (sinkLine == null && relationLine > 0) {
                        int resolvedLine = fullCode != null
                                ? Math.max(method.getStartLine(), relationLine - 1)
                                : relationLine;
                        sinkLine = Integer.valueOf(resolvedLine);
                    }
                    if (relation.getArgIndex() < 0 && sourceTainted) {
                        if (dangerous.contains(Integer.valueOf(TaintSinkSpec.RECEIVER_INDEX))) {
                            sinkIndices.add(Integer.valueOf(TaintSinkSpec.RECEIVER_INDEX));
                        } else {
                            incomplete = true;
                        }
                    } else if (sourceTainted
                            && !isDefinitelyCleanAtSink(source, method, relation.getLine(), sanitizer)) {
                        sinkIndices.add(Integer.valueOf(relation.getArgIndex()));
                    }
                }
                if (sanitizer != null && targetIsMethod && sanitizer.matcher(target).find()) {
                    if (sourceTainted) {
                        cleanValues.add(target);
                        int sanitizerLine = relation.getLine();
                        if (sanitizerLine > 0
                                && (earliestSanitizerLine == null
                                || sanitizerLine < earliestSanitizerLine.intValue())) {
                            earliestSanitizerLine = Integer.valueOf(sanitizerLine);
                        }
                    }
                    continue;
                }
                if (!sourceTainted) {
                    continue;
                }
                if (TaintAliasUncertainty.isUncertainAlias(source)
                        || TaintAliasUncertainty.isUncertainAlias(target)) {
                    incomplete = true;
                }
                if (targetIsMethod) {
                    changed |= taintedMethods.add(target);
                } else {
                    String targetName = variableName(target);
                    if (!targetName.isEmpty()) {
                        changed |= tainted.put(targetName, "<derived>") == null;
                    }
                }
            }
            if (!changed) {
                break;
            }
        }

        if (!sinkFound) {
            return withEntryKind(Result.withFlags(assumedSource
                    ? Result.inconclusive("方法内未匹配到规则 Sink，且 Source 使用了全参数回退")
                    : Result.notReachable("方法内未匹配到规则 Sink"), assumedSource, false), entryKind);
        }
        if (dangerous.isEmpty()) {
            return withEntryKind(
                    Result.withFlags(Result.inconclusive("规则未声明可确认的危险 Sink 参数槽位"),
                            assumedSource, incomplete), entryKind);
        }
        boolean hit = false;
        for (Integer index : sinkIndices) {
            if (dangerous.contains(index)) {
                hit = true;
                break;
            }
        }
        boolean sanitizerDominates = earliestSanitizerLine != null
                && earliestSinkLine != null
                && earliestSanitizerLine.intValue() < earliestSinkLine.intValue();
        FindingVerdict verdict = TaintEvidenceVerdictPolicy.resolveFinal(
                hit, assumedSource, incomplete, sanitizerDominates && !hit);
        String reason;
        if (verdict == FindingVerdict.PROVEN) {
            reason = "Source 已到达本方法 Sink 危险参数槽位";
        } else if (verdict == FindingVerdict.CANDIDATE) {
            reason = "Source 到达 Sink，但入口为全参回退或参数绑定不完整";
        } else if (verdict == FindingVerdict.SANITIZED) {
            reason = "污点在规则 sanitizer 处被清洗，且 sanitizer 支配 Sink";
        } else if (verdict == FindingVerdict.INCONCLUSIVE) {
            reason = assumedSource
                    ? "全参回退入口未能形成权威否定结论"
                    : "Source 或 Sink 参数绑定不完整";
        } else {
            reason = "污点未进入 Sink 危险参数槽位";
        }
        return withEntryKind(Result.withFlags(new Result(verdict, reason, sinkLine),
                assumedSource, incomplete), entryKind, entryCategories);
    }

    /** 早退路径（Source 未识别）兜底分类：method 可用时按其形参/源码分类，否则 UNKNOWN。 */
    private static Result withEntryKind(Result result,
                                        CodeParser.MethodInfo method,
                                        String fullCode,
                                        Map<String, String> webSources,
                                        boolean assumedSource,
                                        List<com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry> frameworkSourceEntries) {
        return withEntryKind(result, SourceClassifier.classify(
                webSources, method != null ? method.getParameters() : null,
                fullCode, assumedSource, frameworkSourceEntries).name(),
                java.util.Collections.<String>emptySet());
    }

    /** 把入口 taxonomy 分类附到结果上（供引擎写入链轨迹，多档基础分用）。 */
    private static Result withEntryKind(Result result, String entryKind) {
        return Result.withSourceKind(result, entryKind);
    }

    /** TODO-138：入口分类 + Web 源细档类别一并附到结果上。 */
    private static Result withEntryKind(Result result, String entryKind, java.util.Set<String> categories) {
        return Result.withSourceKindAndCategories(result, entryKind, categories);
    }

    private static CodeParser.MethodInfo findMethod(CodeParser.ParseResult parseResult, String methodEntry) {
        if (parseResult.getMethods() == null) {
            return null;
        }
        String base = methodEntry != null ? methodEntry : "";
        int open = base.indexOf('(');
        if (open >= 0) {
            base = base.substring(0, open);
        }
        int dot = base.lastIndexOf('.');
        String name = dot >= 0 ? base.substring(dot + 1) : base;
        for (CodeParser.MethodInfo method : parseResult.getMethods()) {
            if (name.equals(method.getName()) || base.equals(parseResult.getClassName() + "." + method.getName())) {
                return method;
            }
        }
        return null;
    }

    private static boolean isTainted(String value,
                                     Map<String, String> tainted,
                                     Set<String> taintedMethods,
                                     Map<String, Pattern> keyPatternCache) {
        if (value == null || value.isEmpty()) {
            return false;
        }
        if (taintedMethods.contains(value)) {
            return true;
        }
        String variable = variableName(value);
        if (tainted.containsKey(variable)) {
            return true;
        }
        // L1 修复：key 正则按 key 预编译缓存（tainted 键只增不改，缓存全程有效），
        // 不再每次调用 String.matches 重复编译
        for (String key : tainted.keySet()) {
            Pattern pattern = keyPatternCache.get(key);
            if (pattern == null) {
                pattern = Pattern.compile(".*\\b" + Pattern.quote(key) + "\\b.*");
                keyPatternCache.put(key, pattern);
            }
            if (pattern.matcher(value).matches()) {
                return true;
            }
        }
        return false;
    }

    private static String variableName(String value) {
        if (value == null) {
            return "";
        }
        String text = value.replace("[method]", "").trim();
        int space = text.lastIndexOf(' ');
        if (space >= 0 && space + 1 < text.length()) {
            text = text.substring(space + 1);
        }
        int dot = text.indexOf('.');
        if (dot > 0 && text.indexOf('(') < 0) {
            return text.substring(0, dot);
        }
        return text.replaceAll("[^A-Za-z0-9_$].*$", "");
    }

    private static String clean(String value) {
        return value != null ? value.replace("[method]", "").trim() : "";
    }

    private static Pattern compile(String regex) {
        if (regex == null || regex.trim().isEmpty()) {
            return null;
        }
        try {
            return Pattern.compile(regex);
        } catch (PatternSyntaxException ignored) {
            return null;
        }
    }

    private static boolean matchesSink(String target,
                                       String pattern,
                                       Map<String, String> receiverTypes) {
        if (target == null || pattern == null || pattern.trim().isEmpty()) {
            return false;
        }
        try {
            if (Pattern.compile(pattern).matcher(target).find()) {
                return true;
            }
        } catch (PatternSyntaxException ignored) {
            return false;
        }
        String methodName = target;
        int open = methodName.lastIndexOf('(');
        if (open >= 0) {
            methodName = methodName.substring(0, open);
        }
        int dot = methodName.lastIndexOf('.');
        String owner = dot >= 0 ? methodName.substring(0, dot) : "";
        methodName = dot >= 0 ? methodName.substring(dot + 1) : methodName;
        if (!pattern.contains("." + methodName) && !pattern.contains("\\." + methodName)) {
            return false;
        }
        String receiver = owner;
        int ownerDot = receiver.lastIndexOf('.');
        if (ownerDot >= 0) {
            receiver = receiver.substring(ownerDot + 1);
        }
        int call = receiver.indexOf('(');
        if (call >= 0) {
            receiver = owner;
        }
        String declaredType = receiverTypes.get(receiver);
        if (declaredType != null) {
            return containsType(pattern, declaredType);
        }
        for (String type : receiverTypes.values()) {
            if (owner.contains(simpleType(type)) && containsType(pattern, type)) {
                return true;
            }
        }
        return containsAnyPatternOwner(owner, pattern);
    }

    private static Map<String, String> collectReceiverTypes(CodeParser.MethodInfo method) {
        Map<String, String> types = new HashMap<String, String>();
        if (method.getParameters() != null) {
            for (CodeParser.ParameterInfo parameter : method.getParameters()) {
                types.put(parameter.getName(), parameter.getType());
            }
        }
        String block = method.getMethodBlock();
        if (block == null) {
            return types;
        }
        Pattern declaration = Pattern.compile(
                "(?:^|[;{}])\\s*([A-Za-z_$][A-Za-z0-9_$.]*(?:<[^;=]+>)?)\\s+"
                        + "([A-Za-z_$][A-Za-z0-9_$]*)\\s*(?:=|;)", Pattern.MULTILINE);
        Matcher matcher = declaration.matcher(block);
        while (matcher.find()) {
            types.put(matcher.group(2), matcher.group(1));
        }
        return types;
    }

    private static boolean containsType(String pattern, String type) {
        String simple = simpleType(type);
        return pattern.contains(simple) || pattern.contains(simple.replace("$", "\\$"));
    }

    private static String simpleType(String type) {
        if (type == null) {
            return "";
        }
        String normalized = type.replaceAll("<.*>", "").trim();
        int dot = normalized.lastIndexOf('.');
        return dot >= 0 ? normalized.substring(dot + 1) : normalized;
    }

    private static boolean containsAnyPatternOwner(String owner, String pattern) {
        if (owner == null || owner.isEmpty()) {
            return false;
        }
        Matcher types = Pattern.compile("[A-Z][A-Za-z0-9_$]+").matcher(owner);
        while (types.find()) {
            if (pattern.contains(types.group())) {
                return true;
            }
        }
        return false;
    }

    private static boolean isDefinitelyCleanAtSink(String source,
                                                   CodeParser.MethodInfo method,
                                                   int sinkLine,
                                                   Pattern sanitizer) {
        String variable = variableName(source);
        String block = method.getMethodBlock();
        if (variable.isEmpty() || block == null || block.isEmpty()) {
            return false;
        }
        // L2 修复：前后否定环视排除 == / != / <= / >= / => 等比较或箭头写法，
        // 只匹配真正的赋值（方向保守，原为把 a == b; 误当赋值）
        Pattern assignment = Pattern.compile("(?:[A-Za-z_$][A-Za-z0-9_$.<>?]*\\s+)?"
                + Pattern.quote(variable) + "\\s*(?<![=!<>])=(?![=>])\\s*(.+?);$");
        String[] lines = block.split("\\r?\\n");
        int baseLine = Math.max(1, method.getStartLine());
        String latest = null;
        for (int i = 0; i < lines.length; i++) {
            int absoluteLine = baseLine + i;
            if (sinkLine > 0 && absoluteLine >= sinkLine) {
                break;
            }
            Matcher matcher = assignment.matcher(lines[i].trim());
            if (matcher.find()) {
                latest = matcher.group(1).trim();
            }
        }
        if (latest == null) {
            return false;
        }
        if (isLiteralOrConstant(latest)) {
            return true;
        }
        return sanitizer != null && sanitizer.matcher(latest).find();
    }

    private static final Pattern STRING_LITERAL = Pattern.compile("\"(?:\\\\.|[^\"])*\"");
    private static final Pattern CHAR_LITERAL = Pattern.compile("'(?:\\\\.|[^'])'");
    private static final Pattern NUMERIC_LITERAL = Pattern.compile("[-+]?\\d+(?:\\.\\d+)?[fFdDlL]?");

    private static boolean isLiteralOrConstant(String expression) {
        String value = expression != null ? expression.trim() : "";
        return STRING_LITERAL.matcher(value).matches()
                || CHAR_LITERAL.matcher(value).matches()
                || NUMERIC_LITERAL.matcher(value).matches()
                || "true".equals(value)
                || "false".equals(value)
                || "null".equals(value);
    }

    public static final class Result {
        private final FindingVerdict verdict;
        private final String reason;
        private final Integer sinkLine;
        /** M5 修复：透出 Source 是否为全参数回退（ASSUMED），供可信度基础分判定。 */
        private final boolean assumedSource;
        /** M5 修复：透出 Sink 参数绑定是否不完整（receiver 污染但规则未声明 receiver 危险位等）。 */
        private final boolean incompleteBinding;
        /** 入口 taxonomy 分类（SourceClassifier.SourceKind 名称，可空；空时按两档回退）。 */
        private final String sourceKind;
        /** TODO-138：Web 源细档类别（SourceType 名称，不可变，空集表示未识别到 Web 源）。 */
        private final java.util.Set<String> sourceCategories;

        private Result(FindingVerdict verdict, String reason, Integer sinkLine) {
            this(verdict, reason, sinkLine, false, false);
        }

        private Result(FindingVerdict verdict, String reason, Integer sinkLine,
                       boolean assumedSource, boolean incompleteBinding) {
            this(verdict, reason, sinkLine, assumedSource, incompleteBinding, null);
        }

        private Result(FindingVerdict verdict, String reason, Integer sinkLine,
                       boolean assumedSource, boolean incompleteBinding, String sourceKind) {
            this(verdict, reason, sinkLine, assumedSource, incompleteBinding, sourceKind,
                    java.util.Collections.<String>emptySet());
        }

        private Result(FindingVerdict verdict, String reason, Integer sinkLine,
                       boolean assumedSource, boolean incompleteBinding, String sourceKind,
                       java.util.Set<String> sourceCategories) {
            this.verdict = verdict;
            this.reason = reason;
            this.sinkLine = sinkLine;
            this.assumedSource = assumedSource;
            this.incompleteBinding = incompleteBinding;
            this.sourceKind = sourceKind;
            this.sourceCategories = sourceCategories == null
                    ? java.util.Collections.<String>emptySet()
                    : java.util.Collections.unmodifiableSet(
                            new java.util.LinkedHashSet<String>(sourceCategories));
        }

        /** 保留判定/原因/行号，附加 Source/Sink 绑定标志。 */
        private static Result withFlags(Result result, boolean assumedSource, boolean incompleteBinding) {
            return new Result(result.verdict, result.reason, result.sinkLine,
                    assumedSource, incompleteBinding, result.sourceKind, result.sourceCategories);
        }

        /** 保留既有字段，附加入口 taxonomy 分类。 */
        private static Result withSourceKind(Result result, String sourceKind) {
            return new Result(result.verdict, result.reason, result.sinkLine,
                    result.assumedSource, result.incompleteBinding, sourceKind, result.sourceCategories);
        }

        /** TODO-138：入口分类 + Web 源细档类别一并附加。 */
        private static Result withSourceKindAndCategories(Result result, String sourceKind,
                java.util.Set<String> sourceCategories) {
            return new Result(result.verdict, result.reason, result.sinkLine,
                    result.assumedSource, result.incompleteBinding, sourceKind, sourceCategories);
        }

        public static Result proven(String reason) { return proven(reason, null); }
        public static Result proven(String reason, Integer line) {
            return new Result(FindingVerdict.PROVEN, reason, line);
        }
        public static Result sanitized(String reason) { return sanitized(reason, null); }
        public static Result sanitized(String reason, Integer line) {
            return new Result(FindingVerdict.SANITIZED, reason, line);
        }
        public static Result notReachable(String reason) { return notReachable(reason, null); }
        public static Result notReachable(String reason, Integer line) {
            return new Result(FindingVerdict.NOT_REACHABLE, reason, line);
        }
        public static Result inconclusive(String reason) { return inconclusive(reason, null); }
        public static Result inconclusive(String reason, Integer line) {
            return new Result(FindingVerdict.INCONCLUSIVE, reason, line);
        }
        public FindingVerdict getVerdict() { return verdict; }
        public String getReason() { return reason; }
        public Integer getSinkLine() { return sinkLine; }
        public boolean isAssumedSource() { return assumedSource; }
        public boolean isIncompleteBinding() { return incompleteBinding; }
        public String getSourceKind() { return sourceKind; }
        public java.util.Set<String> getSourceCategories() { return sourceCategories; }
    }
}
