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
        return analyzeCore(parseResult, fullCode, methodEntry, sinkSpec, frameworkSourceEntries, false, null);
    }

    /**
     * TODO-211/J3②：跨类 helper 判净注入重载。
     *
     * @param crossFileHelperSources 跨类 callee 简名 → helper 所在类完整源码（调用方经
     *        制品索引解析并缓存；null/空 = 无跨类扩展）。判净结果并入 cleanHelpers 表
     *        （TRUE only——语义只收窄不放宽，与同文件摘要同向）。
     */
    public static Result analyze(CodeParser.ParseResult parseResult,
                                 String fullCode,
                                 String methodEntry,
                                 TaintSinkSpec sinkSpec,
                                 List<com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry> frameworkSourceEntries,
                                 java.util.Map<String, String> crossFileHelperSources) {
        return analyzeCore(parseResult, fullCode, methodEntry, sinkSpec, frameworkSourceEntries, false,
                crossFileHelperSources);
    }

    /**
     * P1/TODO-147 假链剪枝门的判定值：PRUNABLE = 即使「全部形参视为污点」，
     * 单方法数据流也无法把污点送进 Sink 危险参数槽位（解析模型确证的不可达）；
     * KEEP = 可达 / 被净化 / 绑定不完整 / 解析未见 Sink 调用（动态调用可能）等一切不确定。
     */
    public enum LastHopGateDecision {
        PRUNABLE, KEEP
    }

    /**
     * P1/TODO-147：末跳可达性门——假设上游把污点送进了本方法（全参强制污点超集），
     * 验证 Sink 危险槽位是否仍不可达。与 {@link #analyze} 的入口 Source 分类语义
     * 分离：这里 assumed 不降信（假设方向是"最大化上游污点"），只有解析模型确证的
     * 传播失败才返回 PRUNABLE；方法体内未匹配到 Sink 调用时保守返回 KEEP
     * （反编译/动态调用形态下解析器可能看不见调用点，不得据此剪链）。
     */
    public static LastHopGateDecision gateLastHop(CodeParser.ParseResult parseResult,
                                                  String fullCode,
                                                  String methodEntry,
                                                  TaintSinkSpec sinkSpec) {
        if (parseResult == null || sinkSpec == null || !sinkSpec.hasSinkPattern()) {
            return LastHopGateDecision.KEEP;
        }
        CodeParser.MethodInfo method = findMethod(parseResult, methodEntry);
        if (method == null) {
            return LastHopGateDecision.KEEP;
        }
        if (method.getParameters() == null || method.getParameters().isEmpty()) {
            // 无形式参数：引擎的跨跳传播以形参为载体，上游污点在模型内无入口通道
            return LastHopGateDecision.PRUNABLE;
        }
        Result result = analyzeCore(parseResult, fullCode, methodEntry, sinkSpec, null, true);
        if (result == null || result.getVerdict() != FindingVerdict.NOT_REACHABLE) {
            return LastHopGateDecision.KEEP;
        }
        String reason = result.getReason();
        if (reason != null && reason.contains("未匹配到规则 Sink")) {
            return LastHopGateDecision.KEEP;
        }
        return LastHopGateDecision.PRUNABLE;
    }

    private static Result analyzeCore(CodeParser.ParseResult parseResult,
                                      String fullCode,
                                      String methodEntry,
                                      TaintSinkSpec sinkSpec,
                                      List<com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry> frameworkSourceEntries,
                                      boolean forceAllParamsTainted) {
        return analyzeCore(parseResult, fullCode, methodEntry, sinkSpec, frameworkSourceEntries,
                forceAllParamsTainted, null);
    }

    private static Result analyzeCore(CodeParser.ParseResult parseResult,
                                      String fullCode,
                                      String methodEntry,
                                      TaintSinkSpec sinkSpec,
                                      List<com.codeaudit.code_audit_backend.analysis.framework.FrameworkModelEntry> frameworkSourceEntries,
                                      boolean forceAllParamsTainted,
                                      java.util.Map<String, String> crossFileHelperSources) {
        if (parseResult == null || sinkSpec == null || !sinkSpec.hasSinkPattern()) {
            return Result.inconclusive("缺少单方法 Sink 规则或方法解析结果");
        }
        CodeParser.MethodInfo method = findMethod(parseResult, methodEntry);
        if (method == null) {
            return Result.inconclusive("零边 Sink 对应的方法体未解析: " + methodEntry);
        }

        DefaultCodeParser parser = new DefaultCodeParser();
        Map<String, String> tainted = new HashMap<String, String>();
        Map<String, String> webSources = fullCode != null && !forceAllParamsTainted
                ? parser.collectWebInputTaintSources(method, fullCode)
                : Collections.<String, String>emptyMap();
        boolean assumedSource = false;
        if (forceAllParamsTainted) {
            // 剪枝门：全部形参强制视为污点（上游可达污点的超集假设），不做 Source 分类
            for (CodeParser.ParameterInfo parameter : method.getParameters()) {
                tainted.put(parameter.getName(), parameter.getType());
            }
        } else {
            tainted.putAll(webSources);
            if (tainted.isEmpty() && method.getParameters() != null && !method.getParameters().isEmpty()) {
                for (CodeParser.ParameterInfo parameter : method.getParameters()) {
                    if (SourceClassifier.isProvenSourceParameterType(parameter.getType())) {
                        tainted.put(parameter.getName(), parameter.getType());
                    }
                }
            }
            if (tainted.isEmpty() && method.getParameters() != null && !method.getParameters().isEmpty()) {
                SourceClassifier.SourceKind identified = SourceClassifier.classify(
                        webSources, method.getParameters(), fullCode, false, frameworkSourceEntries,
                        method.getMethodBlock());
                for (CodeParser.ParameterInfo parameter : method.getParameters()) {
                    tainted.put(parameter.getName(), parameter.getType());
                }
                assumedSource = !SourceClassifier.allowsAllParameterTaint(identified);
            }
            if (tainted.isEmpty()) {
                return withEntryKind(Result.notReachable("方法内未发现可识别的 Source"), method, fullCode, webSources, false,
                        frameworkSourceEntries);
            }
        }
        // 容器污点账本（第三轮能力提升，docs/容器污点账本设计与逐例预测.md）：键/索引敏感的
        // 容器读点判定，替代已移除的 L0 整容器桥——只把「读出污点」并入种子（带账本命中理由），
        // 干净读在桥移除后天然干净。剪枝门（forceAllParamsTainted）不适用（口径是超集假设）。
        Set<String> containerCleanReadKeys = java.util.Collections.emptySet();
        if (!forceAllParamsTainted && fullCode != null && !tainted.isEmpty()) {
            ContainerTaintLedger.ScanResult containerScan = ContainerTaintLedger.scan(
                    method, fullCode, new HashSet<String>(tainted.keySet()), null);
            Map<String, String> containerReads = containerScan.getReads();
            for (Map.Entry<String, String> containerRead : containerReads.entrySet()) {
                if (!tainted.containsKey(containerRead.getKey())) {
                    tainted.put(containerRead.getKey(), ContainerTaintLedger.TAINT_MARKER);
                }
            }
            containerCleanReadKeys = containerScan.getCleanReadKeys();
        }
        if (forceAllParamsTainted && tainted.isEmpty()) {
            // 全参强制模式下不应到达（形参非空才进来）；防御性保守返回
            return Result.inconclusive("剪枝门：方法形参信息缺失");
        }
        // 入口层（2026-09-05 整改）：单方法链与多跳链首同口径做 taxonomy 分类，
        // 供置信度多档基础分使用（此前单方法链恒走两档回退，同一入口两种分数）
        // （剪枝门跳过分类——gateLastHop 只消费 verdict，不消费入口档位）
        final String entryKind = forceAllParamsTainted ? null : SourceClassifier.classify(
                webSources, method.getParameters(), fullCode, assumedSource, frameworkSourceEntries,
                method.getMethodBlock()).name();
        // TODO-138：Web 源细档类别（header/cookie/param/body/...），与多跳链首同口径
        final java.util.Set<String> entryCategories = forceAllParamsTainted || webSources.isEmpty()
                ? java.util.Collections.<String>emptySet()
                : parser.collectWebInputTaintSourceCategories(method, fullCode);
        // 源 API 证据（sourceRequired 闸门用）：与细档类别同一条件——本方法没识别到任何源就不走查
        final java.util.Set<String> sourceEvidence = forceAllParamsTainted || webSources.isEmpty()
                ? java.util.Collections.<String>emptySet()
                : parser.collectSourceApiEvidence(method, fullCode);

        List<CodeParser.DataFlowRelation> relations = fullCode != null
                ? parser.analyzeDataFlow(method, fullCode)
                : parser.analyzeDataFlow(method);
        // 第四轮能力提升：同文件 helper 摘要——「确认干净」的 helper（净化语义在
        // 同文件方法体内，如 ESAPI 编码/常量条件选常量支）返回值不再穿透污点。
        // 未登记的 helper（可达污点/不可判）保持既有穿透行为，语义只收窄不放宽。
        Map<String, Boolean> sameFileCleanHelpers = fullCode != null
                ? SameFileMethodSummarizer.summarizeCleanHelpers(parseResult, fullCode, method.getName())
                : Collections.<String, Boolean>emptyMap();
        // TODO-211/J3②：跨类 helper 判净合流——relations 中的跨类 callee（简名不在本类
        // 方法集但在注入表内）经同构摘要判净后并入 cleanHelpers（TRUE only，只收窄不放宽）。
        // callee 识别按 fixpoint 将要消费的方法键简名口径（与 methodSimpleName 同源）。
        if (crossFileHelperSources != null && !crossFileHelperSources.isEmpty()) {
            java.util.Set<String> localNames = new HashSet<String>();
            if (parseResult.getMethods() != null) {
                for (CodeParser.MethodInfo m : parseResult.getMethods()) {
                    localNames.add(m.getName());
                }
            }
            List<CodeParser.DataFlowRelation> relationView = relations;
            for (String callee : crossFileHelperSources.keySet()) {
                if (localNames.contains(callee) || sameFileCleanHelpers.containsKey(callee)) {
                    continue; // 同文件优先，不重复
                }
                boolean referenced = false;
                if (relationView != null) {
                    for (CodeParser.DataFlowRelation r : relationView) {
                        String tv = r.getTargetVariable();
                        if (tv != null && tv.contains("[method]") && methodSimpleName(clean(tv)).equals(callee)) {
                            referenced = true;
                            break;
                        }
                    }
                }
                if (!referenced) {
                    continue;
                }
                Boolean crossClean = SameFileMethodSummarizer.summarizeCrossFileCleanHelper(
                        callee, crossFileHelperSources.get(callee));
                if (Boolean.TRUE.equals(crossClean)) {
                    sameFileCleanHelpers.put(callee, Boolean.TRUE);
                }
            }
        }
        if (!sameFileCleanHelpers.isEmpty()) {
            // parser 的类型导向 arg→result 直连桥（第三轮②）绕过方法键把实参污点直连
            // 返回值变量——须把 CLEAN helper 调用行上的直连桥一并拦截，否则摘要失效
            relations = dropCleanHelperArgResultBridges(relations, sameFileCleanHelpers);
        }
        // 第四轮：净化调用直连边剔除（TT-01 移植到单方法核）——var x = sanitize(a) 的
        // arg→result 直连边 a→x 绕过净化调用键（拦截只作用于方法键目标），生产链路
        // CPGFlowService.removeSanitizerBypassEdges 已有同构修复，核内此前缺失
        relations = removeSanitizerBypassBridges(relations,
                TaintSanitizerRegistry.create(sinkSpec.getSanitizerPattern()));
        // 第五轮：载体吞入调用的 call→result 污点豁免——new X(request) 形态「吞入 Web
        // 载体即污点返回值」是整对象过近似的残留面（包装器实例的污点应经点名读动词
        // 进 webSources，泛名取值如 OWASP 助手 getTheValue 返回硬编码常量）。
        // 只豁免「全部实参均为载体对象」的调用；混合实参（request+param 等）保持穿透。
        relations = removeCarrierOnlyCallResults(relations);
        Set<String> taintedMethods = new HashSet<String>();
        Set<String> cleanValues = new HashSet<String>();
        // TODO-209/J1 净读出污点通道：账本键位判净的调用键（m.get("safe")）预置进 cleanValues，
        // 抵消 isTainted 词边界正则对 receiver 整体污的拉污（\bm\b 匹配）——与 sanitizer/
        // CLEAN helper 同通道；键失配方向安全（仅 FP 不消减，不产 FN）。
        cleanValues.addAll(containerCleanReadKeys);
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
                            && !isDefinitelyCleanAtSink(source, method, relation.getLine(), sanitizer)
                            && !rejectGuarded(source, method)) {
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
                    // 第四轮：同文件 helper 摘要判干净 → 该调用键入 cleanValues（后续
                    // [method]helper → var 的 call→result 关系因源在 cleanValues 而不污染），
                    // 替代「任一实参污点 ⇒ 返回值污点」的无差别穿透
                    if (Boolean.TRUE.equals(sameFileCleanHelpers.get(methodSimpleName(target)))) {
                        cleanValues.add(target);
                    } else {
                        changed |= taintedMethods.add(target);
                    }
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
            return Result.withEvidence(withEntryKind(Result.withFlags(assumedSource
                    ? Result.inconclusive("方法内未匹配到规则 Sink，且 Source 使用了全参数回退")
                    : Result.notReachable("方法内未匹配到规则 Sink"), assumedSource, false), entryKind),
                    sourceEvidence);
        }
        if (dangerous.isEmpty()) {
            return Result.withEvidence(withEntryKind(
                    Result.withFlags(Result.inconclusive("规则未声明可确认的危险 Sink 参数槽位"),
                            assumedSource, incomplete), entryKind),
                    sourceEvidence);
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
        return Result.withEvidence(withEntryKind(Result.withFlags(new Result(verdict, reason, sinkLine),
                assumedSource, incomplete), entryKind, entryCategories), sourceEvidence);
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
                fullCode, assumedSource, frameworkSourceEntries,
                method != null ? method.getMethodBlock() : null).name(),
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

    /**
     * 目标方法定位（2026-10 重载消歧）：同名重载不再"名字首匹配"——entry 携带参数
     * 签名（源码型 (int,String) / JVM 描述符型 (ILjava/lang/String;)）时按
     * 参数个数+类型简单名消歧；entry 无签名或不可分辨时回退名字首匹配（旧行为，
     * 不恶化）。原实现丢弃括号内的参数信息，重载类（query(String)/query(int,String)）
     * 永远取 methods 列表第一个——审计第一类"同名重载取错方法"整改点。
     */
    static CodeParser.MethodInfo findMethod(CodeParser.ParseResult parseResult, String methodEntry) {
        if (parseResult == null || parseResult.getMethods() == null) {
            return null;
        }
        String base = methodEntry != null ? methodEntry : "";
        String entryParamText = null;
        int open = base.indexOf('(');
        if (open >= 0) {
            int close = base.lastIndexOf(')');
            entryParamText = close > open ? base.substring(open + 1, close) : base.substring(open + 1);
            base = base.substring(0, open);
        }
        int dot = base.lastIndexOf('.');
        String name = dot >= 0 ? base.substring(dot + 1) : base;
        java.util.List<String> entryParamTypes = parseEntryParamTypes(entryParamText);

        CodeParser.MethodInfo firstByName = null;
        for (CodeParser.MethodInfo method : parseResult.getMethods()) {
            boolean nameMatch = name.equals(method.getName())
                    || base.equals(parseResult.getClassName() + "." + method.getName());
            if (!nameMatch) {
                continue;
            }
            if (firstByName == null) {
                firstByName = method;
            }
            if (entryParamTypes != null && signatureCompatible(method, entryParamTypes)) {
                return method;
            }
        }
        return firstByName;
    }

    /** entry 参数文本 → 类型 token 列表；null=entry 无签名信息（回退首匹配）。 */
    static java.util.List<String> parseEntryParamTypes(String entryParamText) {
        if (entryParamText == null || entryParamText.trim().isEmpty()) {
            return null;
        }
        java.util.List<String> types = new java.util.ArrayList<String>();
        for (String token : entryParamText.split(",")) {
            String trimmed = token.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            int space = trimmed.indexOf(' ');
            types.add(space > 0 ? trimmed.substring(0, space) : trimmed);
        }
        // JVM 描述符无逗号分隔（(ILjava/lang/String;) 整体一个 token）：按描述符语法拆分
        if (types.size() == 1 && types.get(0).indexOf(';') >= 0) {
            types = splitJvmDescriptor(types.get(0));
        }
        return types;
    }

    /** JVM 描述符参数拆分：L…; 一段（段内的基本类型字符不截断）、[ 并入后继、基本类型单段。 */
    static java.util.List<String> splitJvmDescriptor(String descriptor) {
        java.util.List<String> parts = new java.util.ArrayList<String>();
        StringBuilder current = new StringBuilder();
        boolean inObject = false;
        for (int i = 0; i < descriptor.length(); i++) {
            char c = descriptor.charAt(i);
            current.append(c);
            if (c == 'L') {
                // 描述符里裸 'L' 只会是对象类型开头（基本类型字符已在上个分支消费并 reset）
                inObject = true;
            } else if (c == ';') {
                parts.add(current.toString());
                current.setLength(0);
                inObject = false;
            } else if (!inObject && "BCDFIJSZ".indexOf(c) >= 0) {
                parts.add(current.toString());
                current.setLength(0);
            }
        }
        if (current.length() > 0) {
            parts.add(current.toString());
        }
        return parts;
    }

    /** 参数个数一致且逐位类型简单名一致（JVM 描述符/源码形态归一化后比对）。 */
    private static boolean signatureCompatible(CodeParser.MethodInfo method, java.util.List<String> entryParamTypes) {
        java.util.List<CodeParser.ParameterInfo> params = method.getParameters();
        int declared = params == null ? 0 : params.size();
        if (declared != entryParamTypes.size()) {
            return false;
        }
        if (declared == 0) {
            return true;
        }
        for (int i = 0; i < declared; i++) {
            if (!simpleTypeName(entryParamTypes.get(i)).equalsIgnoreCase(
                    simpleTypeName(params.get(i).getType()))) {
                return false;
            }
        }
        return true;
    }

    /** 类型简单名归一化：剥包名/泛型/数组/可变参；JVM 描述符（L...;/[...）取末段标识符。 */
    private static String simpleTypeName(String type) {
        if (type == null) {
            return "";
        }
        String t = type.trim();
        while (t.startsWith("[")) {
            t = t.substring(1);
        }
        if (t.endsWith("...")) {
            t = t.substring(0, t.length() - 3);
        }
        if (t.endsWith(";") && t.startsWith("L")) {
            t = t.substring(1, t.length() - 1);
        }
        t = t.replace('/', '.');
        // JVM 基本类型码 → 源码类型名（比对口径归一）
        if (t.equals("I")) return "int";
        if (t.equals("J")) return "long";
        if (t.equals("Z")) return "boolean";
        if (t.equals("D")) return "double";
        if (t.equals("F")) return "float";
        if (t.equals("C")) return "char";
        if (t.equals("B")) return "byte";
        if (t.equals("S")) return "short";
        if (t.equals("V")) return "void";
        int generic = t.indexOf('<');
        if (generic > 0) {
            t = t.substring(0, generic);
        }
        int lastDot = Math.max(t.lastIndexOf('.'), t.lastIndexOf('$'));
        return lastDot >= 0 ? t.substring(lastDot + 1) : t;
    }

    /**
     * TODO-186③ 拒绝式守卫净化：污点变量先经「含穿越片段即拒绝」的早退守卫
     * （{@code if (v.contains("..") || v.contains("/")) return;}——basename/白名单式
     * 路径检查的常见形态），其后的 sink 不再计污点。保守限定：检查常量须含路径
     * 分隔符片段（../、/、\），且检查点后近邻存在 return/throw（拒绝语义而非
     * 分支语义）；文本序即程序序（直线代码），窗口 400 字符防跨语句误配。
     */
    private static boolean rejectGuarded(String sourceVar, CodeParser.MethodInfo method) {
        String block = method != null ? method.getMethodBlock() : null;
        if (block == null || sourceVar == null || sourceVar.isEmpty()) {
            return false;
        }
        String var = variableName(sourceVar);
        if (var.isEmpty()) {
            return false;
        }
        java.util.regex.Matcher guard = java.util.regex.Pattern
                .compile("\\b" + java.util.regex.Pattern.quote(var)
                        + "\\.(?:contains|startsWith)\\(\"([^\"]*)\"\\)")
                .matcher(block);
        while (guard.find()) {
            String literal = guard.group(1);
            if (!literal.contains("..") && !literal.contains("/") && !literal.contains("\\")) {
                continue; // 非路径分隔符常量：不按穿越守卫建模（如 contains("abc") 分支过滤）
            }
            int windowEnd = Math.min(block.length(), guard.end() + 400);
            if (block.substring(guard.end(), windowEnd).matches("(?s).*?\\b(?:return|throw)\\b.*")) {
                return true;
            }
        }
        return false;
    }

    private static boolean isTainted(String value,                                     Map<String, String> tainted,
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

    /**
     * 调用键的方法简单名（[method]new Test().doSomething() / [method]helper(a).doSomething()
     * → doSomething），供同文件 helper 摘要匹配。
     * 2026-11-05 修复：旧实现取第一个 '(' 前的头段——链式键会取到中间环节名
     * （helper(a).doSomething() → "helper"），CLEAN 摘要按错名误杀实为传播的末跳
     * （漏报方向）；改为前向扫描定位<b>最后一个顶层 '('</b>（最终调用的实参括号，
     * 实参内嵌套括号/点号不影响），再取其前最后一个 '.' 之后的标识符段。
     */
    private static String methodSimpleName(String methodKey) {
        String text = methodKey.replace("[method]", "");
        int depth = 0;
        int finalCallParen = -1;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '(') {
                if (depth == 0) {
                    finalCallParen = i;
                }
                depth++;
            } else if (c == ')' && depth > 0) {
                depth--;
            }
        }
        if (finalCallParen < 0) {
            return text; // 无括号：非调用键，原样返回（旧口径）
        }
        String head = text.substring(0, finalCallParen);
        int dot = head.lastIndexOf('.');
        return dot >= 0 ? head.substring(dot + 1) : head;
    }

    /**
     * 删除「CLEAN helper 调用」行上的 arg→result 直连桥（第四轮）：parser 的类型导向
     * 直连（形如 {@code param → bar}、带 argIndex、目标为普通变量）与 helper 摘要
     * 无关地把实参污点接到返回值变量，绕过方法键拦截——按「CLEAN helper 调用键所在行」
     * 对齐删除（同一语句的关系共享同一 line）。同 line 其它语句的直连误删面：
     * Java 同行多语句罕见，且误删只影响该行直连（污点仍可经方法键路径传播）。
     */
    private static List<CodeParser.DataFlowRelation> dropCleanHelperArgResultBridges(
            List<CodeParser.DataFlowRelation> relations, Map<String, Boolean> cleanHelpers) {
        Set<Integer> cleanHelperCallLines = new HashSet<Integer>();
        for (CodeParser.DataFlowRelation relation : relations) {
            String target = relation.getTargetVariable();
            if (target != null && target.contains("[method]") && relation.getLine() > 0
                    && Boolean.TRUE.equals(cleanHelpers.get(methodSimpleName(clean(target))))) {
                cleanHelperCallLines.add(Integer.valueOf(relation.getLine()));
            }
        }
        if (cleanHelperCallLines.isEmpty()) {
            return relations;
        }
        List<CodeParser.DataFlowRelation> filtered = new java.util.ArrayList<CodeParser.DataFlowRelation>(relations.size());
        for (CodeParser.DataFlowRelation relation : relations) {
            boolean argResultBridge = relation.getArgIndex() >= 0
                    && relation.getTargetVariable() != null
                    && !relation.getTargetVariable().contains("[method]");
            if (argResultBridge && cleanHelperCallLines.contains(Integer.valueOf(relation.getLine()))) {
                continue; // CLEAN helper 调用行上的直连桥：丢弃
            }
            filtered.add(relation);
        }
        return filtered;
    }

    /**
     * 净化调用的 arg→result 直连边剔除（第四轮，TT-01 同构）：parser 为
     * {@code var x = sanitize(a)} 生成直连边 {@code a→x}（带 argIndex、目标为普通变量），
     * 绕过净化调用键的拦截（拦截只作用于方法键目标）——按 (line, source, argIndex)
     * 与被拦截的实参关系对齐删除（与 CPGFlowService.removeSanitizerBypassEdges 同口径）。
     */
    static List<CodeParser.DataFlowRelation> removeSanitizerBypassBridges(
            List<CodeParser.DataFlowRelation> relations, TaintSanitizerRegistry registry) {
        Set<String> sanitizerHits = new HashSet<String>();
        for (CodeParser.DataFlowRelation relation : relations) {
            String target = relation.getTargetVariable();
            if (target != null && target.contains("[method]")
                    && SanitizerInterceptionPolicy.intercepts(registry, clean(target))) {
                sanitizerHits.add(relation.getLine() + ":" + clean(relation.getSourceVariable())
                        + ":" + relation.getArgIndex());
            }
        }
        if (sanitizerHits.isEmpty()) {
            return relations;
        }
        List<CodeParser.DataFlowRelation> filtered = new java.util.ArrayList<CodeParser.DataFlowRelation>(relations.size());
        for (CodeParser.DataFlowRelation relation : relations) {
            boolean argResultBridge = relation.getArgIndex() >= 0
                    && relation.getTargetVariable() != null
                    && !relation.getTargetVariable().contains("[method]");
            if (argResultBridge && sanitizerHits.contains(relation.getLine() + ":"
                    + clean(relation.getSourceVariable()) + ":" + relation.getArgIndex())) {
                continue; // 净化调用实参的直连边：丢弃
            }
            filtered.add(relation);
        }
        return filtered;
    }

    /**
     * 载体对象判定（与 DefaultCodeParser.isCarrierObjectDisplay 同源复刻——跨包 private
     * 不可见，两侧语义须同步演化）：Web 载体（request/response/session/context/principal）
     * 的污点应经「读取方法」（getParameter/getHeader 等点名读动词）进入，而非整对象传播。
     */
    static boolean isCarrierObjectDisplay(String display) {
        if (display == null) {
            return false;
        }
        int lastSpace = display.lastIndexOf(' ');
        if (lastSpace <= 0) {
            return false; // 裸变量名，无类型信息
        }
        String type = display.substring(0, lastSpace);
        return type.endsWith("HttpServletRequest") || type.endsWith("ServletRequest")
                || type.endsWith("HttpServletResponse") || type.endsWith("ServletResponse")
                || type.endsWith("ServletContext") || type.endsWith("HttpSession")
                || type.endsWith("Principal");
    }

    /**
     * 载体吞入调用的 call→result 边剔除（第五轮）：{@code scr = new X(request)} 的
     * call→result 边把「吞入 Web 载体」直接物化为返回值变量污点，是包装器整对象
     * 过近似（第三轮②已排除其 arg→result 直连，此处补 call→result 面）的结构残留
     * ——泛名取值（getTheValue 等）随后经接收者污点穿透产生误报
     * （OWASP BenchmarkTest00894：getTheValue 返回硬编码常量的「安全源」语义）。
     * 口径：仅当该调用「全部实参均为载体对象」才豁免（混合实参保持穿透）；
     * 点名读动词（getTheParameter/getTheCookie 等）走 webSources 显式路径不受影响。
     */
    static List<CodeParser.DataFlowRelation> removeCarrierOnlyCallResults(
            List<CodeParser.DataFlowRelation> relations) {
        Map<String, List<String>> callArgs = new HashMap<String, List<String>>();
        for (CodeParser.DataFlowRelation relation : relations) {
            if (relation.getArgIndex() >= 0
                    && relation.getTargetVariable() != null
                    && relation.getTargetVariable().contains("[method]")) {
                String key = relation.getLine() + ":" + clean(relation.getTargetVariable());
                List<String> args = callArgs.get(key);
                if (args == null) {
                    args = new java.util.ArrayList<String>();
                    callArgs.put(key, args);
                }
                args.add(clean(relation.getSourceVariable()));
            }
        }
        if (callArgs.isEmpty()) {
            return relations;
        }
        List<CodeParser.DataFlowRelation> filtered = new java.util.ArrayList<CodeParser.DataFlowRelation>(relations.size());
        for (CodeParser.DataFlowRelation relation : relations) {
            boolean callToResult = relation.getArgIndex() < 0
                    && relation.getSourceVariable() != null
                    && relation.getSourceVariable().contains("[method]")
                    && relation.getTargetVariable() != null
                    && !relation.getTargetVariable().contains("[method]");
            if (callToResult) {
                List<String> args = callArgs.get(relation.getLine() + ":" + clean(relation.getSourceVariable()));
                if (args != null && !args.isEmpty()) {
                    boolean allCarriers = true;
                    for (String arg : args) {
                        if (!isCarrierObjectDisplay(arg)) {
                            allCarriers = false;
                            break;
                        }
                    }
                    if (allCarriers) {
                        continue; // 全载体实参调用的返回值：不继承污点
                    }
                }
            }
            filtered.add(relation);
        }
        return filtered;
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
        if (declaredType == null && owner.endsWith("getWriter()")) {
            // Servlet 响应 writer 链式接收者（response.getWriter().print/format…）：
            // producer 返回类型未建模时的最小 sink 类型解析——getWriter() 即 PrintWriter
            declaredType = "java.io.PrintWriter";
        }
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
            // 行尾注释容错：`bar = list.get(0); // get the param value` 因不以 ';' 结尾
            // 曾匹配失败，回退到更早的字面量赋值 → 误判「确定干净」（第三轮对账定位）
            String lineText = lines[i].trim();
            int lineComment = lineText.indexOf("//");
            if (lineComment >= 0) {
                lineText = lineText.substring(0, lineComment).trim();
            }
            Matcher matcher = assignment.matcher(lineText);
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
        /** 源 API 证据（@RequestParam / getHeader / ZipEntry.getName …，不可变，空集表示未识别到源）。 */
        private final java.util.Set<String> sourceApiEvidence;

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
            this(verdict, reason, sinkLine, assumedSource, incompleteBinding, sourceKind,
                    sourceCategories, java.util.Collections.<String>emptySet());
        }

        private Result(FindingVerdict verdict, String reason, Integer sinkLine,
                       boolean assumedSource, boolean incompleteBinding, String sourceKind,
                       java.util.Set<String> sourceCategories,
                       java.util.Set<String> sourceApiEvidence) {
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
            this.sourceApiEvidence = sourceApiEvidence == null
                    ? java.util.Collections.<String>emptySet()
                    : java.util.Collections.unmodifiableSet(
                            new java.util.LinkedHashSet<String>(sourceApiEvidence));
        }

        /** 保留判定/原因/行号，附加 Source/Sink 绑定标志。 */
        private static Result withFlags(Result result, boolean assumedSource, boolean incompleteBinding) {
            return new Result(result.verdict, result.reason, result.sinkLine,
                    assumedSource, incompleteBinding, result.sourceKind, result.sourceCategories,
                    result.sourceApiEvidence);
        }

        /** 保留既有字段，附加入口 taxonomy 分类。 */
        private static Result withSourceKind(Result result, String sourceKind) {
            return new Result(result.verdict, result.reason, result.sinkLine,
                    result.assumedSource, result.incompleteBinding, sourceKind, result.sourceCategories,
                    result.sourceApiEvidence);
        }

        /** TODO-138：入口分类 + Web 源细档类别一并附加。 */
        private static Result withSourceKindAndCategories(Result result, String sourceKind,
                java.util.Set<String> sourceCategories) {
            return new Result(result.verdict, result.reason, result.sinkLine,
                    result.assumedSource, result.incompleteBinding, sourceKind, sourceCategories,
                    result.sourceApiEvidence);
        }

        /** 附上源 API 证据（sourceRequired 闸门用）。 */
        private static Result withEvidence(Result result, java.util.Set<String> sourceApiEvidence) {
            return new Result(result.verdict, result.reason, result.sinkLine,
                    result.assumedSource, result.incompleteBinding, result.sourceKind,
                    result.sourceCategories, sourceApiEvidence);
        }

        public java.util.Set<String> getSourceApiEvidence() {
            return sourceApiEvidence;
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
