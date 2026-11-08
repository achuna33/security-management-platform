package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.audit.parser.CodeParser;
import com.codeaudit.code_audit_backend.audit.parser.DefaultCodeParser;

import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 同文件方法摘要（第四轮能力提升）：对与入口方法<b>同文件声明</b>的 helper 方法做
 * 「形参污点是否可达 return」的保守 may 判定，供 {@link SingleMethodTaintAnalyzer}
 * 在调用点决定返回值污点——替代「任一实参污点 ⇒ 返回值污点」的无差别穿透。
 *
 * <p>动机（OWASP 基准 14 个误报的共因）：净化语义藏在同文件 helper 内
 * （{@code private static doSomething} 里 ESAPI 编码、常量条件选常量支、
 * Base64/容器混淆链），单方法核看不见 helper 体，一律按穿透处理产生误报；
 * 反之 helper 真穿透时穿透假设正确——摘要只收窄「确认干净」的一侧。</p>
 *
 * <p>语义：全形参作种子，跑与单方法核同构的关系 fixpoint（常量条件折叠、
 * 迭代集合关系、数组读取等随 {@link DefaultCodeParser#analyzeDataFlow} 生效），
 * 内置净化白名单（{@link TaintSanitizerRegistry}，无规则正则口径）截断传播；
 * 全部 return 关系源干净 → CLEAN（登记），任一 return 可达污点 → TAINTED（不登记，
 * 维持穿透），无 return / 解析失败 → 不登记。同名多载取「更脏」合并（防多载误杀）。</p>
 *
 * <p>已知边界（落档为下一轮方向）：容器按位语义（add 后 get(1) 读安全位）与跨类
 * 反射/工厂（ThingFactory.createThing）不在摘要建模内——按 TAINTED 口径保守穿透。
 * 名碰撞边界：同文件方法与 JDK 常用方法同名（如 append）时摘要在调用侧按简单名
 * 生效，误判面与污点核既有方法名回退匹配口径一致。</p>
 */
public final class SameFileMethodSummarizer {

    private SameFileMethodSummarizer() {
    }

    /**
     * 摘要同文件 helper 的「确认干净」判定。
     *
     * @param parseResult     整文件解析结果（含 helper 的 MethodInfo）
     * @param fullCode        完整源码（helper 体关系生成与 Web 源收集用）
     * @param entryMethodName 入口方法名（排除自身）
     * @return 方法简单名 → TRUE（仅含确认干净的 helper；未登记 = 穿透/不可判）
     */
    public static Map<String, Boolean> summarizeCleanHelpers(
            CodeParser.ParseResult parseResult, String fullCode, String entryMethodName) {
        Map<String, Boolean> cleanHelpers = new HashMap<String, Boolean>();
        if (parseResult == null || fullCode == null || fullCode.trim().isEmpty()) {
            return cleanHelpers;
        }
        List<CodeParser.MethodInfo> methods = parseResult.getMethods();
        if (methods == null || methods.size() <= 1) {
            return cleanHelpers;
        }
        DefaultCodeParser parser = new DefaultCodeParser();
        // 内置净化白名单（无规则正则）：encodeForHTML / PreparedStatement 绑定族 / 数值强转族
        TaintSanitizerRegistry registry = TaintSanitizerRegistry.create(null);
        // 同名多载合并：任一载不干净即整体不登记（更脏优先）
        Map<String, Boolean> merged = new HashMap<String, Boolean>();
        for (CodeParser.MethodInfo helper : methods) {
            if (helper.getName() == null || helper.getName().equals(entryMethodName)) {
                continue;
            }
            // 零形参方法不参与摘要：摘要的污点入口语义是「形参污点是否可达 return」，
            // 访问器（getX）返回的是字段——字段污点由框架绑定注入（TODO-186 访问器
            // 伪源语义承载，如 SpringXml SearchForm.getKeyword），摘要会把它误判 CLEAN
            // 而误杀（框架统计基准 spring-xml 三例回归的根因）。
            // 2026-11-05 修复：零参载在场时该名字整体投 FALSE（不登记 CLEAN）——
            // 调用侧按简单名匹配，同名混载（f(String) 净化型 + f() 访问器）会把
            // obj.f() 的 receiver/字段污点传播也判成 CLEAN（漏报方向）。
            if (helper.getParameters() == null || helper.getParameters().isEmpty()) {
                merged.put(helper.getName(), Boolean.FALSE);
                continue;
            }
            if (helper.getBody() == null || helper.getBody().trim().isEmpty()) {
                merged.put(helper.getName(), Boolean.FALSE);
                continue;
            }
            Boolean clean = summarizeOne(parser, registry, helper, fullCode);
            if (clean == null) {
                merged.put(helper.getName(), Boolean.FALSE);
            } else {
                Boolean previous = merged.get(helper.getName());
                // 首个载直接采纳；多载合并取「更脏」（任一载不干净即整体不登记）
                merged.put(helper.getName(), previous == null
                        ? clean
                        : (Boolean.TRUE.equals(previous) && clean.booleanValue() ? Boolean.TRUE : Boolean.FALSE));
            }
        }
        for (Map.Entry<String, Boolean> entry : merged.entrySet()) {
            if (Boolean.TRUE.equals(entry.getValue())) {
                cleanHelpers.put(entry.getKey(), Boolean.TRUE);
            }
        }
        return cleanHelpers;
    }

    /**
     * TODO-211/J3② 跨类 helper 判净摘要：对制品内跨文件 helper（调用方按简名解析到唯一
     * 类源码后传入），与同文件版同构（全参种子 fixpoint + 净化拦截 + 容器账本 + 载体豁免）。
     * 只收窄"确认干净"侧：TRUE 才值得登记（FALSE/null 按既有穿透，语义只收窄不放宽）。
     *
     * @param helperSimpleName callee 简单名（用于在 helperClassSource 中定位方法）
     * @param helperClassSource helper 所在类的完整源码
     * @return Boolean.TRUE=确认干净；null=不可判/未找到/可达污点（不登记）
     */
    public static Boolean summarizeCrossFileCleanHelper(String helperSimpleName, String helperClassSource) {
        if (helperSimpleName == null || helperClassSource == null || helperClassSource.trim().isEmpty()) {
            return null;
        }
        try {
            com.codeaudit.code_audit_backend.audit.parser.CodeParser.ParseResult parsed =
                    new DefaultCodeParser().parseSourceCode(helperClassSource);
            if (parsed == null || parsed.getMethods() == null) {
                return null;
            }
            // 同名多载合并语义与同文件版一致：任一载不干净即整体不登记（更脏优先）——
            // 全部载逐一摘要，出现 FALSE 即返回 null（不登记）
            DefaultCodeParser parser = new DefaultCodeParser();
            TaintSanitizerRegistry registry = TaintSanitizerRegistry.create(null);
            boolean seen = false;
            for (com.codeaudit.code_audit_backend.audit.parser.CodeParser.MethodInfo m : parsed.getMethods()) {
                if (!helperSimpleName.equals(m.getName())) {
                    continue;
                }
                seen = true;
                Boolean verdict = summarizeOne(parser, registry, m, helperClassSource);
                if (!Boolean.TRUE.equals(verdict)) {
                    return null;
                }
            }
            return seen ? Boolean.TRUE : null;
        } catch (Exception e) {
            return null; // 摘要失败不阻断（回退穿透）
        }
    }

    /**
     * 单个 helper 摘要：TRUE=确认干净（形参污点到不了 return）；
     * FALSE=可达污点（穿透）；null=不可判（无 return 关系/异常，按穿透）。
     */
    private static Boolean summarizeOne(DefaultCodeParser parser, TaintSanitizerRegistry registry,
                                        CodeParser.MethodInfo helper, String fullCode) {
        try {
            List<CodeParser.DataFlowRelation> relations = parser.analyzeDataFlow(helper, fullCode);
            if (relations == null || relations.isEmpty()) {
                return null;
            }
            // 净化调用直连边剔除（与单方法核同口径）：helper 内 var x = sanitize(a) 的
            // 直连边绕过净化拦截，会让赋值式净化 helper（ESAPI encode 后 return 变量）
            // 被误判 TAINTED 而失去摘要意义（OWASP BenchmarkTest01251 家族根因）
            relations = SingleMethodTaintAnalyzer.removeSanitizerBypassBridges(relations, registry);
            // 载体吞入调用的 call→result 豁免（第五轮，与单方法核同口径）
            relations = SingleMethodTaintAnalyzer.removeCarrierOnlyCallResults(relations);
            Map<String, String> tainted = new HashMap<String, String>();
            if (helper.getParameters() != null) {
                for (CodeParser.ParameterInfo parameter : helper.getParameters()) {
                    tainted.put(parameter.getName(), parameter.getType());
                }
            }
            // helper 体内的直接 Web 源（如包装器 getTheParameter）也按污点种子——
            // 这类 helper 的 return 真可达污点，应判 FALSE（穿透）而非干净
            tainted.putAll(parser.collectWebInputTaintSources(helper, fullCode));
            // 容器污点账本（与方法核同口径）：put/get 常量键 round-trip、add/remove/get
            // 按位语义必须在摘要内生效——真传播型 helper（OWASP 标注 vulnerable 的
            // map.put("k",param);bar=map.get("k") 与 remove(0) 前移形态）没有账本会被
            // 误判 CLEAN 而误杀 TP；反向 get(1) 读安全位也靠账本判干净（消 FP）
            Map<String, String> containerReads = ContainerTaintLedger.scan(
                    helper, fullCode, new HashSet<String>(tainted.keySet()));
            for (Map.Entry<String, String> containerRead : containerReads.entrySet()) {
                if (!tainted.containsKey(containerRead.getKey())) {
                    tainted.put(containerRead.getKey(), ContainerTaintLedger.TAINT_MARKER);
                }
            }
            Set<String> taintedMethods = new HashSet<String>();
            Set<String> cleanValues = new HashSet<String>();
            Map<String, Pattern> keyPatternCache = new HashMap<String, Pattern>();
            for (int pass = 0; pass < Math.max(2, relations.size() + 1); pass++) {
                boolean changed = false;
                for (CodeParser.DataFlowRelation relation : relations) {
                    String source = clean(relation.getSourceVariable());
                    String target = clean(relation.getTargetVariable());
                    boolean sourceTainted = isTainted(source, tainted, taintedMethods, keyPatternCache)
                            && !cleanValues.contains(source);
                    if (!sourceTainted) {
                        continue;
                    }
                    boolean targetIsMethod = relation.getTargetVariable() != null
                            && relation.getTargetVariable().contains("[method]");
                    if (targetIsMethod) {
                        if (SanitizerInterceptionPolicy.intercepts(registry, target)) {
                            // 净化调用：返回值不携带污点（与单方法核拦截口径一致）
                            cleanValues.add(target);
                            continue;
                        }
                        changed |= taintedMethods.add(target);
                    } else {
                        String targetName = variableName(target);
                        if (!targetName.isEmpty() && !"return".equals(targetName)) {
                            changed |= tainted.put(targetName, "<derived>") == null;
                        }
                    }
                }
                if (!changed) {
                    break;
                }
            }
            boolean hasReturn = false;
            boolean anyReturnTainted = false;
            for (CodeParser.DataFlowRelation relation : relations) {
                if ("return".equals(relation.getTargetVariable() != null
                        ? relation.getTargetVariable().trim() : null)) {
                    hasReturn = true;
                    if (isTainted(clean(relation.getSourceVariable()), tainted, taintedMethods, keyPatternCache)
                            && !cleanValues.contains(clean(relation.getSourceVariable()))) {
                        anyReturnTainted = true;
                        break;
                    }
                }
            }
            if (!hasReturn) {
                return null;
            }
            return Boolean.valueOf(!anyReturnTainted);
        } catch (Exception e) {
            return null;
        }
    }

    // ── 与 SingleMethodTaintAnalyzer 同口径的私有判定（保持两者独立演化）──

    private static boolean isTainted(String value, Map<String, String> tainted,
                                     Set<String> taintedMethods, Map<String, Pattern> keyPatternCache) {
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
}
