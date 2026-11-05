package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.analysis.chain.graph.CallGraphAdjacency;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintArtifactSession.ClassSource;
import com.codeaudit.code_audit_backend.neo4j.MethodLogicalIdParser;
import com.codeaudit.code_audit_backend.neo4j.MethodNeo4jIds;
import com.github.javaparser.StaticJavaParser;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.TypeDeclaration;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.MethodReferenceExpr;
import com.github.javaparser.ast.expr.StringLiteralExpr;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * TODO-194：私有方法可达性证明器——对污点链路根方法签发"不可达"的四事实证明。
 *
 * <p>四事实（全部成立才 PROVEN，任一失败/未知即返回 null 维持现状）：</p>
 * <ol>
 *   <li>声明源码可得（制品内 .java 或反编译产物），AST 中能定位目标方法声明；</li>
 *   <li>方法为 {@code private}（Java 语言规则：仅声明类及其嵌套类可调用）；</li>
 *   <li>声明文件内（含全部嵌套类，nestmates 天然覆盖）零调用点：
 *       名字+参数个数匹配的 MethodCallExpr / 方法引用 / getDeclaredMethod·getMethod
 *       字符串字面量反射——出现任一即放弃证明（保守）；</li>
 *   <li>调用图上零入边矛盾：跨声明顶层类的 CALLS 边、反射/合成边、来源不明的边
 *       任一存在即放弃证明（可能是图误拼或分析盲区，不可签发全称否命题）。</li>
 * </ol>
 *
 * <p>证明语义：private + 类内零调用点 ⇒ 除反射（setAccessible/MethodHandles）外无进入路径；
 * 图上零反射/合成边 ⇒ 反射增强器未发现任何触达。二者合并构成工程上可辩护的死代码证明，
 * 使引擎有权将候选终局为 NOT_REACHABLE（evidence-only），替代 CANDIDATE+ASSUMED_SOURCE
 * 进入 AI 审计后被守门强制人工复核的旧路径（AVUL-SAST-00017416 案例）。</p>
 */
public class PrivateMethodReachabilityProver {

    private static final Logger log = LoggerFactory.getLogger(PrivateMethodReachabilityProver.class);

    /** 引擎收尾批处理触发标记：假设源降级（链路无真实污点源的签名形态）。 */
    private static final String TRIGGER_REASON_MARKER = "ASSUMED_SOURCE_ALL_PARAMS";

    private static final String SYNTHETIC_SOURCE_TAG = "SYNTHETIC";

    private final CallGraphAdjacency adjacency;

    public PrivateMethodReachabilityProver(CallGraphAdjacency adjacency) {
        this.adjacency = adjacency;
    }

    /**
     * 对链路根方法签发可达性证明。
     *
     * @param rootLogicalId 根方法逻辑键，如 {@code org.foo.Bar.c(Ljava/lang/String;)}
     * @param session       制品会话（源码/反编译加载与缓存复用）
     * @return 证明；任一事实不成立或不可判定返回 null（调用方维持原判定）
     */
    public ReachabilityProof prove(String rootLogicalId, TaintArtifactSession session) {
        if (rootLogicalId == null || rootLogicalId.isEmpty() || session == null || adjacency == null) {
            return null;
        }
        MethodLogicalIdParser.ParsedMethodKey key = MethodLogicalIdParser.parse(rootLogicalId);
        String classFqn = key.getClassName();
        String methodName = key.getMethodName();
        if (classFqn.isEmpty() || methodName.isEmpty() || classFqn.indexOf('.') < 0) {
            // 无包名（默认包/裸简名键）不证明——键本身可能有消歧问题（TODO-195）
            return null;
        }
        String topLevelFqn = topLevelOf(classFqn);
        Integer paramCount = descriptorParamCount(key.getSignature());

        // ── 事实1+2：定位声明源码并核对 private ──
        // 嵌套类（Outer$Inner）的源码在外层文件里，统一按顶层类 FQN 加载
        ClassSource source;
        try {
            source = session.loadForMethodEntry(topLevelFqn + "." + methodName);
        } catch (IOException loadError) {
            log.debug("可达性证明：源码加载失败 method={}: {}", rootLogicalId, loadError.getMessage());
            return null;
        }
        if (source == null || source.fullCode == null || source.fullCode.isEmpty()) {
            return null;
        }
        final CompilationUnit cu;
        try {
            cu = StaticJavaParser.parse(source.fullCode);
        } catch (Exception parseError) {
            // 反编译降级产物可能有语法残缺——不可证明
            log.debug("可达性证明：AST 解析失败 method={}: {}", rootLogicalId, parseError.getMessage());
            return null;
        }
        MethodDeclaration target = findDeclaration(cu, simpleClassNameOf(classFqn), methodName, paramCount);
        if (target == null || !target.isPrivate()) {
            return null;
        }

        // ── 事实3：声明文件内零调用点（含嵌套类/方法引用/字符串字面量反射） ──
        int callSites = countInFileCallSites(cu, methodName, paramCount);
        if (callSites > 0) {
            return null;
        }

        // ── 事实4：图上零入边矛盾 ──
        int inClassInEdges = 0;
        int crossClassInEdges = 0;
        int reflectionInEdges = 0;
        List<CallGraphAdjacency.CallerEdge> edges = adjacency.callersOf(rootLogicalId);
        if (edges != null) {
            for (CallGraphAdjacency.CallerEdge edge : edges) {
                if (edge == null) {
                    continue;
                }
                if (isReflectionEdge(edge)) {
                    reflectionInEdges++;
                    continue;
                }
                String callerClass = callerClassOf(edge.getFromKey());
                if (!callerClass.isEmpty()
                        && (callerClass.equals(topLevelFqn) || callerClass.startsWith(topLevelFqn + "$"))) {
                    inClassInEdges++;
                } else {
                    // 跨类边或来源无法解析——一律按跨类处理（保守）
                    crossClassInEdges++;
                }
            }
        }
        if (inClassInEdges > 0 || crossClassInEdges > 0 || reflectionInEdges > 0) {
            return null;
        }

        return new ReachabilityProof(
                ReachabilityProof.KIND_PRIVATE_METHOD_NO_CALLERS,
                rootLogicalId,
                classFqn,
                modifiersText(target),
                0,
                0,
                0,
                0);
    }

    /**
     * TODO-194 落库侧终局改写：证明成立时 finding 改判 NOT_REACHABLE（evidence-only）、
     * 清空降级原因、附证明。仅对 CANDIDATE/INCONCLUSIVE 生效——PROVEN/SANITIZED 是
     * 引擎已看清的更强判定，证明不可凌驾。
     *
     * @return 是否发生改写
     */
    public static boolean applyFindingOverride(UnifiedFinding finding, Map<String, Object> proof) {
        if (finding == null || proof == null || proof.isEmpty()) {
            return false;
        }
        FindingVerdict current = finding.getProofStatus();
        if (current != FindingVerdict.CANDIDATE && current != FindingVerdict.INCONCLUSIVE) {
            return false;
        }
        finding.setProofStatus(FindingVerdict.NOT_REACHABLE);
        finding.setDegradationReason(null);
        finding.setReachabilityProof(proof);
        finding.setConfidenceScore(TaintConfidencePolicy.staticVerdictConfidence(FindingVerdict.NOT_REACHABLE));
        return true;
    }

    /** 引擎收尾批处理的触发条件：判定为开放态且降级原因含假设源标记。 */
    public static boolean shouldAttempt(FindingVerdict verdict, String degradationReason) {
        return (verdict == FindingVerdict.CANDIDATE || verdict == FindingVerdict.INCONCLUSIVE)
                && degradationReason != null
                && degradationReason.contains(TRIGGER_REASON_MARKER);
    }

    private static boolean isReflectionEdge(CallGraphAdjacency.CallerEdge edge) {
        String syntheticReason = edge.getSyntheticReason();
        if (syntheticReason != null && !syntheticReason.trim().isEmpty()) {
            return true;
        }
        String sources = edge.getSources();
        return sources != null && sources.toUpperCase(Locale.ROOT).contains(SYNTHETIC_SOURCE_TAG);
    }

    /** caller 键（storageId/logicalId/key 三态）→ 调用方类 FQN；解析失败返回空串。 */
    private static String callerClassOf(String fromKey) {
        if (fromKey == null || fromKey.isEmpty()) {
            return "";
        }
        String logicalId = MethodNeo4jIds.logicalIdFromStorageId(fromKey);
        return MethodLogicalIdParser.parse(logicalId).getClassName();
    }

    /** 在编译单元全部类型声明（含嵌套）中按 类简名+方法名+参数个数 定位声明。 */
    private static MethodDeclaration findDeclaration(CompilationUnit cu,
                                                     String simpleClassName,
                                                     String methodName,
                                                     Integer paramCount) {
        for (TypeDeclaration<?> type : cu.findAll(TypeDeclaration.class)) {
            if (simpleClassName != null && !simpleClassName.isEmpty()
                    && !simpleClassName.equals(type.getNameAsString())) {
                continue;
            }
            for (MethodDeclaration method : type.getMethods()) {
                if (!methodName.equals(method.getNameAsString())) {
                    continue;
                }
                if (paramCount == null || method.getParameters().size() == paramCount.intValue()) {
                    return method;
                }
            }
        }
        return null;
    }

    /**
     * 声明文件内调用点计数：名字+参数个数匹配的 MethodCallExpr（含递归与重载误命中，
     * 一律保守计为调用点）、同名方法引用、getDeclaredMethod/getMethod 的字符串字面量反射。
     * 注释/普通字符串内容不是 AST 节点，天然不误报。
     */
    private static int countInFileCallSites(CompilationUnit cu, String methodName, Integer paramCount) {
        int count = 0;
        for (MethodCallExpr call : cu.findAll(MethodCallExpr.class)) {
            String callName = call.getNameAsString();
            if (methodName.equals(callName)) {
                if (paramCount == null || call.getArguments().size() == paramCount.intValue()) {
                    count++;
                }
            } else if (isReflectionLookupFor(callName, call, methodName)) {
                count++;
            }
        }
        for (MethodReferenceExpr reference : cu.findAll(MethodReferenceExpr.class)) {
            if (methodName.equals(reference.getIdentifier())) {
                count++;
            }
        }
        return count;
    }

    /** getDeclaredMethod/getMethod("<methodName>", ...) 的字符串字面量反射触达。 */
    private static boolean isReflectionLookupFor(String callName, MethodCallExpr call, String methodName) {
        if (!"getDeclaredMethod".equals(callName) && !"getMethod".equals(callName)) {
            return false;
        }
        for (com.github.javaparser.ast.expr.Expression argument : call.getArguments()) {
            if (argument instanceof StringLiteralExpr
                    && methodName.equals(((StringLiteralExpr) argument).getValue())) {
                return true;
            }
        }
        return false;
    }

    private static String modifiersText(MethodDeclaration method) {
        StringBuilder text = new StringBuilder();
        for (com.github.javaparser.ast.Modifier modifier : method.getModifiers()) {
            if (text.length() > 0) {
                text.append(' ');
            }
            text.append(modifier.getKeyword().asString());
        }
        return text.toString();
    }

    /** 顶层类 FQN：截首个 {@code $}（嵌套类与其外层同文件，nestmates 互访）。 */
    private static String topLevelOf(String classFqn) {
        int dollar = classFqn.indexOf('$');
        return dollar >= 0 ? classFqn.substring(0, dollar) : classFqn;
    }

    /** 类简名：嵌套类取 {@code $} 后最后一段，普通类取 {@code .} 后最后一段。 */
    private static String simpleClassNameOf(String classFqn) {
        int dollar = classFqn.lastIndexOf('$');
        int dot = classFqn.lastIndexOf('.');
        int cut = Math.max(dollar, dot);
        return cut >= 0 ? classFqn.substring(cut + 1) : classFqn;
    }

    /**
     * JVM 描述符参数个数；无描述符（源码构建的裸键）返回 null 表示未知
     * （调用点匹配退化为仅按名字，更保守）。
     */
    static Integer descriptorParamCount(String signature) {
        if (signature == null || signature.isEmpty() || signature.charAt(0) != '(') {
            return null;
        }
        int count = 0;
        int i = 1;
        while (i < signature.length() && signature.charAt(i) != ')') {
            char c = signature.charAt(i);
            if (c == '[') {
                i++;
                continue;
            }
            if (c == 'L') {
                int semi = signature.indexOf(';', i);
                if (semi < 0) {
                    return null;
                }
                i = semi + 1;
            } else {
                i++;
            }
            count++;
        }
        return count;
    }
}
