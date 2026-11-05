package com.codeaudit.code_audit_backend.audit.cpg.taint;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * TODO-194：私有方法可达性证明——引擎对"链路根方法不可达"的四事实结构化证明。
 *
 * <p>AVUL-SAST-00017416 复盘：private static 方法 + 全项目零调用者 + 零反射边的死代码，
 * 引擎只能给 CANDIDATE+ASSUMED_SOURCE_ALL_PARAMS，AI 审计守门据此强制人工复核——
 * 可达性证明（全称否命题）在链路上无人有权签发。本证明由
 * {@link PrivateMethodReachabilityProver} 在污点引擎收尾时签发：四事实全部成立才产出，
 * 任一事实失败/未知即不产出（保守，维持现状）。产出后 finding 终局 NOT_REACHABLE
 * （evidence-only，不落漏洞单、不进 AI 审计），证明随 evidence envelope 落库可查。</p>
 */
public final class ReachabilityProof {

    /** 证明种类：私有方法 + 类内零调用点 + 图上零跨类入边 + 零反射边。 */
    public static final String KIND_PRIVATE_METHOD_NO_CALLERS = "PRIVATE_METHOD_NO_CALLERS";

    private final String kind;
    private final String method;
    private final String declaredIn;
    private final String modifiers;
    private final int inClassCallSites;
    private final int inClassInEdges;
    private final int crossClassInEdges;
    private final int reflectionInEdges;

    public ReachabilityProof(String kind,
                             String method,
                             String declaredIn,
                             String modifiers,
                             int inClassCallSites,
                             int inClassInEdges,
                             int crossClassInEdges,
                             int reflectionInEdges) {
        this.kind = kind;
        this.method = method;
        this.declaredIn = declaredIn;
        this.modifiers = modifiers;
        this.inClassCallSites = inClassCallSites;
        this.inClassInEdges = inClassInEdges;
        this.crossClassInEdges = crossClassInEdges;
        this.reflectionInEdges = reflectionInEdges;
    }

    public String getKind() {
        return kind;
    }

    public String getMethod() {
        return method;
    }

    public String getDeclaredIn() {
        return declaredIn;
    }

    public String getModifiers() {
        return modifiers;
    }

    public int getInClassCallSites() {
        return inClassCallSites;
    }

    public int getInClassInEdges() {
        return inClassInEdges;
    }

    public int getCrossClassInEdges() {
        return crossClassInEdges;
    }

    public int getReflectionInEdges() {
        return reflectionInEdges;
    }

    /** 证据 envelope 序列化视图（稳定字段序，parse 侧按同名字段读取）。 */
    public Map<String, Object> toMap() {
        Map<String, Object> map = new LinkedHashMap<String, Object>();
        map.put("kind", kind);
        map.put("method", method);
        map.put("declaredIn", declaredIn);
        map.put("modifiers", modifiers);
        map.put("inClassCallSites", Integer.valueOf(inClassCallSites));
        map.put("inClassInEdges", Integer.valueOf(inClassInEdges));
        map.put("crossClassInEdges", Integer.valueOf(crossClassInEdges));
        map.put("reflectionInEdges", Integer.valueOf(reflectionInEdges));
        return map;
    }

    @Override
    public String toString() {
        return kind + ":" + method;
    }
}
