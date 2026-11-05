package com.codeaudit.code_audit_backend.analysis;

/**
 * verdict → 漏洞行落库闸门（全引擎唯一口径）。
 *
 * 口径（对齐 csharp/php/go evidence-only-verdicts 与 go-deep taint v2 §6.2）：
 * 1. 负判定（SANITIZED / NOT_REACHABLE / INCONCLUSIVE）只落证据不落漏洞行——
 *    SANITIZED/NOT_REACHABLE 是"不是漏洞"的结论，INCONCLUSIVE 是引擎局限导致的无法判定，
 *    落成 status=open 都会以误报污染台账；
 * 2. SQL 注入精度闸门：非 PROVEN 的 SQL 注入只落证据（与负判定闸门独立、始终生效）。
 *
 * 新引擎/新语言接入必须走本闸门，不得自行实现 verdict→status 判定，
 * 避免 Java SastRuleNeo4jEngine 历史上的口径分裂（仅 SQLi 拦截非 PROVEN，
 * 其他规则负判定照落 open）再次出现。
 */
public final class FindingVerdictGate {

    private FindingVerdictGate() {
    }

    /** 负判定：只落证据不落漏洞行。 */
    public static boolean isEvidenceOnly(FindingVerdict verdict) {
        return verdict == FindingVerdict.SANITIZED
                || verdict == FindingVerdict.NOT_REACHABLE
                || verdict == FindingVerdict.UNEXPLOITABLE
                || verdict == FindingVerdict.INCONCLUSIVE;
    }

    /**
     * 漏洞行落库闸门：负判定只落证据；SQL 注入非 PROVEN 只落证据；
     * 其余（PROVEN/CANDIDATE 的非 SQLi 规则）落漏洞行。
     */
    public static boolean shouldPersistVulnerability(FindingVerdict verdict, boolean sqlInjectionRule) {
        if (isEvidenceOnly(verdict)) {
            return false;
        }
        return !sqlInjectionRule || verdict == FindingVerdict.PROVEN;
    }
}
