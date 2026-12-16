package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.analysis.chain.store.AuditChainStoreService;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * TODO-250 PR-1/PR-2：链闭环门（Chain Closure Gate）核——可单测，编排器只提供存取服务与开关。
 *
 * <p>背景（AVUL-SAST-00016652 复盘，见 docs/TODO-250-链级证据闭环与早停条件整改.md）：
 * 终局早停绑在漏洞级结论上，而链契约要求链级证据齐备——模型给出终局后剩余帧停发，
 * 未判定链留成「待处理」。闭环门在答案落库前按「链未闭环，交付不终止」补齐：
 *
 * <ul>
 *   <li>Tier B（PR-1）：等价类成员继承——同 eqClassKey 组内有判定代表时，
 *       无判定成员补写继承判定（零 LLM 成本）；</li>
 *   <li>Tier A（PR-2）：全局证据继承——模型声明的 PATTERN_ABSENT 断言经
 *       {@link GlobalRefutationVerifier} 服务端独立复验，全部通过才批量写落到
 *       剩余未判定链（零 LLM 成本）；任一失败整组放弃并回报失败摘要。</li>
 *   <li>Tier C 定向补码轮（PR-3）：本类预留挂点，未实现前行为止于 A/B。</li>
 * </ul>
 *
 * <p>门只补判定不写结论：漏洞级结论与人工裁量优先级不变。
 * 与 {@link ChainContractEnforcement} 串联不重叠——后者解决「模型没回填 chains」（missing），
 * 本门解决「回填了但链集合仍有缺口」（undisposed）。
 */
public final class ChainClosureGate {

    private ChainClosureGate() {
    }

    /** 闭环门入参（编排器装配；开关缺席一律 false/空——缺省退化为现状行为）。 */
    public static final class Request {
        /** 漏洞 id */
        public final Long defectId;
        /** 模型快照名（继承判定溯源用） */
        public final String model;
        /** Tier B 开关 */
        public final boolean eqInheritEnabled;
        /** Tier A 开关 */
        public final boolean globalInheritEnabled;
        /** 模型声明的全局断言（null/空 = 模型未声明，Tier A 无事可做） */
        public final List<ChainContractAnswer.GlobalRefutation> globalRefutations;
        /** 归档会话（复验语料；null → 复验 INCOMPLETE，保守放弃） */
        public final com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession archiveSession;

        public Request(Long defectId, String model, boolean eqInheritEnabled, boolean globalInheritEnabled,
                       List<ChainContractAnswer.GlobalRefutation> globalRefutations,
                       com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession archiveSession) {
            this.defectId = defectId;
            this.model = model;
            this.eqInheritEnabled = eqInheritEnabled;
            this.globalInheritEnabled = globalInheritEnabled;
            this.globalRefutations = globalRefutations;
            this.archiveSession = archiveSession;
        }
    }

    /**
     * 闭环评估入口（落库闸 persistChainVerdicts 之后调用，判定已入库为准）。
     * PR-1 签名保留（Tier B-only），PR-2 起编排器走 {@link #close(Request)}。
     */
    public static Result close(AuditChainStoreService store, boolean eqInheritEnabled,
                               Long defectId, String model) {
        return close(new Request(defectId, model, eqInheritEnabled, false, null, null), store);
    }

    public static Result close(Request request, AuditChainStoreService store) {
        Map<String, Integer> before = store.verdictSummary(request.defectId);
        if (before == null || intValue(before.get("total")) == 0) {
            // 无链（链融合未开/存量无链）：无闭环义务，直接 PASS-through
            return new Result(false, 0, 0, null, before, before);
        }
        int eqInherited = request.eqInheritEnabled
                ? store.inheritWithinEqClass(request.defectId, request.model) : 0;
        // Tier A：有断言才复验（复验通过后仅补 Tier B 之后仍空的链）
        int globalInherited = 0;
        String verifyFailure = null;
        if (request.globalInheritEnabled
                && request.globalRefutations != null && !request.globalRefutations.isEmpty()) {
            GlobalRefutationVerifier.Result verified =
                    GlobalRefutationVerifier.verify(request.globalRefutations, request.archiveSession);
            if (verified.allPassed) {
                List<String> claims = new ArrayList<String>(request.globalRefutations.size());
                for (ChainContractAnswer.GlobalRefutation claim : request.globalRefutations) {
                    claims.add(claim.getClaim());
                }
                globalInherited = store.inheritGlobalRefutation(
                        request.defectId, claims,
                        "服务端复验通过 · 共 " + request.globalRefutations.size() + " 条断言",
                        request.model);
            } else {
                verifyFailure = verified.firstFailureSummary();
            }
        }
        Map<String, Integer> after = (eqInherited + globalInherited) > 0
                ? store.verdictSummary(request.defectId) : before;
        return new Result(true, eqInherited, globalInherited, verifyFailure, before, after);
    }

    private static int intValue(Integer value) {
        return value != null ? value.intValue() : 0;
    }

    /** 闭环结果：ran=门实际评估过（存在链）；eq/global 继承写落条数；verifyFailure=复验失败摘要。 */
    public static final class Result {
        /** 门是否实际评估（false = 无链 PASS-through，无需记事件） */
        public final boolean ran;
        /** Tier B 等价类继承写落条数（0 = 无可继承） */
        public final int eqInherited;
        /** Tier A 全局证据继承写落条数（0 = 无断言/未通过/无剩余链） */
        public final int globalInherited;
        /** Tier A 复验失败摘要（通过/未触发为 null；编排器记 GLOBAL_EVIDENCE_VERIFY_FAILED 用） */
        public final String verifyFailure;
        /** 门前判定汇总（total/CONFIRMED/REFUTED/INCONCLUSIVE/undisposed） */
        public final Map<String, Integer> summaryBefore;
        /** 门外判定汇总（未发生写落时与 before 同引用） */
        public final Map<String, Integer> summaryAfter;

        Result(boolean ran, int eqInherited, int globalInherited, String verifyFailure,
               Map<String, Integer> summaryBefore, Map<String, Integer> summaryAfter) {
            this.ran = ran;
            this.eqInherited = eqInherited;
            this.globalInherited = globalInherited;
            this.verifyFailure = verifyFailure;
            this.summaryBefore = summaryBefore;
            this.summaryAfter = summaryAfter;
        }

        /** 残留未处置链数（undisposed；汇总缺席按 0）。 */
        public int undisposedAfter() {
            return summaryAfter != null && summaryAfter.get("undisposed") != null
                    ? summaryAfter.get("undisposed").intValue() : 0;
        }
    }
}
