package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.analysis.chain.model.AuditChain;
import org.springframework.util.StringUtils;

import java.util.List;

/**
 * S2/TODO-070 PR-2：链契约执法核（可单测，编排器只提供 repair 执行器）。
 * 违规必触发 repair（有执行器且轮数>0 时），repair 后干净 → REPAIRED，仍脏 → VIOLATED；
 * 无执行器/轮数耗尽 → 直接 VIOLATED——「漏链 100% 触发 repair/标记」的机制保证。
 * repair 的输出只用于契约判定补齐，不回写结论（结论仍由原解析器负责）。
 */
public final class ChainContractEnforcement {

    /** repair 执行器：发送追问提示，返回补齐后的全文（失败/空返回 null）。 */
    public interface RepairRunner {
        String repair(ChainSupersetVerifier.Violations violations);
    }

    public enum Outcome { CLEAN, REPAIRED, VIOLATED }

    public static final class Result {
        public final Outcome outcome;
        public final ChainContractAnswer answer;
        public final ChainSupersetVerifier.Violations violations;
        public final int repairRounds;

        Result(Outcome outcome, ChainContractAnswer answer,
               ChainSupersetVerifier.Violations violations, int repairRounds) {
            this.outcome = outcome;
            this.answer = answer;
            this.violations = violations;
            this.repairRounds = repairRounds;
        }
    }

    private ChainContractEnforcement() {
    }

    public static Result enforce(List<AuditChain> expected, String fullAnswer,
                                 RepairRunner repairRunner, int maxRepairRounds) {
        if (expected == null || expected.isEmpty()) {
            return new Result(Outcome.CLEAN, null, null, 0);
        }
        ChainContractAnswer answer = ChainContractAnswerParser.parse(fullAnswer);
        ChainSupersetVerifier.Violations violations = ChainSupersetVerifier.verify(expected, answer);
        if (violations.isEmpty()) {
            return new Result(Outcome.CLEAN, answer, violations, 0);
        }
        if (repairRunner == null || maxRepairRounds <= 0) {
            return new Result(Outcome.VIOLATED, answer, violations, 0);
        }
        String repairedAnswer = repairRunner.repair(violations);
        if (!StringUtils.hasText(repairedAnswer)) {
            return new Result(Outcome.VIOLATED, answer, violations, 1);
        }
        ChainContractAnswer repaired = ChainContractAnswerParser.parse(repairedAnswer);
        ChainSupersetVerifier.Violations repairedViolations = ChainSupersetVerifier.verify(expected, repaired);
        if (repairedViolations.isEmpty()) {
            return new Result(Outcome.REPAIRED, repaired, violations, 1);
        }
        return new Result(Outcome.VIOLATED, repaired, repairedViolations, 1);
    }
}
