package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * TODO-250 Tier A：全局零命中断言的服务端独立复验（权威侧，不采信模型自述）。
 * <p>
 * 复用 {@code grep_source} 工具同源同口径的 {@link ProjectArchiveSession#grepSourceLinesRegex}
 * 对每条 PATTERN_ABSENT 断言独立检索：命中数 == 0 → 通过。从严策略：
 * <ul>
 *   <li>非 PATTERN_ABSENT kind、pattern 非法、corpus 声明 project+deps（语料边界不可证）→ 拒绝；</li>
 *   <li>制品不可检索（非 zip 形态）/检索墙钟耗尽 → 整体 INCOMPLETE（保守放弃，不继承）；</li>
 *   <li>任一条拒绝/未完成 → 整组放弃（不做部分继承，防单条弱证据污染全量）。</li>
 * </ul>
 * 错误方向取舍：复验非零 → 不继承（保守）；pattern 过窄的假零命中无法在本层识别，
 * 由继承判定的显式角标（verdictInherited + note 记 pattern）留人工复核通道。
 */
public final class GlobalRefutationVerifier {

    /** 复验单模式命中上限（零命中断言只需探到 1 条即可否决，帽只防病态爆炸）。 */
    static final int VERIFY_MAX_HITS = 5;

    /** 复验墙钟（对齐 grep_source 的 15s 大制品防线）。 */
    static final long VERIFY_DEADLINE_MILLIS = 15000L;

    private GlobalRefutationVerifier() {
    }

    /** 单条断言复验结果。 */
    public enum Outcome { PASS, REJECTED, INCOMPLETE }

    public static final class Verification {
        public final ChainContractAnswer.GlobalRefutation claim;
        public final Outcome outcome;
        /** 拒绝原因（事件留痕用；PASS 时为 null） */
        public final String reason;

        Verification(ChainContractAnswer.GlobalRefutation claim, Outcome outcome, String reason) {
            this.claim = claim;
            this.outcome = outcome;
            this.reason = reason;
        }
    }

    /** 整组复验结果：allPassed=false 时继承方必须整组放弃。 */
    public static final class Result {
        public final boolean allPassed;
        public final List<Verification> verifications;

        Result(boolean allPassed, List<Verification> verifications) {
            this.allPassed = allPassed;
            this.verifications = verifications;
        }

        /** 首条失败断言的简述（事件 detail 用；全过返回 null）。 */
        public String firstFailureSummary() {
            for (Verification v : verifications) {
                if (v.outcome != Outcome.PASS) {
                    return v.outcome + ": " + (v.reason != null ? v.reason : "")
                            + " pattern=" + (v.claim != null ? v.claim.getPattern() : null);
                }
            }
            return null;
        }
    }

    /**
     * 复验一组断言（通常 1~3 条；空组直接通过——无断言即无继承义务）。
     *
     * @param session 归档会话（null / 非 zip → 全组 INCOMPLETE）
     */
    public static Result verify(List<ChainContractAnswer.GlobalRefutation> claims,
                                ProjectArchiveSession session) {
        if (claims == null || claims.isEmpty()) {
            return new Result(true, Collections.<Verification>emptyList());
        }
        if (session == null || !session.isZipReady()) {
            return incomplete(claims, "制品归档不可用（非 zip 形态），无法独立复验");
        }
        List<Pattern> patterns = new ArrayList<Pattern>(claims.size());
        List<Verification> verifications = new ArrayList<Verification>(claims.size());
        for (ChainContractAnswer.GlobalRefutation claim : claims) {
            if (claim == null) {
                return new Result(false, verifications);
            }
            if (!"PATTERN_ABSENT".equals(claim.getKind())) {
                verifications.add(new Verification(claim, Outcome.REJECTED, "不支持的 kind: " + claim.getKind()));
                continue;
            }
            String corpus = StringUtils.hasText(claim.getCorpus()) ? claim.getCorpus().trim() : "project";
            if (!"project".equals(corpus)) {
                // 语料边界不可证（依赖制品不在项目语料内）：保守拒绝，回退链级处置
                verifications.add(new Verification(claim, Outcome.REJECTED, "corpus 不可复验: " + corpus));
                continue;
            }
            Pattern pattern;
            try {
                pattern = Pattern.compile(claim.getPattern());
            } catch (Exception e) {
                verifications.add(new Verification(claim, Outcome.REJECTED, "正则无效"));
                continue;
            }
            patterns.add(pattern);
            verifications.add(new Verification(claim, null, null));
        }
        // 语法/语料层面已有拒绝 → 不再发起检索（整组已注定放弃）
        for (Verification v : verifications) {
            if (v.outcome == Outcome.REJECTED) {
                return new Result(false, verifications);
            }
        }
        Map<String, List<ProjectArchiveSession.GrepHit>> hitsByPattern;
        try {
            hitsByPattern = session.grepSourceLinesRegex(patterns, VERIFY_MAX_HITS,
                    System.currentTimeMillis() + VERIFY_DEADLINE_MILLIS);
        } catch (Exception e) {
            return incomplete(claims, "检索失败: " + e.getMessage());
        }
        boolean allPassed = true;
        for (int i = 0; i < claims.size(); i++) {
            ChainContractAnswer.GlobalRefutation claim = claims.get(i);
            String patternText = claim.getPattern();
            List<ProjectArchiveSession.GrepHit> hits = hitsByPattern != null
                    ? hitsByPattern.get(patternText) : null;
            int hitCount = hits != null ? hits.size() : 0;
            if (hitCount > 0) {
                verifications.set(i, new Verification(claim, Outcome.REJECTED,
                        "复验非零命中 " + hitCount + " 条"));
                allPassed = false;
            } else {
                verifications.set(i, new Verification(claim, Outcome.PASS, null));
            }
        }
        return new Result(allPassed, verifications);
    }

    private static Result incomplete(List<ChainContractAnswer.GlobalRefutation> claims, String reason) {
        List<Verification> verifications = new ArrayList<Verification>(claims.size());
        for (ChainContractAnswer.GlobalRefutation claim : claims) {
            verifications.add(new Verification(claim, Outcome.INCOMPLETE, reason));
        }
        return new Result(false, verifications);
    }
}
