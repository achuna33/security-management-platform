package com.codeaudit.code_audit_backend.finding;

import lombok.Getter;

/**
 * 「下一步」判定——把三条相互独立的判定轴（引擎判定、AI 结论、人工处置状态）派生成
 * 「建议先做什么」的分组。只读派生：不改状态、不替人下结论、不合成一个分。
 *
 * <p>与前端 {@code frontend/src/utils/nextStep.ts} 逐条同源（规则、判断顺序、归一化方式一致），
 * 两端共用测试向量 {@code contracts/finding-registry-v1/fixtures/next-step.vectors.json}
 * （前端 nextStep.vectors.test.ts / 后端 {@code NextStepResolverVectorsTest}）。
 * 改规则时先改向量，两端一起红再一起绿。队列、详情在 3000 条以内走前端判定；
 * 超过 3000 条时列表的 {@code nextStep} 过滤与 {@code next-step-counts} 计数走本类，口径不能漂移。</p>
 *
 * <p>纯函数、无 Spring 依赖：输入一条台账的三轴事实（见 {@link Input}），输出 {@link Result}。</p>
 */
public final class NextStepResolver {

    /* ───────── 下一步分组（与前端 NextStep 同值） ───────── */
    public static final String STEP_PRIORITY_CONFIRM = "priority_confirm";
    public static final String STEP_SUSPECTED_FP = "suspected_fp";
    public static final String STEP_DIVERGENT = "divergent";
    public static final String STEP_NEEDS_HUMAN = "needs_human";
    public static final String STEP_PENDING_AI = "pending_ai";
    public static final String STEP_PENDING_REVERIFY = "pending_reverify";
    /** 已确认，但还没有通报到漏洞运营（未通报、部分通报、通报失败）。 */
    public static final String STEP_PENDING_NOTIFY = "pending_notify";
    /** 已确认并发起过复测，之后还没有完成的正式扫描。 */
    public static final String STEP_PENDING_RETEST = "pending_retest";
    /** 已确认且已通报（或本项目不走通报），等整改；修好后发起复测。 */
    public static final String STEP_FOLLOW_UP = "follow_up";
    /** 已有终局结论：误报、已忽略、风险接受、已修复。 */
    public static final String STEP_DISPOSED = "disposed";

    /**
     * 全部分组；计数响应按此顺序零填充（与前端 NEXT_STEP_ORDER 同序，设计 v2 §4.3）：
     * 先判断真伪，再走确认之后的两站（待通报 → 待复测），然后是等机器的，疑似误报靠后。
     */
    public static final java.util.List<String> ALL_STEPS = java.util.Collections.unmodifiableList(
            java.util.Arrays.asList(STEP_PRIORITY_CONFIRM, STEP_DIVERGENT, STEP_NEEDS_HUMAN,
                    STEP_PENDING_NOTIFY, STEP_PENDING_RETEST, STEP_PENDING_AI, STEP_PENDING_REVERIFY,
                    STEP_SUSPECTED_FP, STEP_FOLLOW_UP, STEP_DISPOSED));

    private static final String SYNC_SYNCED = "synced";
    private static final String NOTE_SYNC_PARTIAL = "部分通报";
    private static final String NOTE_SYNC_FAILED = "通报失败";
    private static final String NOTE_SYNC_PENDING = "待通报";
    private static final String NOTE_SYNC_NONE = "未通报";

    /* ───────── 引擎判定 ───────── */
    public static final String ENGINE_PROVEN = "PROVEN";
    public static final String ENGINE_CANDIDATE = "CANDIDATE";
    public static final String ENGINE_SANITIZED = "SANITIZED";
    public static final String ENGINE_NOT_REACHABLE = "NOT_REACHABLE";
    public static final String ENGINE_INCONCLUSIVE = "INCONCLUSIVE";
    /** 引擎没有给出判定（非污点型规则、巡检发现、存量无证据）。 */
    public static final String ENGINE_NONE = "NONE";

    /* ───────── AI 结论归一分类 ───────── */
    public static final String AI_VULNERABLE = "vulnerable";
    public static final String AI_NOT_VULNERABLE = "not_vulnerable";
    public static final String AI_UNCERTAIN = "uncertain";
    public static final String AI_PENDING = "pending";
    public static final String AI_UNAUDITED = "unaudited";
    /** 审计失败（复核原因落在「审计失败」桶：基础设施故障或被跳过，重审可解）。 */
    public static final String AI_FAILED = "failed";
    /** 第三方/依赖代码豁免——AI 声明「没有审」，既不是肯定也不是否定。 */
    public static final String AI_EXEMPT = "exempt";

    /* ───────── 「需人工判断」的再分（复核原因分桶） ───────── */
    public static final String REASON_SUPPLY = "supply";
    public static final String REASON_EVIDENCE = "evidence";
    public static final String REASON_UNCERTAIN = "uncertain";
    public static final String REASON_PARSE = "parse";
    public static final String REASON_INFRA = "infra";
    /** 该分组不按复核原因细分。 */
    public static final String REASON_NONE = "none";

    /** 全部分桶；计数响应按此顺序零填充。 */
    public static final java.util.List<String> ALL_REASONS = java.util.Collections.unmodifiableList(
            java.util.Arrays.asList(REASON_EVIDENCE, REASON_SUPPLY, REASON_UNCERTAIN, REASON_PARSE, REASON_INFRA));

    private static final String STATUS_FIXED_CANDIDATE = FindingStatus.FIXED_CANDIDATE.getValue();
    private static final String STATUS_CONFIRMED = FindingStatus.CONFIRMED.getValue();
    private static final String STATUS_FALSE_POSITIVE = FindingStatus.FALSE_POSITIVE.getValue();
    private static final String STATUS_FIXED = FindingStatus.FIXED.getValue();

    private static final String NOTE_EXEMPT = "第三方/依赖代码，AI 未审计";
    private static final String NOTE_FAILED = "审计失败，可重审";
    private static final String NOTE_PENDING = "AI 结论无法解析";
    private static final String NOTE_UNAUDITED_PROVEN = "未审计";
    private static final String NOTE_UNAUDITED_NEEDS_SCREENING = "项目未开启 AI 审计，引擎无法判定";
    private static final String NOTE_UNAUDITED_NO_VERDICT = "未审计，引擎未给出确定判定";
    private static final String NOTE_ENGINE_NO_VERDICT = "引擎未给出判定";

    private static final java.util.Set<String> DISPOSED_STATUSES = java.util.Collections.unmodifiableSet(
            new java.util.HashSet<String>(java.util.Arrays.asList(
                    STATUS_CONFIRMED, STATUS_FALSE_POSITIVE, FindingStatus.IGNORED.getValue(),
                    FindingStatus.RISK_ACCEPTED.getValue(), STATUS_FIXED)));

    private static final String RESOLUTION_MANUAL_CLOSED = FindingResolutionTypes.MANUAL_CLOSED;

    private NextStepResolver() {
    }

    /* ───────────────────────── 引擎判定 ───────────────────────── */

    /**
     * 引擎判定：优先取 proofStatus（大小写不敏感、trim）；旧数据回退 hit 布尔；两者皆无为 NONE
     * （不冒充「候选」）。
     *
     * @param hit true / 1 / "1" / "true" → 已证明；false / 0 / "0" / "false" → 不可达；其余视为无
     */
    public static String engineVerdictOf(String proofStatus, Object hit) {
        String normalized = jsTrim(proofStatus).toUpperCase(java.util.Locale.ROOT);
        if (ENGINE_PROVEN.equals(normalized) || ENGINE_CANDIDATE.equals(normalized)
                || ENGINE_SANITIZED.equals(normalized) || ENGINE_NOT_REACHABLE.equals(normalized)
                || ENGINE_INCONCLUSIVE.equals(normalized)) {
            return normalized;
        }
        if (isTruthyHit(hit)) {
            return ENGINE_PROVEN;
        }
        if (isFalsyHit(hit)) {
            return ENGINE_NOT_REACHABLE;
        }
        return ENGINE_NONE;
    }

    /* ───────────────────────── AI 结论归一 ───────────────────────── */

    /**
     * AI 结论归一分类（与前端 {@code aiVerdictOf} 同序）：豁免 → 未审计 → 审计失败（复核原因在
     * infra 桶）→ 沿用列表页的子串分类（不是漏洞 / 需人工复核 / 存在漏洞 / 其余待解析）。
     */
    public static String aiVerdictOf(Input input) {
        String conclusion = input.getAiAuditConclusion();
        String reviewReasonCode = input.getReviewReasonCode();
        if (isExemptConclusion(conclusion)
                || (reviewReasonCode != null && !reviewReasonCode.isEmpty()
                        && reviewReasonCode.contains("EXEMPT_CODE_ZONE"))) {
            return AI_EXEMPT;
        }
        String classified = classifyConclusion(conclusion);
        if (AI_UNAUDITED.equals(classified)) {
            return AI_UNAUDITED;
        }
        if (reviewReasonCode != null && !reviewReasonCode.isEmpty()
                && REASON_INFRA.equals(reviewBucketOf(reviewReasonCode))) {
            return AI_FAILED;
        }
        return classified;
    }

    /** 列表页口径的子串分类（与前端 classifyAiConclusion 一致，按子串、按顺序）。 */
    private static String classifyConclusion(String aiAuditConclusion) {
        String conclusion = jsTrim(aiAuditConclusion);
        if (conclusion.isEmpty()) {
            return AI_UNAUDITED;
        }
        if (conclusion.contains("不是漏洞")) {
            return AI_NOT_VULNERABLE;
        }
        if (conclusion.contains("不适用") || conclusion.contains("代码豁免")) {
            return AI_NOT_VULNERABLE;
        }
        if (conclusion.contains("还不确定") || conclusion.contains("需要人工复核")) {
            return AI_UNCERTAIN;
        }
        if (conclusion.contains("存在漏洞")) {
            return AI_VULNERABLE;
        }
        return AI_PENDING;
    }

    private static boolean isExemptConclusion(String conclusion) {
        // 前端：Boolean(conclusion && (includes('不适用') || includes('代码豁免')))——空串为假
        return conclusion != null && !conclusion.isEmpty()
                && (conclusion.contains("不适用") || conclusion.contains("代码豁免"));
    }

    /* ───────────────────────── 复核原因分桶 ───────────────────────── */

    /**
     * 复核原因分桶（与前端 {@code reviewReason.ts#reviewBucketOf} 同序，顺序即优先级）：
     * 码为空 → uncertain。
     */
    public static String reviewBucketOf(String reason) {
        if (reason == null || jsTrim(reason).isEmpty()) {
            return REASON_UNCERTAIN;
        }
        if (reason.contains("EXEMPT_CODE_ZONE")) {
            // 豁免态只出现在非复核行（结论已是「不适用」），此处仅为码表兜底
            return REASON_EVIDENCE;
        }
        if (reason.contains("CONFIRMED_WITHOUT_POC") || reason.contains("POC_MISSING")) {
            // 确认凭据（可复现利用步骤）缺失——静态边界，人工裁决
            return REASON_EVIDENCE;
        }
        if (reason.contains("CONFIRMED_WITH_POC_ROUTE_MISMATCH") || reason.contains("POC_ROUTE_MISMATCH")) {
            // 确认凭据无效（报文打不存在接口）——人工裁决
            return REASON_EVIDENCE;
        }
        if (reason.contains("CONFIRMED_WITH_POC_PARAM_MISMATCH") || reason.contains("POC_PARAM_MISMATCH")) {
            // 确认凭据无效（参数无法绑定生效）——人工裁决
            return REASON_EVIDENCE;
        }
        if (reason.contains("PATH_AUDIT_FAILED") || reason.contains("PATH_AUDIT_SKIPPED")) {
            return REASON_INFRA;
        }
        if (reason.contains("SUPPLEMENT_UNRESOLVED") || reason.contains("SUPPLEMENT_EXHAUSTED")) {
            return REASON_SUPPLY;
        }
        if (reason.contains("CONCLUSION_UNPARSEABLE")) {
            return REASON_PARSE;
        }
        if (reason.contains("MODEL_UNCERTAIN_NOT_TERMINAL")) {
            return REASON_UNCERTAIN;
        }
        return REASON_EVIDENCE;
    }

    /* ───────────────────────── 判定主体 ───────────────────────── */

    /** 从上到下首条命中；规则表见设计文档 §9.2。 */
    public static Result resolve(Input input) {
        Input in = input != null ? input : new Input();
        String engine = engineVerdictOf(in.getProofStatus(), in.getHit());
        String ai = aiVerdictOf(in);
        String status = in.getStatus() == null || in.getStatus().isEmpty()
                ? FindingStatus.OPEN.getValue()
                : jsTrim(in.getStatus()).toLowerCase(java.util.Locale.ROOT);

        if (STATUS_FIXED_CANDIDATE.equals(status)) {
            return new Result(STEP_PENDING_REVERIFY, engine, ai, REASON_NONE, null, false, false);
        }
        if (STATUS_CONFIRMED.equals(status)) {
            // 已确认：确认之后必须回答「通报了吗、要不要复测」。通报在前——没通报出去，复测也无从谈起
            boolean divergent = AI_NOT_VULNERABLE.equals(ai);
            if (Boolean.TRUE.equals(in.getNotifyApplicable()) && !SYNC_SYNCED.equals(syncKey(in.getVulnOpsSyncStatus()))) {
                return new Result(STEP_PENDING_NOTIFY, engine, ai, REASON_NONE,
                        notifyNote(in.getVulnOpsSyncStatus()), divergent, false);
            }
            if (in.isRetestPending()) {
                return new Result(STEP_PENDING_RETEST, engine, ai, REASON_NONE, null, divergent, false);
            }
            return new Result(STEP_FOLLOW_UP, engine, ai, REASON_NONE, null, divergent, false);
        }
        if (DISPOSED_STATUSES.contains(status)) {
            boolean divergent = STATUS_FALSE_POSITIVE.equals(status) && AI_VULNERABLE.equals(ai);
            boolean unverifiedFix = STATUS_FIXED.equals(status)
                    && RESOLUTION_MANUAL_CLOSED.equals(in.getResolutionType());
            return new Result(STEP_DISPOSED, engine, ai, REASON_NONE, null, divergent, unverifiedFix);
        }

        // 以下均为「待处理」
        if (AI_EXEMPT.equals(ai)) {
            return new Result(STEP_NEEDS_HUMAN, engine, ai, REASON_NONE, NOTE_EXEMPT, false, false);
        }
        if (AI_FAILED.equals(ai)) {
            return new Result(STEP_NEEDS_HUMAN, engine, ai, REASON_INFRA, NOTE_FAILED, false, false);
        }
        if (AI_UNCERTAIN.equals(ai)) {
            String bucket = in.getReviewReasonCode() != null && !in.getReviewReasonCode().isEmpty()
                    ? reviewBucketOf(in.getReviewReasonCode())
                    : REASON_UNCERTAIN;
            return new Result(STEP_NEEDS_HUMAN, engine, ai, bucket, null, false, false);
        }
        if (AI_PENDING.equals(ai)) {
            return new Result(STEP_NEEDS_HUMAN, engine, ai, REASON_PARSE, NOTE_PENDING, false, false);
        }
        if (AI_UNAUDITED.equals(ai)) {
            if (!Boolean.FALSE.equals(in.getAiAuditEnabled())) {
                return new Result(STEP_PENDING_AI, engine, ai, REASON_NONE, null, false, false);
            }
            if (ENGINE_PROVEN.equals(engine)) {
                return new Result(STEP_PRIORITY_CONFIRM, engine, ai, REASON_NONE, NOTE_UNAUDITED_PROVEN, false, false);
            }
            return new Result(STEP_NEEDS_HUMAN, engine, ai, REASON_NONE,
                    in.isRequiresLlmScreening() ? NOTE_UNAUDITED_NEEDS_SCREENING : NOTE_UNAUDITED_NO_VERDICT,
                    false, false);
        }
        if (AI_VULNERABLE.equals(ai)) {
            if (ENGINE_SANITIZED.equals(engine) || ENGINE_NOT_REACHABLE.equals(engine)) {
                return new Result(STEP_DIVERGENT, engine, ai, REASON_NONE, null, false, false);
            }
            return new Result(STEP_PRIORITY_CONFIRM, engine, ai, REASON_NONE, null, false, false);
        }
        // ai === not_vulnerable
        if (ENGINE_PROVEN.equals(engine) || ENGINE_CANDIDATE.equals(engine)) {
            return new Result(STEP_DIVERGENT, engine, ai, REASON_NONE, null, false, false);
        }
        String note = ENGINE_NONE.equals(engine) || ENGINE_INCONCLUSIVE.equals(engine)
                ? NOTE_ENGINE_NO_VERDICT : null;
        return new Result(STEP_SUSPECTED_FP, engine, ai, REASON_NONE, note, false, false);
    }

    /* ───────────────────────── 通报与复测的附注 ───────────────────────── */

    /** 通报状态的归一键（小写、裁剪）；没有记录为空串。 */
    private static String syncKey(String vulnOpsSyncStatus) {
        return jsTrim(vulnOpsSyncStatus).toLowerCase(java.util.Locale.ROOT);
    }

    /** 与前端 notifyStatusLabel 同文：没有记录就是「未通报」，不替系统猜原因。 */
    private static String notifyNote(String vulnOpsSyncStatus) {
        String key = syncKey(vulnOpsSyncStatus);
        if ("partial".equals(key)) {
            return NOTE_SYNC_PARTIAL;
        }
        if ("failed".equals(key)) {
            return NOTE_SYNC_FAILED;
        }
        if ("pending".equals(key)) {
            return NOTE_SYNC_PENDING;
        }
        return NOTE_SYNC_NONE;
    }

    /* ───────────────────────── 输入 / 输出 ───────────────────────── */

    /** 一条台账的三轴事实。全部可缺省：空值按「未知」处理，不冒充任何一端给了结论。 */
    public static final class Input {
        /** 人工处置状态（trim、小写归一；空按 open）。 */
        private String status;
        /** 修复方式（fixed 时仅 manual_closed 严格相等才标「未经复测」，与前端一致）。 */
        private String resolutionType;
        /** AI 结论文本（台账 ai_audit_conclusion）。 */
        private String aiAuditConclusion;
        /** 复核分桶码（台账 review_reason_code）。 */
        private String reviewReasonCode;
        /** 引擎判定原值（代表快照行 proof_status；大小写不敏感、trim）。 */
        private String proofStatus;
        /** 旧数据回退：true/1/"1"/"true" → 已证明；false/0/"0"/"false" → 不可达。 */
        private Object hit;
        /** 是否「需 LLM 鉴别的 SAST 候选」。 */
        private boolean requiresLlmScreening;
        /** 项目是否开启 AI 审计；null 按开启。 */
        private Boolean aiAuditEnabled;
        /** 通报状态（台账 vuln_ops_sync_status）：synced / partial / failed / pending；没有记录为 null。 */
        private String vulnOpsSyncStatus;
        /**
         * 本项目能否通报到漏洞运营（系统已对齐且集成已配置）；null 按不能——
         * 不能通报的项目里「已确认」不产生「待通报」，否则这一组永远清不掉。
         */
        private Boolean notifyApplicable;
        /** 已确认、发起过复测，且之后还没有完成的正式扫描（由查询服务算好传入）。 */
        private boolean retestPending;

        public String getStatus() {
            return status;
        }

        public Input status(String value) {
            this.status = value;
            return this;
        }

        public String getResolutionType() {
            return resolutionType;
        }

        public Input resolutionType(String value) {
            this.resolutionType = value;
            return this;
        }

        public String getAiAuditConclusion() {
            return aiAuditConclusion;
        }

        public Input aiAuditConclusion(String value) {
            this.aiAuditConclusion = value;
            return this;
        }

        public String getReviewReasonCode() {
            return reviewReasonCode;
        }

        public Input reviewReasonCode(String value) {
            this.reviewReasonCode = value;
            return this;
        }

        public String getProofStatus() {
            return proofStatus;
        }

        public Input proofStatus(String value) {
            this.proofStatus = value;
            return this;
        }

        public Object getHit() {
            return hit;
        }

        public Input hit(Object value) {
            this.hit = value;
            return this;
        }

        public boolean isRequiresLlmScreening() {
            return requiresLlmScreening;
        }

        public Input requiresLlmScreening(boolean value) {
            this.requiresLlmScreening = value;
            return this;
        }

        public Boolean getAiAuditEnabled() {
            return aiAuditEnabled;
        }

        public Input aiAuditEnabled(Boolean value) {
            this.aiAuditEnabled = value;
            return this;
        }

        public String getVulnOpsSyncStatus() {
            return vulnOpsSyncStatus;
        }

        public Input vulnOpsSyncStatus(String value) {
            this.vulnOpsSyncStatus = value;
            return this;
        }

        public Boolean getNotifyApplicable() {
            return notifyApplicable;
        }

        public Input notifyApplicable(Boolean value) {
            this.notifyApplicable = value;
            return this;
        }

        public boolean isRetestPending() {
            return retestPending;
        }

        public Input retestPending(boolean value) {
            this.retestPending = value;
            return this;
        }
    }

    /** 判定结果：分组 + 三轴归一值 + 标记。 */
    @Getter
    public static final class Result {
        private final String step;
        private final String engine;
        private final String ai;
        /** 仅「需人工判断」有意义：supply / evidence / uncertain / parse / infra；其余分组为 none。 */
        private final String reasonBucket;
        /** 给人看的附注，例如「未经 AI 审计」；无附注为 null。 */
        private final String note;
        /** 人工已处置而 AI 结论相反。 */
        private final boolean divergent;
        /** 已修复但未经复测（人工关闭）。 */
        private final boolean unverifiedFix;

        Result(String step, String engine, String ai, String reasonBucket, String note,
               boolean divergent, boolean unverifiedFix) {
            this.step = step;
            this.engine = engine;
            this.ai = ai;
            this.reasonBucket = reasonBucket;
            this.note = note;
            this.divergent = divergent;
            this.unverifiedFix = unverifiedFix;
        }
    }

    /* ───────────────────────── 工具 ───────────────────────── */

    private static boolean isTruthyHit(Object hit) {
        return Boolean.TRUE.equals(hit) || numberEquals(hit, 1) || "1".equals(hit) || "true".equals(hit);
    }

    private static boolean isFalsyHit(Object hit) {
        return Boolean.FALSE.equals(hit) || numberEquals(hit, 0) || "0".equals(hit) || "false".equals(hit);
    }

    private static boolean numberEquals(Object hit, int expected) {
        // JS 里 hit === 1 对 number 类型成立；JSON 解析可能得到 Integer/Long/Double，按整数值比较
        return hit instanceof Number && ((Number) hit).doubleValue() == (double) expected;
    }

    /**
     * 与 JavaScript {@code String.prototype.trim()} 等价的空白裁剪（JS 的空白集含 NBSP、BOM 等，
     * Java 的 {@code String#trim()} 只裁 ASCII ≤ 0x20）。null → 空串。
     */
    public static String jsTrim(String value) {
        if (value == null) {
            return "";
        }
        int start = 0;
        int end = value.length();
        while (start < end && isJsWhitespace(value.charAt(start))) {
            start++;
        }
        while (end > start && isJsWhitespace(value.charAt(end - 1))) {
            end--;
        }
        return value.substring(start, end);
    }

    private static boolean isJsWhitespace(char c) {
        return Character.isWhitespace(c) || Character.isSpaceChar(c) || c == '\uFEFF';
    }
}
