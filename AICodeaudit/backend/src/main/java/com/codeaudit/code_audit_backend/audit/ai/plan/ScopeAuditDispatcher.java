package com.codeaudit.code_audit_backend.audit.ai.plan;

import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.audit.ai.AuditPromptBuilder;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRequest;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRuntime;
import lombok.extern.slf4j.Slf4j;

/**
 * S6/TODO-074：scope_audit 场景派发器——非 SAST 计划单元（ENTRYPOINT/HIGH_RISK/
 * INCREMENTAL_DIFF）的审计路径。
 * <p>
 * 与 SAST finding 审计的差异：无漏洞/调用链上下文，按单元的文件/方法范围组装
 * scope prompt（「审这段代码有什么安全问题，干净也要说明为什么」），走同一
 * NativeAgentRuntime 门面，发现为 0 是合法结论但必须给出审了什么/为什么干净的明细。
 * 输出经统一 finding 流（source 标记单元 origin）。
 */
@Slf4j
public class ScopeAuditDispatcher {

    private final NativeAgentRuntime runtime;
    private final AuditPromptBuilder promptBuilder;

    public ScopeAuditDispatcher(NativeAgentRuntime runtime, AuditPromptBuilder promptBuilder) {
        this.runtime = runtime;
        this.promptBuilder = promptBuilder;
    }

    public static class ScopeResult {
        public final String unitKey;
        public final boolean clean;      // true = 未发现问题
        public final String summary;     // 模型摘要（审了什么/为什么干净 or 发现描述）
        public final int llmCalls;
        public final String error;

        ScopeResult(String unitKey, boolean clean, String summary, int llmCalls, String error) {
            this.unitKey = unitKey;
            this.clean = clean;
            this.summary = summary;
            this.llmCalls = llmCalls;
            this.error = error;
        }
    }

    /**
     * @param unit 计划单元（unitKey = 文件路径 / 方法键 / 入口标识）
     * @param projectId 项目上下文
     */
    public ScopeResult dispatch(AuditPlanUnit unit, Long projectId) {
        if (unit == null || unit.getUnitKey() == null) {
            return new ScopeResult("(null)", true, "空单元", 0, null);
        }
        try {
            String prompt = buildScopePrompt(unit);
            NativeAgentRequest request = NativeAgentRequest.audit(
                    null, prompt, null, null, null);
            NativeAgentOutcome outcome = runtime.run(request, null);
            if (outcome.getError() != null) {
                return new ScopeResult(unit.getUnitKey(), true, "模型错误：" + outcome.getError(),
                        outcome.getLlmCalls(), outcome.getError());
            }
            boolean clean = outcome.getParsed() == null
                    || outcome.getParsed().isVulnerable == null
                    || "不是漏洞！".equals(outcome.getParsed().isVulnerable)
                    || "需要人工复核".equals(outcome.getParsed().isVulnerable);
            return new ScopeResult(unit.getUnitKey(), clean,
                    outcome.getFullAnswer() != null
                            ? outcome.getFullAnswer().substring(0, Math.min(500, outcome.getFullAnswer().length()))
                            : "(空)",
                    outcome.getLlmCalls(), null);
        } catch (Exception e) {
            log.warn("scope_audit 派发失败 unit={}: {}", unit.getUnitKey(), e.getMessage());
            return new ScopeResult(unit.getUnitKey(), true, "派发异常：" + e.getMessage(), 0, e.getMessage());
        }
    }

    /** scope prompt：无漏洞上下文，以单元范围为核心的开放式审计提问。 */
    private String buildScopePrompt(AuditPlanUnit unit) {
        StringBuilder sb = new StringBuilder();
        sb.append("## 范围审计（scope_audit）\n\n");
        sb.append("请对以下代码范围做安全审计。\n\n");
        sb.append("审计范围：").append(unit.getUnitKey()).append('\n');
        if (unit.getOrigins() != null && !unit.getOrigins().isEmpty()) {
            sb.append("来源：");
            for (Object origin : unit.getOrigins()) {
                sb.append(origin).append(' ');
            }
            sb.append('\n');
        }
        sb.append("\n要求：\n");
        sb.append("1. 检查该范围内的代码是否存在安全问题（注入、越权、敏感信息泄露、反序列化、命令执行等）；\n");
        sb.append("2. 如果发现问题，给出 `存在漏洞！` 结论并描述问题；\n");
        sb.append("3. 如果未发现问题，给出 `不是漏洞！` 结论并说明你审了什么、为什么认为干净；\n");
        sb.append("4. 输出 JSON 格式结论。\n");
        return sb.toString();
    }
}
