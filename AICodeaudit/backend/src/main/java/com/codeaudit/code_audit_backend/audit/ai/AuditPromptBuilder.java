package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.config.AuditPromptDefaults;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/**
 * 构建 AI 漏洞审计 Prompt（支持 {CodeBlocks}、{Stack}、{RulePattern} 等）。
 * <p>
 * FULL_ONCE 使用默认模板（严格污点三条件 + 最终结论二选一）；SEGMENTED 中间轮覆盖为允许「还不确定～」。
 */
@Component
@Slf4j
@RequiredArgsConstructor
public class AuditPromptBuilder {

    private final EnvVariableRepository envVariableRepository;

    public String buildPrompt(String type, String slink, String stack, String code, String codeBlocks) {
        return buildPrompt(type, slink, stack, code, codeBlocks, "");
    }

    public String buildPrompt(String type, String slink, String stack, String code, String codeBlocks,
                              String rulePattern) {
        String template = loadTemplate();
        String blocks = codeBlocks != null && !codeBlocks.isEmpty() ? codeBlocks : (code != null ? code : "");
        String primary = code != null && !code.isEmpty() ? code : blocks;
        template = template.replace("{Type}", type != null ? type : "");
        template = template.replace("{Slink}", slink != null ? slink : "");
        template = template.replace("{RulePattern}", rulePattern != null ? rulePattern : "");
        template = template.replace("{Stack}", stack != null ? stack : "");
        template = template.replace("{CodeBlocks}", blocks);
        template = template.replace("{Code}", primary);
        if (!template.contains("{CodeBlocks}") && blocks.length() > primary.length()) {
            template = template + "\n\n## 调用栈各帧代码\n" + blocks;
        }
        return template;
    }

    public String buildPrompt(CallChainAuditContext ctx) {
        if (ctx == null) {
            return buildPrompt("", "", "", "", "");
        }
        return buildPrompt(
                ctx.getType(),
                ctx.getSlink(),
                ctx.getStack(),
                ctx.getPrimaryCode(),
                ctx.getCodeBlocks(),
                ctx.getRulePattern());
    }

    /**
     * 分段审计首轮：完整模板 + 关键窗口代码，并声明后续将自动补发中间帧。
     * 覆盖一次性对话规则：允许「还不确定～」以驱动下一批。
     */
    public String buildSegmentedFirstPrompt(CallChainAuditContext ctx, CallChainSendPlan plan) {
        String base = buildPrompt(ctx);
        int batches = plan != null ? plan.batchCount() : 1;
        int remaining = Math.max(0, batches - 1);
        StringBuilder header = new StringBuilder();
        header.append("## 分段审计模式（自动）\n");
        header.append("调用栈较长/代码量较大，本轮仅发送**关键窗口**（入口 + Sink + 邻近帧）。\n");
        header.append("计划共 ").append(batches).append(" 批；本轮为第 1 批。");
        if (remaining > 0) {
            header.append(" 若仍无法判定，请 is_vulnerable=还不确定～ 且 status=processing（method 可留空），系统将自动补发剩余 ")
                    .append(remaining).append(" 批中间帧。\n");
        } else {
            header.append("\n");
        }
        header.append("若已能判定，请 status=success 并给出「存在漏洞！」或「不是漏洞！」。\n\n");
        header.append(AuditPromptDefaults.SEGMENTED_ROUND_RULES).append("\n");
        return header + base;
    }

    /**
     * 分段审计后续轮：仅补发本批帧代码，依赖同一 conversation 历史。
     * 非最后一批时允许「还不确定～」以继续下一批。
     */
    public String buildSegmentedFollowUpPrompt(int batchIndex, int totalBatches, String codeBlocks) {
        StringBuilder sb = new StringBuilder();
        sb.append("## 分段补发代码（第 ").append(batchIndex + 1).append("/").append(totalBatches).append(" 批）\n");
        sb.append("以下为调用栈中间帧补充代码。请结合此前已发送的关键窗口与调用栈继续审计。\n");
        if (batchIndex + 1 < totalBatches) {
            sb.append("若仍需更多帧：is_vulnerable=还不确定～，status=processing；")
                    .append("若已能判定：status=success，is_vulnerable 为「存在漏洞！」或「不是漏洞！」。\n\n");
            sb.append(AuditPromptDefaults.SEGMENTED_ROUND_RULES).append("\n");
        } else {
            sb.append("这是最后一批补充代码；请尽量给出最终结论（status=success）。\n");
            sb.append("最终 is_vulnerable 只能是「存在漏洞！」或「不是漏洞！」；禁止「还不确定～」。\n");
            sb.append("按严格污点三条件裁决：仅当可控 Source、污点到达 Sink、路径无有效过滤三者均成立才可「存在漏洞！」；");
            sb.append("任一不成立或证据不足 →「不是漏洞！」。禁止用置信度放宽。\n\n");
        }
        sb.append(codeBlocks != null ? codeBlocks : "");
        return sb.toString();
    }

    /** 全部分段已发送后仍无结论时，强制收束（二选一；证据不足则不是漏洞）。 */
    public String buildSegmentedConcludePrompt() {
        return AuditPromptDefaults.SEGMENTED_CONCLUDE_RULES;
    }

    /**
     * 上一轮仅有推理、无可解析 JSON/固定字段时，强制补全结构化结论。
     */
    public String buildStructuredRepairPrompt() {
        return AuditPromptDefaults.STRUCTURED_REPAIR_PROMPT;
    }

    private String loadTemplate() {
        try {
            EnvVariable ev = envVariableRepository.findByVarName("Audit_prompt").orElse(null);
            if (ev != null && ev.isEnabled() && StringUtils.hasText(ev.getVarValue())) {
                return ev.getVarValue();
            }
            log.warn("Audit_prompt 未配置，使用内置默认模板");
            return AuditPromptDefaults.DEFAULT_TEMPLATE;
        } catch (Exception e) {
            log.error("读取 Audit_prompt 失败: {}", e.getMessage());
            return AuditPromptDefaults.DEFAULT_TEMPLATE;
        }
    }
}
