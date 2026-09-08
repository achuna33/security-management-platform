package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.scan.ScanProgressReporter;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

@Component
@RequiredArgsConstructor
public class AiMemLlmAuditor {

    private final AiMemEngineProperties properties;
    private final AiMemPlaybookResources playbookResources;
    private final SkillEngineInvoker skillEngineInvoker;
    private final PiAgentAuditor piAgentAuditor;

    public AiMemAuditOutcome run(AnalysisRequest request, Path artifactPath,
                                 AiMemRunContext runContext) throws IOException {
        String degradedReason = null;
        if (properties.isAgentEnabled() && piAgentAuditor != null) {
            runContext.checkAbort();
            ScanProgressReporter reporter = request.getScanExecutionContext() != null
                    ? request.getScanExecutionContext().getProgressReporter() : null;
            List<UnifiedFinding> agentFindings = piAgentAuditor.run(request, artifactPath, reporter, runContext);
            if (agentFindings != null) {
                return new AiMemAuditOutcome(agentFindings, null);
            }
            // Pi Agent 未 submit 且无 findings：静默回落 ONE_SHOT 在此显式化（方案 S1-7 / E11）
            degradedReason = "AI_MEM_AGENT_TO_ONESHOT";
        }
        runContext.checkAbort();
        List<AiMemSourceInventory.SourceSnippet> sources = AiMemSourceInventory.read(
                artifactPath, properties.getMaxFiles(), properties.getMaxFileChars());
        String prompt = buildPrompt(request, sources);
        SkillEngineInvoker.EngineStreamOutcome outcome = skillEngineInvoker.stream(null, prompt, null);
        if (outcome == null) {
            throw new IOException("AI 技能引擎未返回模型结果");
        }
        runContext.recordUsage(outcome.getPromptTokens(), outcome.getCompletionTokens());
        if (StringUtils.hasText(outcome.getError()) && !outcome.hasPartial()) {
            throw new IOException("AI 技能引擎模型未就绪: " + outcome.getError());
        }
        String answer = outcome.getFullAnswer();
        if (!StringUtils.hasText(answer)) {
            throw new IOException("AI 技能引擎未产出 findings JSON");
        }
        return new AiMemAuditOutcome(
                AiMemFindingParser.parse(answer, properties.getMaxFindings()), degradedReason);
    }

    private String buildPrompt(AnalysisRequest request, List<AiMemSourceInventory.SourceSnippet> sources) {
        StringBuilder prompt = new StringBuilder();
        prompt.append("你正在作为 AICodeaudit 的「AI 技能引擎」做一次 headless 安全代码审计。\n");
        prompt.append("平台项目 ID（即 playbook 中的 project 名称，无需再询问）: ")
                .append(request.getProjectId()).append("\n");
        prompt.append("语言: ").append(defaultText(request.getLanguage(), "auto")).append("\n");
        prompt.append("制品: ").append(defaultText(request.getArtifactPath(), "")).append("\n\n");
        prompt.append(playbookResources.loadPlaybookExcerpt()).append("\n\n");
        prompt.append("## 任务\n");
        prompt.append("阅读下列源码摘录，优先寻找默认 SAST 引擎做不到的问题：权限绕过、IDOR、对象范围缺失、");
        prompt.append("客户端可控身份、鉴权注解遗漏、危险配置。注入/RCE 仅在证据完整时报告。\n");
        prompt.append("只输出一个 JSON 对象，格式：\n");
        prompt.append("{\"findings\":[{\"title\":\"...\",\"type\":\"ACCESS_CONTROL|IDOR|SQL_INJECTION|...\",");
        prompt.append("\"severity\":\"HIGH|MEDIUM|LOW\",\"file\":\"相对路径\",\"line\":1,\"methodName\":\"...\",");
        prompt.append("\"description\":\"证据化描述\",\"recommendation\":\"修复建议\",");
        prompt.append("\"ruleCode\":\"AUTHZ_MISSING_GUARD\",\"proofStatus\":\"CANDIDATE\",");
        prompt.append("\"confidence\":0.6,\"evidence\":\"关键代码证据\"}]}\n");
        prompt.append("没有发现问题则 findings 为空数组。禁止输出 JSON 以外的文字。\n\n");
        prompt.append("## 源码摘录\n");
        if (sources == null || sources.isEmpty()) {
            prompt.append("（未抽取到源码文件）\n");
            return prompt.toString();
        }
        for (AiMemSourceInventory.SourceSnippet snippet : sources) {
            prompt.append("### ").append(snippet.getPath()).append("\n```\n")
                    .append(snippet.getContent()).append("\n```\n\n");
        }
        return prompt.toString();
    }

    private static String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }
}
