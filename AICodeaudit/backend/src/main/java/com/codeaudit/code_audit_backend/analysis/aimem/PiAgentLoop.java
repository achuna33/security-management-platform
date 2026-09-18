package com.codeaudit.code_audit_backend.analysis.aimem;

import com.alibaba.fastjson2.JSONArray;
import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
import com.codeaudit.code_audit_backend.scan.ScanProgressReporter;
import com.codeaudit.code_audit_backend.scan.ScanStage;
import com.codeaudit.code_audit_backend.audit.ai.engine.LlmErrorClassifier;
import lombok.extern.slf4j.Slf4j;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Pi 风格 agent 循环：系统提示只放 skill 目录 → 模型用 read 加载 SKILL/playbook →
 * grep/find/read 目标 → submit_findings 结束。
 */
@Slf4j
final class PiAgentLoop {

    interface TurnRunner {
        AuditLlmResult complete(List<AuditLlmMessage> messages, JSONArray tools);
    }

    private final TurnRunner turnRunner;
    private final int maxTurns;

    PiAgentLoop(TurnRunner turnRunner, int maxTurns) {
        this.turnRunner = turnRunner;
        this.maxTurns = Math.max(2, Math.min(maxTurns, 32));
    }

    List<UnifiedFinding> run(AnalysisRequest request, PiSkillCatalog catalog, PiAgentTools tools,
                             ScanProgressReporter reporter) {
        JSONArray toolDefs = PiAgentTools.definitions();
        List<AuditLlmMessage> messages = new ArrayList<AuditLlmMessage>();
        messages.add(AuditLlmMessage.system(systemPrompt(catalog)));
        messages.add(AuditLlmMessage.user(userPrompt(request)));
        for (int turn = 1; turn <= maxTurns; turn++) {
            if (reporter != null) {
                reporter.update(turnPercent(turn), ScanStage.AI_AUDIT,
                        "Pi Agent 第 " + turn + "/" + maxTurns + " 轮");
            }
            AuditLlmResult result = turnRunner.complete(messages, toolDefs);
            if (result == null) {
                break;
            }
            if (StringUtils.hasText(result.getError()) && !result.hasToolCalls() && !result.hasAnswer()) {
                String readable = readableModelError(result.getError());
                if (reporter != null) {
                    reporter.update(turnPercent(turn), ScanStage.AI_AUDIT, readable);
                }
                throw new IllegalStateException(readable);
            }
            if (result.hasToolCalls()) {
                messages.add(AuditLlmMessage.assistantTools(result.getFullAnswer(), result.getToolCalls()));
                for (AuditLlmToolCall call : result.getToolCalls()) {
                    String output = tools.execute(call.getName(), call.getArguments());
                    log.info("Pi Agent tool={} id={} outputChars={}", call.getName(), call.getId(),
                            output == null ? 0 : output.length());
                    if (reporter != null) {
                        reporter.update(turnPercent(turn), ScanStage.AI_AUDIT,
                                "Pi Agent 工具 " + call.getName());
                    }
                    messages.add(AuditLlmMessage.tool(
                            StringUtils.hasText(call.getId()) ? call.getId() : call.getName(),
                            clipToolOutput(output)));
                    if (tools.submitted()) {
                        return tools.findings() == null
                                ? Collections.<UnifiedFinding>emptyList() : tools.findings();
                    }
                }
                continue;
            }
            String answer = result.getFullAnswer();
            if (StringUtils.hasText(answer)) {
                messages.add(AuditLlmMessage.assistant(answer));
                List<UnifiedFinding> parsed = AiMemFindingParser.parse(answer, toolsMax(tools));
                if (!parsed.isEmpty()) {
                    return parsed;
                }
            }
            messages.add(AuditLlmMessage.user(
                    "继续：用 read 加载尚未读取的 skill/playbook，或对 /target 使用 find/grep/read，完成后必须调用 submit_findings。"));
        }
        if (tools.submitted()) {
            return tools.findings();
        }
        return Collections.emptyList();
    }

    private int turnPercent(int turn) {
        int start = 14;
        int end = 86;
        if (maxTurns <= 1) {
            return start;
        }
        int boundedTurn = Math.max(1, Math.min(turn, maxTurns));
        return start + (int) Math.round((end - start) * (boundedTurn - 1) / (double) (maxTurns - 1));
    }

    private static int toolsMax(PiAgentTools tools) {
        return 30;
    }

    private static String clipToolOutput(String output) {
        if (output == null) {
            return "";
        }
        if (output.length() <= 12000) {
            return output;
        }
        return output.substring(0, 12000) + "\n/* truncated */";
    }

    static String systemPrompt(PiSkillCatalog catalog) {
        StringBuilder prompt = new StringBuilder();
        prompt.append("你是 AICodeaudit 的 Pi Agent：用工具加载 skill/playbook，再审计 /target。\n");
        prompt.append("平台已确认项目身份，禁止向操作者追问项目名。禁止使用 shell。\n");
        prompt.append("渐进式披露：系统提示只有技能目录；需要时 read 对应 SKILL.md 和 references。\n");
        prompt.append("先 read /skills/security-audit/SKILL.md，再按该 skill 加载 playbook。\n");
        prompt.append("查完证据后调用 submit_findings。proofStatus 默认 CANDIDATE。\n\n");
        prompt.append(catalog.toXml());
        return prompt.toString();
    }

    static String userPrompt(AnalysisRequest request) {
        StringBuilder prompt = new StringBuilder();
        prompt.append("请对已授权制品做 headless 安全代码审计。\n");
        prompt.append("project: ").append(request.getProjectId()).append('\n');
        prompt.append("language: ").append(defaultText(request.getLanguage(), "auto")).append('\n');
        prompt.append("artifact: ").append(defaultText(request.getArtifactPath(), "")).append('\n');
        prompt.append("目标文件都在 /target 下（WAR/JAR 内路径或解压目录）。\n");
        prompt.append("现在开始：read /skills/security-audit/SKILL.md");
        return prompt.toString();
    }

    private static String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }

    static String readableModelError(String raw) {
        String human = LlmErrorClassifier.humanize(raw);
        if (!StringUtils.hasText(human)) {
            human = raw;
        }
        if (human != null && (human.startsWith("技能引擎模型调用失败") || human.startsWith("模型供应商"))) {
            return human;
        }
        return "技能引擎模型调用失败：" + human;
    }
}
