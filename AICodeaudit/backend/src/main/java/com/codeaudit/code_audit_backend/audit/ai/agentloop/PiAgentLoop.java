package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.aimem.PiAgentTools;
import com.codeaudit.code_audit_backend.analysis.aimem.AiMemFindingParser;
import com.codeaudit.code_audit_backend.analysis.aimem.AuditSummaryValidator;
import com.codeaudit.code_audit_backend.analysis.aimem.PiSkillCatalog;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
import com.codeaudit.code_audit_backend.scan.ScanProgressReporter;
import com.codeaudit.code_audit_backend.scan.ScanStage;
import com.codeaudit.code_audit_backend.audit.ai.engine.LlmErrorClassifier;
import com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryLedger;
import com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryReport;
import lombok.extern.slf4j.Slf4j;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * S9/TODO-077 Phase A：自 aimem 包私有上移为公共运行时（AI_MEM 调用方改引本类；
 * 工具定义默认仍由 PiAgentTools 供给，Phase B 经 AgentToolbox 统一注册）。
 * Pi 风格 agent 循环：系统提示只放 skill 目录 → 模型用 read 加载 SKILL/playbook →
 * grep/find/read 目标 → submit_findings 结束。
 */
@Slf4j
public final class PiAgentLoop {

    /** Tool-message clip for source/search output; search pages are sized below this. */
    private static final int MAX_TOOL_OUTPUT_CHARS = 12000;
    /** Skill/reference documents are contracts and must retain their tail. */
    private static final int MAX_SKILL_TOOL_OUTPUT_CHARS = 32768;

    public interface TurnRunner {
        AuditLlmResult complete(List<AuditLlmMessage> messages, JSONArray tools);
    }

    public interface ExecutionListener {
        default void checkAbort() { }
        default void message(int turn, AuditLlmMessage message, AuditLlmResult result) { }
        default void toolStarted(int turn, AuditLlmToolCall call) { }
        default void toolCompleted(int turn, AuditLlmToolCall call, String output,
                                   RuntimeException error, long durationMs) { }
    }

    private final TurnRunner turnRunner;
    private final int maxTurns;
    private final ExecutionListener executionListener;
    /** W2/TODO-167：上下文治理（null=关闭，默认零漂移；巡检与审计同口径）。 */
    private ContextGovernor contextGovernor;
    private final EvidenceDeliveryLedger evidenceDeliveryLedger = new EvidenceDeliveryLedger();

    public PiAgentLoop(TurnRunner turnRunner, int maxTurns) {
        this(turnRunner, maxTurns, new ExecutionListener() { });
    }

    public PiAgentLoop(TurnRunner turnRunner, int maxTurns, ExecutionListener executionListener) {
        this.turnRunner = turnRunner;
        // A fixed 16/24-turn ceiling is too small for the required inventory
        // plus eight independent review passes.  Keep a hard safety bound,
        // but let deployment configuration use a larger budget.
        // W1/TODO-166：巡检轮次钳制（2..64）收进 PiScenePolicy.forInspection 单一工厂
        this.maxTurns = PiScenePolicy.forInspection(maxTurns).getMaxTurns();
        this.executionListener = executionListener;
    }

    /** W2/TODO-167：上下文治理接线（null=关闭）。 */
    public PiAgentLoop setContextGovernor(ContextGovernor contextGovernor) {
        this.contextGovernor = contextGovernor;
        return this;
    }

    public List<UnifiedFinding> run(AnalysisRequest request, PiSkillCatalog catalog, PiAgentTools tools,
                             ScanProgressReporter reporter) {
        return run(request, catalog, tools, reporter, new ArrayList<AuditLlmMessage>());
    }

    public List<UnifiedFinding> run(AnalysisRequest request, PiSkillCatalog catalog, PiAgentTools tools,
                             ScanProgressReporter reporter, List<AuditLlmMessage> messages) {
        return runWithSummary(request, catalog, tools, reporter, messages).getFindings();
    }

    public RunResult runWithSummary(AnalysisRequest request, PiSkillCatalog catalog, PiAgentTools tools,
                             ScanProgressReporter reporter, List<AuditLlmMessage> messages) {
        evidenceDeliveryLedger.reset();
        tools.enableEvidenceDeliveryTracking();
        JSONArray toolDefs = PiAgentTools.definitions();
        appendMessage(messages, 0, AuditLlmMessage.system(systemPrompt(catalog)), null);
        appendMessage(messages, 0, AuditLlmMessage.user(userPrompt(request)), null);
        for (int turn = 1; turn <= maxTurns; turn++) {
            executionListener.checkAbort();
            tools.setFinalTurn(turn == maxTurns);
            if (turn == maxTurns) {
                appendMessage(messages, turn, AuditLlmMessage.user(
                        "这是本次审计的最后一轮。请依据已有工具输出收束审计，立即调用 submit_findings 提交有证据支持的发现。"
                                + "不要编造结论；确无有证据支持的发现时提交空 findings。"
                                + "已完成 pass 必须先调用 audit_pass，并引用工具输出中的真实 receiptId；平台会从收据生成 reviewPasses/passLedger。稳定 id 为 inventory、entrypoints-authz、injections-dataflow、files-boundaries、business-state、configuration-deployment、sinks-callers、independent-review；未完成的保留 unresolved。"
                                + "必须同时提交完整 auditSummary；若有任何未读取、截断、动态目标或预算限制，status 使用 PARTIAL。"), null);
            }
            if (reporter != null) {
                reporter.update(turnPercent(turn), ScanStage.AI_AUDIT,
                        "Pi Agent 第 " + turn + "/" + maxTurns + " 轮");
            }
            // The final turn still exposes read/find/grep.  A submit-only
            // boundary drops the last file batch exactly when a large audit
            // needs it most; the prompt asks for submission, while the tool
            // gate still enforces the final envelope and PARTIAL semantics.
            // W2/TODO-167：发送前治理——超窗先压缩；压缩后仍超窗按既有致命错误口径终止
            if (contextGovernor != null) {
                contextGovernor.beforeSend(messages);
                if (contextGovernor.isOverflowAfterCompaction()) {
                    throw new IllegalStateException("技能引擎模型调用失败：上下文压缩后仍超过窗口预算（载体+近窗即超限）");
                }
            }
            evidenceDeliveryLedger.beforeSend(messages);
            tools.applyEvidenceDelivery(evidenceDeliveryLedger.report());
            AuditLlmResult result = turnRunner.complete(messages, toolDefs);
            if (result == null) {
                throw new IllegalStateException("技能引擎模型调用失败：模型未返回响应");
            }
            // W2/TODO-167：发送后权威回填（promptTokens 校准估算系数）
            if (contextGovernor != null) {
                contextGovernor.afterReceive(result.getPromptTokens());
            }
            if (result.hasToolCalls() || result.hasAnswer()) {
                appendMessage(messages, turn,
                        AuditLlmMessage.assistantTools(result.getFullAnswer(), result.getToolCalls()), result);
            } else if (StringUtils.hasText(result.getFullThinking())) {
                // Preserve an incomplete response without feeding a synthetic message back to the model.
                executionListener.message(turn, AuditLlmMessage.assistant(result.getFullAnswer()), result);
            }
            executionListener.checkAbort();
            if (result.isTimedOut() || StringUtils.hasText(result.getError())
                    || !isExpectedFinishReason(result)) {
                String raw = result.isTimedOut() ? "模型响应超时"
                        : StringUtils.hasText(result.getError()) ? result.getError()
                        : "模型异常结束（finishReason=" + result.getFinishReason() + "）";
                String readable = readableModelError(raw);
                if (reporter != null) {
                    reporter.update(turnPercent(turn), ScanStage.AI_AUDIT, readable);
                }
                throw new IllegalStateException(readable);
            }
            if (result.hasToolCalls()) {
                boolean acceptedSubmission = false;
                boolean callsAfterSubmission = false;
                boolean needsContinuation = false;
                for (AuditLlmToolCall call : result.getToolCalls()) {
                    executionListener.checkAbort();
                    if (acceptedSubmission && !PiAgentTools.SUBMIT.equals(call.getName())) {
                        // Providers may return read/grep calls in parallel with
                        // submit_findings.  They still need to run; otherwise a
                        // terminal-looking submission can hide the remainder
                        // of the model's own batch.
                        callsAfterSubmission = true;
                    }
                    executionListener.toolStarted(turn, call);
                    long toolStarted = System.nanoTime();
                    String output;
                    try {
                        output = tools.execute(call.getName(), call.getArguments());
                    } catch (RuntimeException error) {
                        executionListener.toolCompleted(turn, call, null, error,
                                elapsedMillis(toolStarted));
                        throw error;
                    }
                    executionListener.toolCompleted(turn, call, output, null, elapsedMillis(toolStarted));
                    log.info("Pi Agent tool={} id={} outputChars={}", call.getName(), call.getId(),
                            output == null ? 0 : output.length());
                    if (reporter != null) {
                        reporter.update(turnPercent(turn), ScanStage.AI_AUDIT,
                                "Pi Agent 工具 " + call.getName());
                    }
                    AuditLlmMessage toolMessage = AuditLlmMessage.tool(
                            StringUtils.hasText(call.getId()) ? call.getId() : call.getName(),
                            clipToolOutput(call, output));
                    toolMessage.setName(call.getName());
                    if (PiAgentTools.READ.equals(call.getName())) {
                        evidenceDeliveryLedger.recordRendered(toolMessage.getToolCallId(), output, toolMessage.getContent(),
                                tools.sourceEvidenceForOutput(output));
                    }
                    appendMessage(messages, turn, toolMessage, null);
                    executionListener.checkAbort();
                    if (tools.submitted()) {
                        if (tools.submissionNeedsContinuation()) {
                            // A premature COMPLETE handoff is not terminal.  Keep
                            // the conversation alive while budget remains so the
                            // model can page the manifest and inspect sibling
                            // branches/sinks instead of losing them silently.
                            needsContinuation = true;
                        } else {
                            acceptedSubmission = true;
                        }
                    }
                }
                // Defer the terminal decision until every tool call in this
                // provider response has produced a result.  In particular, a
                // submit followed by a parallel read/grep reopens the saved
                // rows and forces a continuation instead of silently dropping
                // the trailing coverage work.
                if (callsAfterSubmission) {
                    tools.reopenSubmittedForContinuation(
                            "parallel tool calls followed submit_findings; recheck trailing coverage");
                    needsContinuation = true;
                }
                if (needsContinuation) {
                    String continuation = tools.coverageContinuationMessage();
                    if (turn < maxTurns) {
                        tools.clearSubmissionForContinuation();
                        appendMessage(messages, turn, AuditLlmMessage.user(
                                continuation + ". Do not submit COMPLETE yet; continue with find/grep/read and then retry."), null);
                    }
                    continue;
                }
                if (acceptedSubmission && tools.submitted()) {
                    return finish(tools, tools.findings() == null
                            ? Collections.<UnifiedFinding>emptyList() : tools.findings(),
                            tools.auditSummary(), true);
                }
                continue;
            }
            String answer = result.getFullAnswer();
            if (StringUtils.hasText(answer)) {
                JSONArray raw = AiMemFindingParser.extractArray(answer);
                if (raw != null) {
                    List<UnifiedFinding> parsed = AiMemFindingParser.parseStrict(answer, Math.max(1, raw.size()));
                    if (parsed.size() != raw.size()) {
                        throw new IllegalStateException("模型 findings 包含无效条目（有效 "
                                + parsed.size() + "/" + raw.size() + "）");
                    }
                    if (parsed.size() > tools.maxFindings()) {
                        throw new IllegalStateException("模型 findings 超过配置数量上限 " + tools.maxFindings());
                    }
                    Map<String, Object> summary = AiMemFindingParser.extractAuditSummary(answer);
                    if (summary != null) {
                        summary = tools.reconcileSummaryForRuntime(summary);
                    }
                    if (turn < maxTurns && (summary == null
                            || !AuditSummaryValidator.isComplete(summary)
                            || !tools.runtimeCoverageComplete())) {
                        appendMessage(messages, turn, AuditLlmMessage.user(
                                tools.coverageContinuationMessage()
                                        + ". 请继续工具审计，并通过 submit_findings 完成结构化提交；不要以文本 JSON 提前结束。"), null);
                        continue;
                    }
                    return finish(tools, parsed, summary, true);
                }
            }
            if (turn < maxTurns) {
                appendMessage(messages, turn, AuditLlmMessage.user(
                        "继续：用 read 加载尚未读取的 skill/playbook，或对 /target 使用 find/grep/read，完成后必须调用 submit_findings。"
                                + "维护文件/入口/分支/Sink 覆盖清单，并在提交时给出 auditSummary。"), null);
            }
        }
        // If the model used submit_findings as an intermediate checkpoint but
        // never reached a terminal submission, return that checkpoint as an
        // explicitly incomplete handoff.  Falling back to a new one-shot
        // prompt here would discard the already discovered findings and make
        // the result look cleaner than the actual tool trace.
        if (!tools.submitted() && tools.hasCheckpoint()) {
            tools.finalizeCheckpoint("Pi Agent turn budget exhausted before coverage was complete");
            return finish(tools, tools.findings(), tools.auditSummary(), true);
        }
        if (tools.submitted()) {
            return finish(tools, tools.findings(), tools.auditSummary(), tools.submitted());
        }
        return finish(tools, Collections.<UnifiedFinding>emptyList(), tools.auditSummary(), false);
    }

    private RunResult finish(PiAgentTools tools, List<UnifiedFinding> findings,
                             Map<String, Object> summary, boolean submitted) {
        EvidenceDeliveryReport report = evidenceDeliveryLedger.report();
        return new RunResult(findings, tools.summaryWithEvidenceDelivery(summary, report), submitted, report,
                evidenceDeliveryLedger.continuation());
    }

    public static final class RunResult {
        private final List<UnifiedFinding> findings;
        private final Map<String, Object> auditSummary;
        private final boolean submitted;
        private final EvidenceDeliveryReport evidenceDelivery;
        private final EvidenceDeliveryLedger.Continuation continuation;

        private RunResult(List<UnifiedFinding> findings, Map<String, Object> auditSummary, boolean submitted,
                          EvidenceDeliveryReport evidenceDelivery, EvidenceDeliveryLedger.Continuation continuation) {
            this.findings = findings == null ? Collections.<UnifiedFinding>emptyList() : findings;
            this.auditSummary = auditSummary;
            this.submitted = submitted;
            this.evidenceDelivery = evidenceDelivery;
            this.continuation = continuation;
        }

        public List<UnifiedFinding> getFindings() {
            return findings;
        }

        public Map<String, Object> getAuditSummary() {
            return auditSummary;
        }

        public boolean isSubmitted() {
            return submitted;
        }

        public EvidenceDeliveryReport getEvidenceDelivery() { return evidenceDelivery; }

        public EvidenceDeliveryLedger.Continuation continuation() { return continuation; }
    }

    private void appendMessage(List<AuditLlmMessage> messages, int turn, AuditLlmMessage message,
                               AuditLlmResult result) {
        messages.add(message);
        executionListener.message(turn, message, result);
    }

    private static long elapsedMillis(long startedNanos) {
        return (System.nanoTime() - startedNanos) / 1_000_000L;
    }

    private static boolean isExpectedFinishReason(AuditLlmResult result) {
        if (!StringUtils.hasText(result.getFinishReason())) {
            // Some compatible providers omit finish_reason; content/tool-call shape remains authoritative.
            return result.hasAnswer() || result.hasToolCalls();
        }
        String reason = result.getFinishReason().trim().toLowerCase(java.util.Locale.ROOT);
        if (result.hasToolCalls()) {
            return "tool_calls".equals(reason) || "tool_use".equals(reason);
        }
        return "stop".equals(reason) || "end_turn".equals(reason);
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

    private static String clipToolOutput(AuditLlmToolCall call, String output) {
        if (output == null) {
            return "";
        }
        boolean skillRead = isSkillRead(call);
        int limit = skillRead ? MAX_SKILL_TOOL_OUTPUT_CHARS : MAX_TOOL_OUTPUT_CHARS;
        if (output.length() <= limit) {
            return output;
        }
        if (skillRead) {
            // W0/TODO-165：技能/契约文档的输出契约在尾部——保头 25%+保尾 75% 两端保留，
            // 兑现「must retain their tail」注释契约；此前单侧保头恰好裁掉契约段
            return AgentToolbox.capOutput(output, limit, AgentToolbox.ClipMode.HEAD_TAIL);
        }
        return AgentToolbox.capOutput(output, limit);
    }

    private static boolean isSkillRead(AuditLlmToolCall call) {
        if (call == null || !PiAgentTools.READ.equals(call.getName())
                || !StringUtils.hasText(call.getArguments())) {
            return false;
        }
        try {
            JSONObject args = JSONObject.parseObject(call.getArguments());
            return args != null && PiSkillCatalog.isSkillPath(args.getString("path"));
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    static String systemPrompt(PiSkillCatalog catalog) {
        StringBuilder prompt = new StringBuilder();
        prompt.append("你是 AICodeaudit 的 Pi Agent：用工具加载 skill/playbook，再审计 /target。\n");
        prompt.append("平台已确认项目身份，禁止向操作者追问项目名。禁止使用 shell。\n");
        prompt.append("渐进式披露：系统提示只有技能目录；需要时 read 对应 SKILL.md 和 references。\n");
        prompt.append("先 read /skills/security-audit/SKILL.md，再按该 skill 加载 playbook、coverage-completeness 和实际语言 profile（/skills/language-profiles/references/java.md、php.md、csharp.md）。\n");
        prompt.append("查完证据后，先对每个独立 pass 调用 audit_pass（receiptIds 必须引用 find/grep/read 返回的真实 receiptId），再调用 submit_findings。不要在第一个命中、第一个安全分支或空 findings checkpoint 后停止；按盘点→正向入口→反向 Sink→独立复核推进，必须完成 inventory、entrypoints-authz、injections-dataflow、files-boundaries、business-state、configuration-deployment、sinks-callers、independent-review 八个独立 pass，并对每个危险 Sink 做反向 caller 核对。entrypoints-authz 的 scope.dimensions 必须含 entries，business-state 含 branches，injections-dataflow 含 sinks，sinks-callers 含 sinks+callers，independent-review 含 entries/branches/sinks/callers；没有该类单元时传空数组但仍声明维度。每个 scope 行必须引用已完整 read 的 /target 路径和行号。PARTIAL 在非最后轮只能作为 checkpoint，必须继续并合并此前 findings。每条 finding 必须包含 title,type,severity,file,line,methodName,description,recommendation,ruleCode,proofStatus,confidence,evidence,httpRequests；evidence 必须是非空文本或至少一个带 description 的步骤；未知值用 0、空字符串或空数组，必填字段禁止 null。file 必须是 /target 下相对路径，且提交前要对 finding/evidence 中的每个文件做完整 read；grep 命中不能替代 read。confidence 为 0..1，proofStatus 默认 CANDIDATE。httpRequests 始终为数组；有真实 HTTP 入口时至少提供一个含 raw 的完整请求（Host: target.invalid），没有入口时使用空数组并说明缺失原因，禁止编造请求。submit_findings 还必须带 auditSummary，按 coverage-completeness reference 填 inventory、coverage、unresolved、exclusions、limitations、reviewPasses；平台会附加 passLedger/semanticCoverage，不能手填 reviewPasses 冒充收据。任何未读取/截断/未解析目标或未完成 pass 都必须 status=PARTIAL，不能用 findings 数量代替覆盖。\n\n");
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
        prompt.append("提交前确保每条 finding 都满足 security-audit 的 Web 输出契约：title,type,severity,file,line,methodName,description,recommendation,ruleCode,proofStatus,confidence,evidence,httpRequests 均存在；evidence 不得为空；未知文本用空字符串、未知行号用 0；httpRequests 无入口时也要显式传 []。同一入口的不同认证/分支/表示/Sink 要分别保留；候选问题不能为了输出整洁而删除。读取结果中的 NEXT/NEXT offset 必须继续分页，并确认 finding/evidence 的文件和行号都在 read 返回范围内。同时必须提交 auditSummary，不能省略。\n");
        prompt.append("现在开始：read /skills/security-audit/SKILL.md");
        return prompt.toString();
    }

    private static String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }

    public static String readableModelError(String raw) {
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
