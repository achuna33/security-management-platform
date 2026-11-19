package com.codeaudit.code_audit_backend.analysis.aimem;

import com.alibaba.fastjson2.JSONArray;
import com.codeaudit.code_audit_backend.agent.record.AgentExecutionEventRecord;
import com.codeaudit.code_audit_backend.agent.record.AgentExecutionEventService;
import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.audit.ai.agentloop.PiAgentLoop;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmToolCall;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.audit.ai.skill.AuditSkillRegistry;
import com.codeaudit.code_audit_backend.scan.ScanProgressReporter;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

@Component
@RequiredArgsConstructor
@Slf4j
public class PiAgentAuditor {

    private final AiMemEngineProperties properties;
    private final SkillEngineInvoker skillEngineInvoker;
    private final AuditSkillRegistry auditSkillRegistry;
    private final AiMemDocumentStore aiMemDocumentStore;
    private final AiAuditLogService aiAuditLogService;
    private final AgentExecutionEventService executionEventService;

    /** 共享模型解析器（窗口按模型对齐用；可选注入——缺席时回退全局兜底窗口，测试构造零改动）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigResolver modelConfigResolver;

    /** 巡检窗口按生效模型对齐：命中覆盖表用模型实际窗口，解析失败/未命中回退全局兜底。 */
    private long effectiveContextWindowTokens() {
        String model = null;
        if (modelConfigResolver != null) {
            try {
                com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfig resolved =
                        modelConfigResolver.resolve(null, null, null);
                model = resolved != null && resolved.isOk() ? resolved.getModel() : null;
            } catch (Exception e) {
                log.debug("巡检窗口按模型对齐：生效模型解析失败，回退兜底窗口：{}", e.getMessage());
            }
        }
        return com.codeaudit.code_audit_backend.audit.ai.agentloop.ContextWindowResolver.resolve(
                model, properties.getContextWindowModelOverrides(), properties.getContextWindowTokens());
    }

    public List<UnifiedFinding> run(AnalysisRequest request, Path artifactPath,
                                    ScanProgressReporter reporter,
                                    AiMemRunContext runContext) throws IOException {
        return run(request, artifactPath, reporter, runContext, new ArrayList<AuditLlmMessage>());
    }

    List<UnifiedFinding> run(AnalysisRequest request, Path artifactPath,
                            ScanProgressReporter reporter, AiMemRunContext runContext,
                            List<AuditLlmMessage> conversation) throws IOException {
        return runOutcome(request, artifactPath, reporter, runContext, conversation).getFindings();
    }

    AiMemAgentOutcome runOutcome(AnalysisRequest request, Path artifactPath,
                                 ScanProgressReporter reporter, AiMemRunContext runContext,
                                 List<AuditLlmMessage> conversation) throws IOException {
        final AtomicInteger turnNo = new AtomicInteger(0);
        recordScan(request, AiAuditLogEventType.STATUS_RUNNING, null, null, 0);
        long started = System.currentTimeMillis();
        recordEvent(request, "RUN_START", "RUNNING", null, null, null, null, null, null,
                payload("engine", "AI_MEM"));
        try {
            PiSkillCatalog catalog = PiSkillCatalog.load(auditSkillRegistry, aiMemDocumentStore);
            PiAgentTools tools = new PiAgentTools(
                    artifactPath, catalog, properties.getMaxFileChars(), properties.getMaxFindings(),
                    properties.getWalkCacheMaxBytes());
            PiAgentLoop loop = new PiAgentLoop(new PiAgentLoop.TurnRunner() {
                @Override
                public AuditLlmResult complete(List<AuditLlmMessage> messages, JSONArray toolDefs) {
                    runContext.checkAbort();
                    int turn = turnNo.incrementAndGet();
                    String model = requestedModel();
                    recordEvent(request, "MODEL_REQUEST", "RUNNING", turn, null, null, null, model, null,
                            payload("messageCount", messages.size(), "toolNames", toolNames(toolDefs)));
                    long turnStarted = System.currentTimeMillis();
                    AuditLlmResult result;
                    try {
                        result = skillEngineInvoker.completeTurn(messages, toolDefs, null);
                    } catch (RuntimeException error) {
                        recordEvent(request, "MODEL_RESPONSE", "FAILED", turn, null, null, null, model,
                                System.currentTimeMillis() - turnStarted,
                                payload("errorCode", error.getClass().getSimpleName(), "errorMessage", error.getMessage()));
                        throw error;
                    }
                    long elapsed = System.currentTimeMillis() - turnStarted;
                    boolean failed = result == null || result.isTimedOut() || StringUtils.hasText(result.getError());
                    recordEvent(request, "MODEL_RESPONSE", failed ? "FAILED" : "SUCCESS", turn,
                            null, null, null, result != null && StringUtils.hasText(result.getModel())
                                    ? result.getModel() : model, elapsed,
                            result == null ? payload("errorCode", "EMPTY_RESPONSE", "errorMessage", "模型未返回响应")
                                    : payload("promptTokens", result.getPromptTokens(),
                                            "completionTokens", result.getCompletionTokens(),
                                            "finishReason", result.getFinishReason(), "timedOut", result.isTimedOut(),
                                            "errorCode", result.getErrorCode(), "errorMessage", result.getError()));
                    runContext.recordUsage(result);
                    recordTurn(request, result, turn, elapsed);
                    return result;
                }
            }, properties.getAgentMaxTurns(), new PiAgentLoop.ExecutionListener() {
                @Override
                public void checkAbort() {
                    runContext.checkAbort();
                }

                @Override
                public void message(int turn, AuditLlmMessage message, AuditLlmResult result) {
                    recordEvent(request, "MESSAGE", "SUCCESS", turn, message.getRole(),
                            message.getToolCallId(), message.getName(), result != null ? result.getModel() : null,
                            null, payload("content", message.getContent(), "toolCalls", message.getToolCalls(),
                                    "reasoningContent", result != null ? result.getFullThinking() : null));
                }

                @Override
                public void toolStarted(int turn, AuditLlmToolCall call) {
                    recordEvent(request, "TOOL_CALL", "RUNNING", turn, null, toolCallId(call), call.getName(),
                            null, null, payload("arguments", call.getArguments()));
                }

                @Override
                public void toolCompleted(int turn, AuditLlmToolCall call, String output,
                                          RuntimeException error, long durationMs) {
                    boolean failed = error != null || (output != null && output.startsWith("error:"));
                    recordEvent(request, "TOOL_RESULT", failed ? "FAILED" : "SUCCESS", turn, null,
                            toolCallId(call), call.getName(), null, durationMs,
                            payload("output", output, "errorCode", error != null ? error.getClass().getSimpleName() : null,
                                    "errorMessage", error != null ? error.getMessage() : failed ? output : null));
                }
            });
            // W2/TODO-167：巡检循环上下文治理（默认关闭；开启后与审计侧同口径——超窗先压缩再发送）
            if (properties.isContextLedgerEnabled()) {
                com.codeaudit.code_audit_backend.audit.ai.agentloop.ContextGovernor governor =
                        new com.codeaudit.code_audit_backend.audit.ai.agentloop.ContextGovernor(
                                effectiveContextWindowTokens(), properties.getContextReserveTokens());
                // 输出预留同口径计入（巡检请求同样携带 skillMaxTokens）
                Integer completionCap = skillEngineInvoker.currentCompletionCapTokens();
                if (completionCap != null) {
                    governor.reserveCompletionTokens(completionCap.longValue());
                }
                loop.setContextGovernor(governor);
            }
            PiAgentLoop.RunResult runResult = loop.runWithSummary(request, catalog, tools, reporter, conversation);
            List<UnifiedFinding> findings = runResult.getFindings();
            log.info("Pi Agent 结束 submitted={} findings={}", tools.submitted(),
                    findings == null ? 0 : findings.size());
            boolean completed = runResult.isSubmitted() || (findings != null && !findings.isEmpty());
            recordScan(request, completed ? AiAuditLogEventType.STATUS_SUCCESS : "incomplete",
                    completed ? null : "AGENT_NOT_SUBMITTED", completed ? null : "Agent 未提交审计结果，进入上下文收束",
                    System.currentTimeMillis() - started);
            recordEvent(request, "RUN_END", completed ? "SUCCESS" : "INCOMPLETE", turnNo.get(), null, null, null, null,
                    System.currentTimeMillis() - started,
                    payload("submitted", runResult.isSubmitted(), "findingCount", findings == null ? 0 : findings.size(),
                            "errorCode", completed ? null : "AGENT_NOT_SUBMITTED"));
            if (runResult.isSubmitted()) {
                return new AiMemAgentOutcome(findings == null
                        ? java.util.Collections.<UnifiedFinding>emptyList() : findings,
                        runResult.getAuditSummary(), true, turnNo.get(), runResult.continuation());
            }
            return new AiMemAgentOutcome(findings != null && !findings.isEmpty() ? findings : null,
                    runResult.getAuditSummary(), false, turnNo.get(), runResult.continuation());
        } catch (AiMemRunAbortedException e) {
            // run 级中止（取消/预算）不是模型故障，不记模型失败日志，由引擎落终态
            recordScan(request, AiAuditLogEventType.STATUS_FAILED, e.getCode(), e.getMessage(),
                    System.currentTimeMillis() - started);
            recordEvent(request, "RUN_END", runContext.isCancelled() ? "CANCELLED" : "FAILED",
                    turnNo.get(), null, null, null, null, System.currentTimeMillis() - started,
                    payload("errorCode", e.getCode(), "errorMessage", e.getMessage()));
            throw e;
        } catch (RuntimeException e) {
            recordScan(request, AiAuditLogEventType.STATUS_FAILED,
                    e.getClass().getSimpleName(),
                    PiAgentLoop.readableModelError(e.getMessage()),
                    System.currentTimeMillis() - started);
            recordEvent(request, "RUN_END", "FAILED", turnNo.get(), null, null, null, null,
                    System.currentTimeMillis() - started,
                    payload("errorCode", e.getClass().getSimpleName(), "errorMessage", e.getMessage()));
            throw e;
        }
    }

    static final class AiMemAgentOutcome {
        private final List<UnifiedFinding> findings;
        private final Map<String, Object> auditSummary;
        private final boolean submitted;
        /** Agent 循环实际用掉的轮数（TODO-160/BUDGET_TURNS：透传给引擎预算绑定）。 */
        private final Integer turnsUsed;
        private final com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryLedger.Continuation continuation;

        private AiMemAgentOutcome(List<UnifiedFinding> findings, Map<String, Object> auditSummary,
                                  boolean submitted, Integer turnsUsed,
                                  com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryLedger.Continuation continuation) {
            this.findings = findings;
            this.auditSummary = auditSummary;
            this.submitted = submitted;
            this.turnsUsed = turnsUsed;
            this.continuation = continuation;
        }

        com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryLedger.Continuation continuation() {
            return continuation;
        }

        List<UnifiedFinding> getFindings() {
            return findings;
        }

        Map<String, Object> getAuditSummary() {
            return auditSummary;
        }

        boolean isSubmitted() {
            return submitted;
        }

        Integer getTurnsUsed() {
            return turnsUsed;
        }
    }

    private void recordEvent(AnalysisRequest request, String eventType, String status, Integer turn,
                             String role, String toolCallId, String toolName, String model, Long durationMs,
                             Map<String, Object> payload) {
        executionEventService.record(AgentExecutionEventRecord.builder()
                .runId(request.getAnalysisRunId()).projectId(request.getProjectId()).taskId(request.getTaskId())
                .eventType(eventType).status(status).turn(turn).role(role).toolCallId(toolCallId)
                .toolName(toolName).model(model).durationMs(durationMs).payload(payload).build());
    }

    private String requestedModel() {
        try {
            return skillEngineInvoker.resolveEffectiveModelName(null, null, null);
        } catch (RuntimeException e) {
            // Resolving display metadata must not prevent the actual invocation and its error record.
            return null;
        }
    }

    private static List<String> toolNames(JSONArray toolDefs) {
        List<String> names = new ArrayList<String>();
        for (int i = 0; i < toolDefs.size(); i++) {
            names.add(toolDefs.getJSONObject(i).getJSONObject("function").getString("name"));
        }
        return names;
    }

    private static String toolCallId(AuditLlmToolCall call) {
        return StringUtils.hasText(call.getId()) ? call.getId() : call.getName();
    }

    private static Map<String, Object> payload(Object... fields) {
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        for (int i = 0; i < fields.length; i += 2) {
            if (fields[i + 1] != null) {
                result.put((String) fields[i], fields[i + 1]);
            }
        }
        return result;
    }

    private void recordTurn(AnalysisRequest request, AuditLlmResult result, int turn, long elapsedMs) {
        if (result == null) {
            return;
        }
        boolean failed = StringUtils.hasText(result.getError())
                && !result.hasToolCalls()
                && !result.hasAnswer();
        if (!failed) {
            return;
        }
        String readable = PiAgentLoop.readableModelError(result.getError());
        aiAuditLogService.record(AiAuditLogRecord.of(
                        AiAuditLogEventType.PI_AGENT_TURN, AiAuditLogEventType.STATUS_FAILED)
                .projectId(request != null ? request.getProjectId() : null)
                .jobId(request != null ? request.getTaskId() : null)
                .scene("pi-agent")
                .modelName(result.getModel())
                .durationMs(elapsedMs)
                .error(StringUtils.hasText(result.getErrorCode()) ? result.getErrorCode() : "MODEL_CALL_FAILED",
                        readable)
                .detail("turn", Integer.valueOf(turn))
                .detail("engine", "AI_MEM")
                .detail("rawError", result.getError()));
    }

    private void recordScan(AnalysisRequest request, String status, String errorCode, String errorMessage,
                            long elapsedMs) {
        AiAuditLogRecord record = AiAuditLogRecord.of(AiAuditLogEventType.PI_AGENT_SCAN, status)
                .projectId(request != null ? request.getProjectId() : null)
                .jobId(request != null ? request.getTaskId() : null)
                .scene("pi-agent")
                .durationMs(elapsedMs)
                .detail("engine", "AI_MEM");
        if (StringUtils.hasText(errorMessage) || StringUtils.hasText(errorCode)) {
            record.error(errorCode, errorMessage);
        }
        aiAuditLogService.record(record);
    }
}
