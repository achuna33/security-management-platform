package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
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
import java.util.List;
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

    public List<UnifiedFinding> run(AnalysisRequest request, Path artifactPath,
                                    ScanProgressReporter reporter,
                                    AiMemRunContext runContext) throws IOException {
        PiSkillCatalog catalog = PiSkillCatalog.load(auditSkillRegistry, aiMemDocumentStore);
        PiAgentTools tools = new PiAgentTools(
                artifactPath, catalog, properties.getMaxFileChars(), properties.getMaxFindings());
        final AtomicInteger turnNo = new AtomicInteger(0);
        recordScan(request, AiAuditLogEventType.STATUS_RUNNING, null, null, 0);
        long started = System.currentTimeMillis();
        try {
            PiAgentLoop loop = new PiAgentLoop(new PiAgentLoop.TurnRunner() {
                @Override
                public AuditLlmResult complete(
                        java.util.List<com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage> messages,
                        com.alibaba.fastjson2.JSONArray toolDefs) {
                    runContext.checkAbort();
                    int turn = turnNo.incrementAndGet();
                    long turnStarted = System.currentTimeMillis();
                    AuditLlmResult result = skillEngineInvoker.completeTurn(messages, toolDefs, null);
                    runContext.recordUsage(result);
                    recordTurn(request, result, turn, System.currentTimeMillis() - turnStarted);
                    return result;
                }
            }, properties.getAgentMaxTurns());
            List<UnifiedFinding> findings = loop.run(request, catalog, tools, reporter);
            log.info("Pi Agent 结束 submitted={} findings={}", tools.submitted(),
                    findings == null ? 0 : findings.size());
            recordScan(request, AiAuditLogEventType.STATUS_SUCCESS, null, null,
                    System.currentTimeMillis() - started);
            if (tools.submitted()) {
                return findings == null ? java.util.Collections.<UnifiedFinding>emptyList() : findings;
            }
            return findings != null && !findings.isEmpty() ? findings : null;
        } catch (AiMemRunAbortedException e) {
            // run 级中止（取消/预算）不是模型故障，不记模型失败日志，由引擎落终态
            recordScan(request, AiAuditLogEventType.STATUS_FAILED, e.getCode(), e.getMessage(),
                    System.currentTimeMillis() - started);
            throw e;
        } catch (RuntimeException e) {
            recordScan(request, AiAuditLogEventType.STATUS_FAILED,
                    e.getClass().getSimpleName(),
                    PiAgentLoop.readableModelError(e.getMessage()),
                    System.currentTimeMillis() - started);
            throw e;
        }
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
