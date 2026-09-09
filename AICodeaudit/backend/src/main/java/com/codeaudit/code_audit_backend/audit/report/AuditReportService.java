package com.codeaudit.code_audit_backend.audit.report;

import com.codeaudit.code_audit_backend.config.DifyEnvDefaults;
import com.codeaudit.code_audit_backend.config.DifyRuntimeConfig;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.utils.DifyStreamClient;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Service;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

@Service
@RequiredArgsConstructor
@Slf4j
public class AuditReportService {

    private static final String DEFAULT_DIFY_API_KEY = "";
    private static final String DEFAULT_DIFY_API_URL = DifyEnvDefaults.LOCAL_DEV_CHAT_MESSAGES_URL;
    private static final int MAX_RETRIES = 2;

    private final VulnerabilityRepository vulnerabilityRepository;
    private final ProjectRepository projectRepository;
    private final AuditReportRepository auditReportRepository;
    private final EnvVariableRepository envVariableRepository;
    private final ReportContextBuilder contextBuilder;
    private final MarkdownSchemaValidator validator;
    private final Environment environment;

    public void generateAndStream(Long projectId, SseEmitter emitter) {
        try {
            sendStatus(emitter, "准备漏洞数据...", "collecting");

            List<Vulnerability> vulns = vulnerabilityRepository.findByProjectId(projectId);
            Project project = projectRepository.findById(projectId).orElse(null);
            String projectName = project != null ? project.getName() : "项目" + projectId;

            ReportContextBuilder.ReportContext ctx = contextBuilder.build(projectId, projectName, vulns);

            sendStatus(emitter, "已收集 " + ctx.getAuditedCount() + " 个已审计漏洞，开始生成报告...", "generating");

            String reportPrompt = buildReportPrompt(ctx);
            String difyApiKey = getEnvValue("DIFY_REPORT_API_KEY", getEnvValue("DIFY_API_KEY", DEFAULT_DIFY_API_KEY));
            String difyApiUrl = getEnvValue("DIFY_REPORT_API_URL", getEnvValue("DIFY_API_URL", DEFAULT_DIFY_API_URL));

            DifyStreamClient reportClient = new DifyStreamClient(difyApiKey, difyApiUrl);

            String[] mdHolder = {null};
            int retryCount = 0;
            MarkdownSchemaValidator.ValidationResult validation = null;
            String retryPrompt = reportPrompt;
            String[] convIdHolder = {null};

            while (retryCount <= MAX_RETRIES) {
                if (retryCount > 0) {
                    sendStatus(emitter, "第 " + retryCount + " 次重试生成（修补缺失章节）...", "retrying");
                }
                mdHolder[0] = streamFromDify(reportClient, retryPrompt, emitter, convIdHolder);
                if (mdHolder[0] == null) {
                    sendStatus(emitter, "Dify 调用失败", "error");
                    break;
                }
                validation = validator.validate(mdHolder[0]);
                if (validation.isPassed()) break;

                retryPrompt = buildRetryPrompt(retryPrompt, validation.getMissingSections());
                retryCount++;
            }

            int score = validation != null ? validation.getScore() : 0;
            String issues = validation != null ? validation.toIssuesSummary() : "未知";
            boolean partial = mdHolder[0] != null && !mdHolder[0].isEmpty();

            AuditReport report = new AuditReport();
            report.setProjectId(projectId);
            report.setMdContent(mdHolder[0]);
            report.setQualityScore(score);
            report.setRetryCount(retryCount);
            report.setValidationIssues(issues);
            report.setInputSummary(ctx.getSummary());
            report.setStatus(validation != null && validation.isPassed() ? "COMPLETE" : (partial ? "PARTIAL" : "FAILED"));
            report.setCreatedAt(LocalDateTime.now());
            auditReportRepository.save(report);

            Map<String, Object> doneData = new HashMap<>();
            doneData.put("status", report.getStatus());
            doneData.put("qualityScore", score);
            doneData.put("retryCount", retryCount);
            doneData.put("validationIssues", issues);
            doneData.put("reportId", report.getId());
            doneData.put("mdContent", mdHolder[0]);
            emitter.send(SseEmitter.event().name("report_done").data(doneData));
            emitter.complete();

        } catch (Exception e) {
            log.error("报告生成失败: {}", e.getMessage(), e);
            try {
                Map<String, Object> errData = new HashMap<String, Object>(
                        com.codeaudit.common.error.ErrorResponses.toHttpBody(
                                com.codeaudit.common.error.ErrorCode.INTERNAL_ERROR, e.getMessage(), null));
                errData.put("error", errData.get("message"));
                emitter.send(SseEmitter.event().name("error").data(errData));
                emitter.complete();
            } catch (Exception ignored) {}
        }
    }

    private String streamFromDify(DifyStreamClient client, String prompt, SseEmitter emitter, String[] convIdHolder) {
        CountDownLatch latch = new CountDownLatch(1);
        StringBuilder mdBuilder = new StringBuilder();
        boolean[] failed = {false};

        client.sendStreamingMessage(
                prompt,
                new HashMap<>(),
                "report-generator",
                convIdHolder[0],
                event -> {
                    try {
                        String chunk = event.getAnswer();
                        if (chunk != null && !chunk.isEmpty()) {
                            mdBuilder.append(chunk);
                            Map<String, Object> tokenData = new HashMap<>();
                            tokenData.put("chunk", chunk);
                            emitter.send(SseEmitter.event().name("md_token").data(tokenData));
                        }
                    } catch (Exception e) {
                        log.warn("SSE token 推送失败: {}", e.getMessage());
                    }
                },
                convId -> {
                    if (convId != null && !convId.isEmpty()) convIdHolder[0] = convId;
                    latch.countDown();
                },
                err -> {
                    log.error("Dify 报告流式错误: {}", err);
                    failed[0] = true;
                    latch.countDown();
                }
        );

        try {
            latch.await(180, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }

        return failed[0] ? null : mdBuilder.toString();
    }

    private String buildReportPrompt(ReportContextBuilder.ReportContext ctx) {
        return "你是一名专业代码安全审计报告撰写专家。请根据以下审计数据，生成一份完整、结构清晰的Markdown格式审计报告。\n\n" +
                "## 严格要求\n" +
                "1. 只输出Markdown，不要输出任何解释或前言\n" +
                "2. 必须包含以下所有章节（标题必须完全一致）：\n" +
                "   - # 审计报告\n" +
                "   - ## 审计范围\n" +
                "   - ## 风险摘要\n" +
                "   - ## 漏洞清单\n" +
                "   - ## 证据与调用链\n" +
                "   - ## 修复建议\n" +
                "   - ## 复测建议\n" +
                "   - ## 限制与置信度\n" +
                "3. 修复建议必须包含「短期修复」和「长期治理」两层\n" +
                "4. 复测建议必须包含「通过标准」\n\n" +
                "## 审计数据\n\n" +
                ctx.getFullContext();
    }

    private String buildRetryPrompt(String original, List<String> missing) {
        return original + "\n\n## 重要提示：上次生成缺少以下章节，必须补充：\n" +
                String.join("\n", missing) + "\n请重新完整生成，不要遗漏任何章节。";
    }

    private void sendStatus(SseEmitter emitter, String message, String status) {
        try {
            Map<String, Object> data = new HashMap<>();
            data.put("message", message);
            data.put("status", status);
            emitter.send(SseEmitter.event().name("status").data(data));
        } catch (Exception e) {
            log.warn("SSE status 推送失败: {}", e.getMessage());
        }
    }

    private String getEnvValue(String varName, String defaultValue) {
        return DifyRuntimeConfig.readValue(environment, envVariableRepository, varName, defaultValue);
    }
}
